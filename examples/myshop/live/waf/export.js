// njs, one worker. No network calls, log writes, client addresses or raw cache keys.
import crypto from "crypto";

const WINDOW = 30000;
const PAUSE = 15000;
const LIMIT = 3;
const MAX_ORDER = 1024;

function operation(r) {
    if (r.uri === "/api/orders/export" && r.method === "GET" &&
        process.env.MYSHOP_EXPORT_GUARD === "enforce") return "export";
    if (r.uri !== "/api/orders" || process.env.MYSHOP_ORDER_GUARD !== "enforce") return "";
    // Only the two canonical MyShop routes. Never merge different resources.
    if (r.variables.request_uri !== r.uri) return "";
    if (r.method === "GET") return "orders";
    if (r.method === "POST") return "checkout";
    return "";
}

function token(r) {
    // MyShop issues a fresh 32-byte random token on each login. Never join
    // ambiguous cookie headers, or group guests together under a fallback key.
    const headers = r.rawHeadersIn.filter(h => h[0].toLowerCase() === "cookie");
    if (headers.length !== 1) return "";
    const values = headers[0][1].split(";").map(s => s.trim())
        .filter(s => /^myshop_session(?:\s*=|$)/.test(s));
    if (values.length !== 1 || !/^myshop_session=(?:[a-f0-9]{64}|[A-Za-z0-9_-]{43})$/.test(values[0])) return "";
    return values[0];
}

function digest(action, session, bytes) {
    const hash = crypto.createHash("sha256").update(action + ":" + session);
    if (bytes) hash.update(bytes);
    return hash.digest("hex");
}

function cache(action) {
    return action === "export" ? ngx.shared.myshop_exports : ngx.shared.myshop_orders;
}

function state(store, id, now) {
    const raw = store.get(id);
    if (!raw) return null;
    const entry = JSON.parse(raw);
    if (now < entry.start || now >= entry.expires) return null;
    return entry;
}

function applyPause(r, action, id) {
    const now = Date.now();
    const entry = state(cache(action), id, now);
    if (!entry || entry.count !== LIMIT) return r.decline();
    const seconds = Math.ceil((entry.expires - now) / 1000);
    if (!(seconds >= 1 && seconds <= PAUSE / 1000)) return r.decline();
    r.variables.myshop_paused = "1";
    r.headersOut["Retry-After"] = String(seconds);
    r.headersOut["Cache-Control"] = "no-store";
    r.headersOut["Content-Type"] = "application/json";
    r.headersOut["X-Panicless-Guard"] = action + "-cooldown";
    r.return(429, action === "export" ? '{"detail":"Export temporarily paused"}' :
        '{"detail":"Repeated request temporarily paused"}');
}

async function checkout(r, session) {
    try {
        const headers = r.headersIn;
        const length = headers["Content-Length"] || "";
        if (!/^[1-9][0-9]{0,3}$/.test(length) || Number(length) > MAX_ORDER ||
            !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(headers["Content-Type"] || "") ||
            headers["Transfer-Encoding"] || headers["Content-Encoding"]) return r.decline();
        // Compare exact bytes, without parsing the order. The transient key
        // belongs only to this request. A correction always has a new key.
        const body = await r.readRequestArrayBuffer();
        if (body.byteLength !== Number(length)) return r.decline();
        const id = digest("checkout", session, Buffer.from(body));
        r.variables.myshop_order_key = id;
        return applyPause(r, "checkout", id);
    } catch (_) {
        return r.decline();
    }
}

function check(r) {
    try {
        const action = operation(r);
        const session = action && token(r);
        if (!session) return r.decline();
        if (action === "checkout") return checkout(r, session);
        return applyPause(r, action, digest(action, session));
    } catch (_) {
        // Loss of this optional cache must leave CRS and shop authorization intact.
        return r.decline();
    }
}

function refusal(r, action) {
    if (action === "orders") return r.status === 401;
    if (action === "checkout") return r.status === 422 || r.status === 404;
    return r.status === 403 && r.variables.upstream_http_x_decision === "deny" &&
        /^[a-f0-9]{32}$/.test(r.variables.upstream_http_x_evidence_id || "");
}

function record(r) {
    // Only final application decisions count. Local 429s, CRS denials,
    // downstream errors and anonymous guests cannot start or renew a pause.
    if (r.variables.upstream_status !== String(r.status)) return;
    try {
        const action = operation(r);
        if (!action) return;
        const allowed = r.status === (action === "checkout" ? 201 : 200);
        if (!allowed && !refusal(r, action)) return;
        let id;
        if (action === "checkout") {
            id = r.variables.myshop_order_key;
            if (!/^[a-f0-9]{64}$/.test(id || "")) return;
        } else {
            const session = token(r);
            if (!session) return;
            id = digest(action, session);
        }
        const now = Date.now();
        const store = cache(action);
        const prior = state(store, id, now);
        if (allowed) {
            if (prior) store.delete(id);
            return;
        }
        const entry = prior || {start: now, expires: now + WINDOW, count: 0};
        if (entry.count >= LIMIT) return;
        entry.count += 1;
        if (entry.count === LIMIT) entry.expires = now + PAUSE;
        store.set(id, JSON.stringify(entry), entry.expires - now);
    } catch (_) {
        // No cache entry, no extra restriction. Do not log request data.
    }
}

function pulse(r) {
    const csv = process.env.MYSHOP_EXPORT_GUARD === "enforce";
    if (process.env.MYSHOP_ORDER_GUARD === undefined) return csv ? "guardon" : "guardoff";
    const orders = process.env.MYSHOP_ORDER_GUARD === "enforce";
    return orders ? (csv ? "pall" : "porders") : (csv ? "pcsv" : "pnone");
}

// Per-proxy ordering only. Never persist the serial or associate it with a user.
function sequence(r) {
    return String(ngx.shared.myshop_frames.incr("sent", 1, 0));
}

export default {check, record, pulse, sequence};
