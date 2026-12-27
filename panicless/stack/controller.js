// Optional controls for declared operations. This is composed at build from a fixed grammar.
import crypto from "crypto";
import shop from "./myshop-export.js";

const owner = __PANICLESS_DECLARATIONS__;
const mode = process.env.PANICLESS_MODE;
const confirmed = (process.env.PANICLESS_LIMITS || "").split(",").filter(x => x);
const cookie = owner.cookie;
const windowMs = 30000;
const duration = 15000;

function route(r) {
    return owner.routes[r.method + ":" + r.uri];
}

function identity(r, op) {
    if (!cookie || !op.eligible || r.uri !== r.variables.request_uri) return "";
    const headers = r.rawHeadersIn.filter(h => h[0].toLowerCase() === "cookie");
    if (headers.length !== 1) return "";
    const tokens = headers[0][1].split(";").map(v => v.trim())
                        .filter(v => v.split("=")[0].trim() === cookie);
    if (tokens.length !== 1 || !tokens[0].startsWith(cookie + "=")) return "";
    const token = tokens[0].slice(cookie.length + 1);
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(token)) return "";
    return crypto.createHash("sha256").update(op.name + ":" + token).digest("hex");
}

function state(key, now) {
    const raw = ngx.shared.pl_limits.get(key);
    if (!raw) return null;
    const value = JSON.parse(raw);
    return value.start <= now && now < value.until ? value : null;
}

function track(id, now, threshold, denied, allowed) {
    const key = String(threshold) + ":" + id;
    const prior = state(key, now);
    if (allowed) {
        if (prior) ngx.shared.pl_limits.delete(key);
        return;
    }
    if (!denied || (prior && prior.count === threshold)) return;
    const value = prior || {count:0, start:now, until:now+windowMs};
    value.count += 1;
    if (value.count === threshold) value.until = now + duration;
    ngx.shared.pl_limits.set(key, JSON.stringify(value), value.until - now);
}

function check(r) {
    try {
        const op = route(r);
        if (op) r.variables.pl_mark = String(op.index) + ".0.u.0";
        if (op && mode !== "observe") {
            const id = identity(r,op);
            if (id) {
                const now = Date.now();
                const normal = state("3:" + id, now);
                const strict = state("2:" + id, now);
                const a = normal && normal.count === 3 ? 1 : 0;
                const b = strict && strict.count === 2 ? 2 : 0;
                r.variables.pl_would = String(a+b);
                const active = mode === "strict" && b ? strict : mode === "protect" && a ? normal : null;
                if (active && confirmed.includes(String(op.index))) {
                    const seconds = Math.ceil((active.until-now)/1000);
                    if (seconds > 0 && seconds <= 15) {
                        r.variables.myshop_paused = "1";
                        r.variables.pl_mark = op.index + ".0.b.0";
                        r.headersOut["Retry-After"] = String(seconds);
                        r.headersOut["Cache-Control"] = "no-store";
                        r.headersOut["Content-Type"] = "application/json";
                        r.headersOut["X-Panicless-Guard"] = "operation-cooldown";
                        return r.return(429,'{"detail":"Repeated request temporarily paused"}');
                    }
                }
            }
        }
    } catch (_) {
        r.variables.pl_mark = "0.0.u.0";
    }
    return shop.check(r);
}

function record(r) {
    shop.record(r);
    const op = route(r);
    if (!op) return;
    if (r.variables.myshop_paused === "1" && r.status === 429) {
        r.variables.pl_mark = op.index + ".0.b.0";
        return;
    }
    if (r.variables.upstream_status !== String(r.status)) return;
    try {
        const fields = r.variables;
        const role = fields.upstream_http_x_panicless_role;
        const claim = fields.upstream_http_x_panicless_decision;
        const index = op.roles.indexOf(role);
        const denial = (r.status === 401 || r.status === 403) && claim === "deny";
        const success = r.status >= 200 && r.status < 300;
        const valid = index >= 0 && fields.upstream_http_x_panicless_action === op.name &&
            /^[a-f0-9]{32}$/.test(fields.upstream_http_x_panicless_ref || "") &&
            (denial || (success && claim === "allow"));
        const outcome = !valid ? "u" : op.expected[index] !== claim ? "x" : denial ? "d" : "a";
        fields.pl_mark = [op.index,valid ? index+1 : 0,outcome,fields.pl_would].join(".");
        if (mode === "observe") return;
        const id = identity(r,op);
        if (!id) return;
        const now = Date.now();
        // Only a verified session-specific application denial can start a pause.
        const denied = outcome === "d" && r.status === 403;
        track(id, now, 3, denied, success);
        track(id, now, 2, denied, success);
    } catch (_) {
        r.variables.pl_mark = "0.0.u.0";
    }
}

function sample(r) {
    return mode[0] + "." + confirmed.length + "." + r.variables.pl_mark;
}

export default {check,record,sample};
