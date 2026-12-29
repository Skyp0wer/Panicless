// Separate Unix listener, never reached through the storefront. One nginx worker.
// Only fixed-size digests and their original deadlines travel to the next worker.
const stores = ["myshop_exports", "myshop_orders", "pl_limits"];
const maximum = 16384;

function valid(key, value, generic) {
    if (!(generic ? /^[23]:[0-9a-f]{64}$/ : /^[0-9a-f]{64}$/).test(key)) throw Error();
    const expiry = generic ? "until" : "expires";
    const limit = generic ? Number(key[0]) : 3;
    const row = JSON.parse(value);
    if (Object.keys(row).length !== 3 || !Number.isSafeInteger(row.start) ||
        !Number.isSafeInteger(row[expiry]) || !Number.isInteger(row.count) ||
        row.count < 1 || row.count > limit || row[expiry] <= row.start ||
        row[expiry] - row.start > 45000 || row.start > Date.now()) throw Error();
    return row[expiry];
}

function snapshot() {
    const data = {v: 1, sent: ngx.shared.myshop_frames.get("sent") || 0};
    stores.forEach(name => {
        const rows = ngx.shared[name].items(maximum + 1);
        if (rows.length > maximum) throw Error();
        data[name] = rows.filter(pair => valid(pair[0], pair[1], name === "pl_limits") > Date.now());
    });
    return JSON.stringify(data);
}

function install(data) {
    if (data.v !== 1 || Object.keys(data).length !== 5 ||
        !Number.isSafeInteger(data.sent) || data.sent < 0) throw Error();
    stores.forEach(name => {
        const rows = data[name];
        if (!Array.isArray(rows) || rows.length > maximum) throw Error();
        // This is the inactive destination only. An error aborts the selection.
        const dict = ngx.shared[name];
        dict.clear();
        rows.forEach(pair => {
            const key = pair[0], value = pair[1];
            const remaining = valid(key, value, name === "pl_limits") - Date.now();
            if (remaining > 0) dict.set(key, value, remaining);
        });
        // Never silently accept truncation or eviction on a smaller destination.
        rows.forEach(pair => {
            const key = pair[0], value = pair[1];
            if (dict.get(key) !== value && valid(key, value, name === "pl_limits") > Date.now()) {
                throw Error();
            }
        });
    });
    ngx.shared.myshop_frames.set("sent", data.sent);
    if (ngx.shared.myshop_frames.get("sent") !== data.sent) throw Error();
}

function transfer(r) {
    try {
        if (r.method === "GET") return r.return(200, snapshot());
        if (r.method === "POST") {
            install(JSON.parse(r.requestText));
            return r.return(200, "ok");
        }
    } catch (_) {
        return r.return(503);
    }
    return r.return(405);
}

export default {transfer};
