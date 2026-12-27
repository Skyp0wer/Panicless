// Offline contract checks for the exact njs policy. Real NGINX is also exercised by traffic-test.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const source = readFileSync(new URL("../examples/myshop/live/waf/export.js", import.meta.url));
const { default: guard } = await import("data:text/javascript;base64," + source.toString("base64"));
const ram = new Map();
let now = 100000;
Date.now = () => now;
globalThis.ngx = {shared: {myshop_exports: {
    get: k => ram.get(k)?.value,
    set: (k, value, ttl) => {
        assert.match(k, /^[a-f0-9]{64}$/);
        assert.ok(ttl > 0 && ttl <= 30000);
        ram.set(k, {value, ttl});
    }
}}};
const a = "myshop_session=" + "abcd0123".repeat(8);
const b = "myshop_session=" + "b".repeat(43);
const req = (session = a) => ({
    method: "GET", uri: "/api/orders/export", rawHeadersIn: [["cookie", session]],
    variables: {}, headersOut: {}, status: 0,
    decline() { this.next = true; },
    return(status, body) { this.status = status; this.body = body; }
});
function denied(r = req()) {
    r.status = 403;
    r.variables = {upstream_status:"403", upstream_http_x_decision:"deny",
                   upstream_http_x_evidence_id:"c".repeat(32)};
    return r;
}
function pass(r) {
    guard.check(r);
    assert.ok(r.next);
    assert.deepEqual(r.headersOut, {});
}
function pause(seconds) {
    const r = req();
    guard.check(r);
    assert.equal(r.status, 429);
    assert.equal(r.headersOut["Retry-After"], String(seconds));
    assert.equal(r.headersOut["Cache-Control"], "no-store");
    assert.equal(r.variables.myshop_paused, "1");
    assert.equal(r.next, undefined);
    guard.record(r);
}
delete process.env.MYSHOP_ORDER_GUARD;
process.env.MYSHOP_EXPORT_GUARD = "enforce";
assert.equal(guard.pulse(), "guardon");
for (const status of [200, 401, 429, 500, 503]) {
    const r = denied();
    r.status = status;
    guard.record(r);
}
for (const override of [{upstream_status:""}, {upstream_status:"401"},
                        {upstream_http_x_evidence_id:""}, {upstream_http_x_decision:"allow"}]) {
    const r = denied();
    Object.assign(r.variables, override);
    guard.record(r);
}
const ambiguous = [req(""), req("myshop_session=x"), req(a + "; " + b),
                   req("myshop_session=" + "A".repeat(64)), req(a.slice(0, -1)), req(a + "a"),
                   {...req(), rawHeadersIn: [["cookie", a], ["Cookie", b]]},
                   {...req(), rawHeadersIn: []}];
for (const r of ambiguous) guard.record(denied(r));
assert.equal(ram.size, 0);

// A running demo keeps its old sessions through a protection update.
for (let i=0; i<3; i++) guard.record(denied(req(b)));
const previous = req(b);
guard.check(previous);
assert.equal(previous.status, 429);
pass(req(a));
ram.clear();

// The three refusals must belong to a single fixed interval.
guard.record(denied());
now += 29999;
guard.record(denied());
now += 1;
guard.record(denied());
pass(req());
guard.record(denied());
pass(req());
guard.record(denied(req("other=1; " + a)));
assert.equal(ram.size, 1);
assert.ok(!JSON.stringify([...ram]).includes(a));
pause(15);
pass(req(b));
for (const r of ambiguous) pass(r);
for (const uri of ["/", "/api/products", "/api/orders", "/api/logout", "/api/me"]) {
    pass({...req(), uri});
}
pass({...req(), method: "POST"});
now += 2400;
guard.record(denied());  // in-flight duplicate, must not move the deadline
pause(13);
now += 12599;
pause(1);
now += 1;
pass(req());
guard.record(denied());
pass(req());
for (const mode of ["off", "", "unexpected"]) {
    process.env.MYSHOP_EXPORT_GUARD = mode;
    assert.equal(guard.pulse(), "guardoff");
    for (let i = 0; i < 4; ++i) guard.record(denied());
    pass(req());
}
process.env.MYSHOP_EXPORT_GUARD = "enforce";
pass(req());
ngx.shared.myshop_exports.get = () => { throw new Error("unavailable"); };
pass(req());
guard.record(denied());

// Re-enable a separate in-memory store without touching the old CSV cache.
const separate = new Map();
ngx.shared.myshop_orders = {
    get: k => separate.get(k)?.value,
    delete: k => separate.delete(k),
    set: (k, value, ttl) => {
        assert.match(k, /^[a-f0-9]{64}$/);
        assert.ok(ttl > 0 && ttl <= 30000);
        separate.set(k, {value, ttl});
    }
};
process.env.MYSHOP_ORDER_GUARD = "enforce";
assert.equal(guard.pulse(), "pall");
const invalid = '{"product_id":1,"quantity":0}';
const corrected = '{"product_id":1,"quantity":1}';
const list = (session=a) => ({...req(session), uri:"/api/orders", variables:{request_uri:"/api/orders"}});
const order = (text=invalid, session=a) => ({
    ...list(session), method:"POST",
    headersIn: {"Content-Type":"application/json","Content-Length":String(Buffer.byteLength(text))},
    async readRequestArrayBuffer() { return new TextEncoder().encode(text).buffer; }
});
async function upstream(r, status, actual=status) {
    await guard.check(r);
    assert.ok(r.next);
    r.status=status;
    r.variables.upstream_status=String(actual);
    guard.record(r);
}
async function held(r, kind, seconds=15) {
    await guard.check(r);
    assert.equal(r.status,429);
    assert.equal(r.next,undefined);
    assert.equal(r.variables.myshop_paused,"1");
    assert.equal(r.headersOut["Retry-After"], String(seconds));
    assert.equal(r.headersOut["Cache-Control"], "no-store");
    assert.equal(r.headersOut["X-Panicless-Guard"],kind+"-cooldown");
    guard.record(r);
}
for (const status of [200,401,403,429,500,502]) await upstream(order(),status);
for (const status of [403,404,422,429,500]) await upstream(list(),status);
for (const r of [list(""),list(a+"; "+b),{...list(),variables:{request_uri:"/api/orders?q=1"}}]) {
    await upstream(r,401);
}
for (const body of [order(invalid,""),order(invalid,a+"; "+b),order("x".repeat(1025)),
                    {...order(),headersIn: {}},{...order(),readRequestArrayBuffer:()=>{throw Error()}}]) {
    await upstream(body,422);
}
for (const [k,v] of [["Content-Length","1"],["Content-Type","text/plain"],
                     ["Content-Encoding","gzip"],["Transfer-Encoding","chunked"]]) {
    const r=order();
    r.headersIn[k]=v;
    await upstream(r,422);
}
await upstream(order(),422,200);
await upstream(list(),401,"");
assert.equal(separate.size,0);

for (const status of [422,404]) {
    separate.clear();
    for(let i=0;i<3;i++) {
        await upstream(order(),status);
        await upstream(list(),401);
    }
    await held(order(),"checkout");
    await held(list(),"orders");
    assert.equal(separate.size,2);
    for(const text of [a,invalid,"quantity","product_id"]) {
        assert.equal(JSON.stringify([...separate]).includes(text),false);
    }
    await upstream(order(corrected),201);
    await upstream(order(invalid,b),422);
    await upstream(list(b),200);
    await upstream({...list(),uri:"/api/login",method:"POST"},200);
    await upstream({...list(),uri:"/api/logout",method:"POST"},200);
    now+=14001;
    await held(order(),"checkout",1);
    await held(list(),"orders",1);
    now+=999;
    await upstream(order(),status);
    await upstream(list(),401);
    now+=30000;
}
// An accepted request resets only the counter associated with this exact operation.
for(let i=0;i<2;i++) await upstream(order(),422);
await upstream(order(),201);
for(let i=0;i<3;i++) await upstream(order(),422);
await held(order(),"checkout");
process.env.MYSHOP_ORDER_GUARD="off";
assert.equal(guard.pulse(),"pcsv");
for(let i=0;i<5;i++) {
    await upstream(order(),422);
    await upstream(list(),401);
}
process.env.MYSHOP_EXPORT_GUARD="off";
assert.equal(guard.pulse(),"pnone");
process.env.MYSHOP_ORDER_GUARD="enforce";
assert.equal(guard.pulse(),"porders");
ngx.shared.myshop_orders.get=()=>{throw Error("unavailable")};
await upstream(order(),422);
await upstream(list(),401);
