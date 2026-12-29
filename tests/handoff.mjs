// Read the deployed njs module unchanged. Exercise all three short-lived stores.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const source = readFileSync(new URL("../panicless/stack/handoff.js", import.meta.url));
const {default: guard} = await import("data:text/javascript;base64," + source.toString("base64"));
let now = 100000;
Date.now = () => now;
const key = (n) => n.toString(16).padStart(64, "0");
const stores = ["myshop_exports", "myshop_orders", "pl_limits"];

class Dict {
    values = new Map();
    ttl = new Map();
    max = Infinity;
    items(limit) { return [...this.values].slice(0,limit); }
    get(k) { return this.values.get(k); }
    set(k,v,ttl) {
        if (this.values.size < this.max) {
            this.values.set(k,v);
            this.ttl.set(k,ttl);
        }
    }
    clear() { this.values.clear(); this.ttl.clear(); }
}
function create() {
    return Object.fromEntries([...stores,"myshop_frames"].map(name => [name,new Dict()]));
}
function issue(shared, method, data, expected) {
    globalThis.ngx = {shared};
    const request = {method, requestText:data,
        return(code,body) {this.code = code; this.body = body;}};
    guard.transfer(request);
    assert.equal(request.code,expected);
    return request.body;
}
const old = create();
old.myshop_frames.set("sent",874);
for (let n=1; n<=1300; ++n) {
    old.myshop_exports.set(key(n), JSON.stringify({start:93000,expires:108000,count:3}));
}
old.myshop_orders.set(key(65), JSON.stringify({start:88000,expires:118000,count:2}));
old.myshop_orders.set(key(66), JSON.stringify({start:86000,expires:101000,count:3}));
old.pl_limits.set("2:"+key(1), JSON.stringify({start:90000,until:105000,count:2}));
old.pl_limits.set("3:"+key(1), JSON.stringify({start:90000,until:120000,count:2}));
const data = issue(old,"GET",null,200);
assert.equal(JSON.parse(data).myshop_exports.length,1300);
const next = create();
next.pl_limits.set("2:"+key(9),"stale");
now += 1500;
assert.equal(issue(next,"POST",data,200),"ok");
assert.equal(next.myshop_frames.get("sent"),874);
assert.equal(next.myshop_exports.values.size,1300);
assert.equal(next.myshop_orders.values.size,1);
assert.equal(next.pl_limits.values.size,2);
assert.equal(next.myshop_exports.ttl.get(key(1300)),6500);
assert.equal(next.myshop_orders.ttl.get(key(65)),16500);
assert.equal(next.pl_limits.ttl.get("2:"+key(1)),3500);
assert.equal(next.pl_limits.ttl.get("3:"+key(1)),18500);
assert.equal(old.myshop_orders.values.size,2);
const small = create();
small.myshop_exports.max = 1299;
issue(small,"POST",data,503);
for (const invalid of ["", "[]","null","{", ...[
    {v:2}, {sent:-1}, {sent:0.1}, {sent:true}, {sent:Number.MAX_SAFE_INTEGER+1},
    {extra:"value"}, {myshop_orders:[["invalid","{}"]]},
    {myshop_orders:[[key(1),JSON.stringify({start:now,count:0,expires:now+42000})]]},
    {pl_limits:[["2:"+key(1),JSON.stringify({start:now,count:3,until:now+1000})]]},
    {pl_limits:[["2:"+key(1),JSON.stringify({start:now,count:1,until:now+90000})]]},
    {pl_limits:[["2:"+key(1),JSON.stringify({start:now,count:1,until:now+2000,id:1})]]},
].map(v=>JSON.stringify({...JSON.parse(data),...v}))]) {
    issue(create(),"POST",invalid,503);
}
issue(old,"PUT",null,405);
now = 120001;
const returned = create();
issue(returned,"POST",data,200);
for (const name of stores) assert.equal(returned[name].values.size,0);
old.myshop_orders.set("non-digest","{}");
issue(old,"GET",null,503);
