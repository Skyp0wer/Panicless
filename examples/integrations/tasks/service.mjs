// An independent Node.js project board. Synthetic accounts and in-memory state only.
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { decisionHeaders, observe } from "./panicless.mjs";

const { routes } = JSON.parse(readFileSync(new URL("./routes.json",import.meta.url)));
const sessions = new Map(), tasks = [];
const roles = ["reader", "editor", "owner"];

function send(res, status, value, headers = {}) {
  const csv = typeof value === "string";
  res.writeHead(status, {"Content-Type": csv ? "text/csv" : "application/json",
                         "Cache-Control":"no-store", ...headers});
  res.end(csv ? value : JSON.stringify(value));
}

function session(req) {
  const found = (req.headers.cookie || "").split(";").map(x => x.trim())
                    .filter(x => /^tasks_session=[A-Za-z0-9_-]{43}$/.test(x));
  return found.length === 1 ? found[0].split("=")[1] : "";
}

async function content(req) {
  let total = 0;
  const chunks = [];
  for await (const chunk of req) {
    total += chunk.byteLength;
    if (total > 1024) throw new RangeError();
    chunks.push(chunk);
  }
  const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!value || Array.isArray(value) || typeof value !== "object") throw new TypeError();
  return value;
}

function record(res, operation, role, status, value) {
  const decision = status === 403 ? "deny" : "allow";
  const headers = decisionHeaders(operation,role,decision,status);
  const event = {operation,role,decision,status,ref:headers["X-Panicless-Ref"]};
  appendFileSync("/tmp/decisions.jsonl",JSON.stringify(event)+"\n");
  send(res,status,value,headers);
}

async function run(req, res) {
  const path = req.url.split("?")[0];
  if (req.method === "GET" && path === "/health") return send(res,200,{ok:true});
  if (req.method === "GET" && path === "/openapi") {
    const paths = {};
    for (const route of routes) {
      paths[route.path] ??= {};
      paths[route.path][route.method.toLowerCase()] = {
        operationId: route.operation, responses: {default:{description:"Local application result"}}
      };
    }
    return send(res,200,{openapi:"3.1.0", info:{title:"Tasks",version:"1"},paths});
  }
  const route = routes.find(r => r.method === req.method && r.path === path);
  if (!route) return send(res,404,{});
  observe(res,route.action,line => appendFileSync("/tmp/events.jsonl",line));
  const cookie = session(req);
  if (route.operation === "tasks.login") {
    const data = await content(req);
    if (!roles.includes(data.role)) return send(res,422,{});
    sessions.delete(cookie);
    if (sessions.size >= 128) return send(res,503,{});
    const token = randomBytes(32).toString("base64url");
    sessions.set(token,data.role);
    return send(res,200,{role:data.role},{"Set-Cookie":
      "tasks_session="+token+"; Path=/; Max-Age=900; HttpOnly; SameSite=Strict"});
  }
  if (route.operation === "tasks.projects") return send(res,200,{projects:["atlas"]});
  const role = sessions.get(cookie);
  if (!role) return send(res,401,{});
  if (route.operation === "tasks.list") return send(res,200,tasks);
  if (route.operation === "tasks.export") {
    if (role !== "owner") return record(res,route.operation,role,403,{});
    const csv = "id,done\n"+tasks.map(t => t.id+","+t.done+"\n").join("");
    return record(res,route.operation,role,200,csv);
  }
  if (role === "reader") return record(res,route.operation,role,403,{});
  const body = await content(req);
  if (route.operation === "tasks.create") {
    if (typeof body.title !== "string" || !body.title.trim() || body.title.length > 64 ||
        tasks.length >= 100) return send(res,422,{});
    const task = {id:tasks.length+1,title:body.title,done:false};
    tasks.push(task);
    return record(res,route.operation,role,201,task);
  }
  if (route.operation === "tasks.complete") {
    const task = tasks.find(t => t.id === body.id);
    if (!task) return send(res,404,{});
    task.done = true;
    return record(res,route.operation,role,200,task);
  }
  send(res,404,{});
}

createServer((req,res) => run(req,res).catch(() => {
  if (!res.headersSent) send(res,400,{});
})).listen(8000,"0.0.0.0");
