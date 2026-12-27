// Standalone Node.js adapter. No network or bundled dependencies.
import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";

const MAX_LINE = 512;
const slots = new Map(Object.entries({
  home: "home", read: "catalog", session: "session", login: "login",
  logout: "logout", list: "orders", write: "checkout", export: "export", other: "other"
}));
const operationName = /^[a-z][a-z0-9_-]{0,23}(?:\.[a-z][a-z0-9_-]{0,23}){0,2}$/;
const roleName = /^[a-z][a-z0-9_-]{0,31}$/;

export function row(action, status, elapsed_ms) {
  if (!slots.has(action) || !Number.isInteger(status) || status < 100 || status > 599 ||
      !Number.isInteger(elapsed_ms) || elapsed_ms < 0 || elapsed_ms > 86400000) {
    throw new TypeError("Invalid event");
  }
  return JSON.stringify({action: slots.get(action), status, upstream: true, elapsed_ms}) + "\n";
}

export function decisionHeaders(operation, role, decision, status) {
  if (typeof operation !== "string" || !operationName.test(operation) ||
      typeof role !== "string" || !roleName.test(role) || !Number.isInteger(status) ||
      !((decision === "allow" && status >= 200 && status < 300) ||
        (decision === "deny" && (status === 401 || status === 403)))) {
    throw new TypeError("Invalid application decision");
  }
  return {"X-Panicless-Action": operation, "X-Panicless-Role": role,
          "X-Panicless-Decision": decision, "X-Panicless-Ref": randomBytes(16).toString("hex")};
}

// Call with the server's chosen action, never req.url or a client header.
export function observe(response, action, sink) {
  if (!slots.has(action) || typeof sink !== "function") throw new TypeError("Invalid registration");
  const started = performance.now();
  response.once("finish", () => {
    try {
      const result = sink(row(action, response.statusCode, Math.floor(performance.now()-started)));
      if (result && typeof result.catch === "function") result.catch(() => {});
    } catch { /* Missing telemetry cannot undo a write or change a response. */ }
  });
}

export function envelope({project,environment,ingress,deployment,build}, event) {
  const valid = value => typeof value === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}$/.test(value);
  if (!["web","onion"].includes(ingress) || ![project,environment,deployment,build].every(valid)) {
    throw new TypeError("Invalid deployment labels");
  }
  if (Buffer.isBuffer(event) && event.length <= MAX_LINE + 1) event = event.toString("utf8");
  if (typeof event !== "string" || event.length > MAX_LINE + 1) {
    throw new TypeError("Expected one bounded SDK event");
  }
  const line = event.endsWith("\n") ? event.slice(0, -1) : event;
  // This flat schema permits no colon in a name or value. Check the original
  // tokens before JSON.parse can merge duplicate names or round a decimal.
  if (Buffer.byteLength(line) > MAX_LINE || line.includes("\n") ||
      line.split(":").length !== 5 || /:\s*-?\d+[.eE]/.test(line)) {
    throw new TypeError("Expected four SDK fields with integer counters");
  }
  const parsed = JSON.parse(line);
  if (!parsed || !["action","status","upstream","elapsed_ms"].every(k => Object.hasOwn(parsed,k))) {
    throw new TypeError("Expected an SDK event");
  }
  const kind = Array.from(slots.keys()).find(key => slots.get(key) === parsed.action);
  if (!kind || parsed.upstream !== true || Object.keys(parsed).length !== 4) {
    throw new TypeError("Expected an SDK event");
  }
  const checked = JSON.parse(row(kind,parsed.status,parsed.elapsed_ms));
  return JSON.stringify({project,environment,deployment,build,ingress,event:checked})+"\n";
}
