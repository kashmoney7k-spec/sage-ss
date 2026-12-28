import { Database } from "bun:sqlite";
import worker from "./worker.js";

const db = new Database(":memory:");
function prep(sql) {
  const make = (args) => ({
    run: () => { const info = db.prepare(sql).run(...args); return { success: true, meta: { changes: info.changes } }; },
    first: () => { const row = db.prepare(sql).get(...args); return row == null ? null : row; },
    all: () => ({ results: db.prepare(sql).all(...args) })
  });
  return {
    bind: (...a) => make(a),
    run: () => make([]).run(),
    first: () => make([]).first(),
    all: () => make([]).all()
  };
}
const env = { STAFF_KEY: "teststaffkey123", DB: { prepare: prep } };
const base = "https://x.test";
async function call(method, path, opts) {
  opts = opts || {};
  const headers = {};
  if (opts.key) headers["x-staff-key"] = opts.key;
  if (opts.body) headers["content-type"] = "application/json";
  const res = await worker.fetch(new Request(base + path, { method, headers, body: opts.body ? JSON.stringify(opts.body) : undefined }), env, {});
  const txt = await res.text();
  let data = null;
  try { data = JSON.parse(txt); } catch { data = txt; }
  return { status: res.status, data };
}
let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; console.log("PASS " + name); }
  else { fail++; console.log("FAIL " + name + " " + JSON.stringify(extra).slice(0, 300)); }
}

let r = await call("GET", "/");
check("dashboard html", r.status === 200 && String(r.data).includes("Staff Dashboard"), r.status);
check("dashboard has scan url", String(r.data).includes("var SCAN_URL = 'https://raw.githubusercontent.com/kashmoney7k-spec/sage-ss/main/SageSS.ps1'"), "");
check("dashboard no placeholder left", !String(r.data).includes("__SCAN_URL__"), "");
check("dashboard no stray concat", !String(r.data).includes("+ SCAN_URL +"), "");
{
  const m = String(r.data).match(/<script>([\s\S]*)<\/script>/);
  let synOk = false; let synErr = '';
  try { new Function(m[1]); synOk = true; } catch (e) { synErr = e.message; }
  check("dashboard script parses", synOk && !!m, synErr);
}
r = await call("GET", "/api/pins");
check("list no key 401", r.status === 401, r);
r = await call("GET", "/api/pins", { key: "wrong" });
check("list wrong key 401", r.status === 401, r);
r = await call("POST", "/api/pins", { key: "teststaffkey123", body: { note: "Alice" } });
check("create pin", r.status === 200 && /^[A-HJ-NP-Z2-9]{8}$/.test(r.data.pin), r);
const pin = r.data.pin;
r = await call("GET", "/api/pin?pin=" + pin);
check("pin valid", r.data.valid === true && r.data.used === false, r);
r = await call("GET", "/api/pin?pin=ZZZZZZZZ");
check("pin invalid", r.data.valid === false, r);
r = await call("POST", "/api/upload", { body: { pin: "ZZZZZZZZ", report: "x" } });
check("upload bad pin 404", r.status === 404, r);
r = await call("POST", "/api/upload", { body: { pin: pin.toLowerCase(), report: "hello report", verdict: "EVIDENCE FOUND", highs: 3, warns: 2, pc: "PC1", user: "U", version: "1.8.0" } });
check("upload ok", r.status === 200 && r.data.ok === true, r);
r = await call("POST", "/api/upload", { body: { pin, report: "again" } });
check("upload again 409", r.status === 409, r);
r = await call("GET", "/api/pin?pin=" + pin);
check("pin used", r.data.valid === true && r.data.used === true, r);
r = await call("GET", "/api/pins", { key: "teststaffkey123" });
check("list has scan", r.data.scans.length === 1 && r.data.scans[0].pin === pin && r.data.scans[0].verdict === "EVIDENCE FOUND" && r.data.scans[0].report === undefined, r);
r = await call("GET", "/api/report?pin=" + pin, { key: "teststaffkey123" });
check("report returned", r.data.scan.report === "hello report" && r.data.scan.highs === 3, r);
r = await call("GET", "/api/report?pin=" + pin);
check("report needs key", r.status === 401, r);
r = await call("DELETE", "/api/pins?pin=" + pin, { key: "teststaffkey123" });
check("delete ok", r.status === 200, r);
r = await call("GET", "/api/pins", { key: "teststaffkey123" });
check("list empty after delete", r.data.scans.length === 0, r);
console.log("RESULT pass=" + pass + " fail=" + fail);
process.exit(fail ? 1 : 0);
