import { Database } from "bun:sqlite";
import worker from "./worker.js";

const dbfile = process.env.DB_FILE || ":memory:";
const db = new Database(dbfile);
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

if (process.env.CREATE_PIN) {
  const res = await worker.fetch(new Request("http://x/api/pins", {
    method: "POST",
    headers: { "x-staff-key": "teststaffkey123", "content-type": "application/json" },
    body: JSON.stringify({ note: "tester" })
  }), env, {});
  const d = await res.json();
  console.log("PIN=" + d.pin);
  process.exit(0);
}

const port = parseInt(process.env.PORT || "8791", 10);
Bun.serve({
  port,
  hostname: "127.0.0.1",
  fetch(req) { return worker.fetch(req, env, {}); }
});
console.log("LISTENING " + port);
