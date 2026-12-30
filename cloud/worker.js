// SageSS PIN dashboard - Cloudflare Worker + D1.
// Staff open the site, type the staff key, make a scan PIN, and give the
// player the scan command. The scanner uploads the report with that PIN.
//
// Bindings: DB (D1 database), secret STAFF_KEY.
// Extra staff keys are made from the dashboard (table staff_keys). Each extra key
// sees only the scans made with that key. The main STAFF_KEY and VIEW_KEY see all
// scans without an owner (the old ones) and the free scans.

const SITE_URL = 'https://sage.sagess.workers.dev';
const SCAN_URL = SITE_URL + '/SageSS.ps1';
const RAW_SCRIPT_URL = 'https://raw.githubusercontent.com/kashmoney7k-spec/sage-ss/main/SageSS.ps1';
const RAW_SITE_URL = 'https://cdn.jsdelivr.net/gh/kashmoney7k-spec/sage-ss@13575e937d0f3976f924f44c2be40fad3bb49c4e/docs/index.html';
const PIN_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const PIN_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const REPORT_MAX_CHARS = 1000000;
const VERDICTS = ['EVIDENCE FOUND', 'NEEDS MANUAL REVIEW', 'NO CHEAT EVIDENCE FOUND'];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let r = 0;
  for (let i = 0; i < ea.length; i++) r |= ea[i] ^ eb[i];
  return r === 0;
}

function makePin() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let pin = '';
  for (let i = 0; i < 8; i++) pin += PIN_CHARS[bytes[i] % PIN_CHARS.length];
  return pin;
}

function cleanPin(pin) {
  return String(pin || '').trim().toUpperCase();
}

function pinFormatOk(pin) {
  return /^[A-HJ-NP-Z2-9]{8}$/.test(pin);
}

const freeReady = new WeakMap();
function ensureFreeSchema(env) {
  const db = env.DB;
  if (!freeReady.has(db)) {
    freeReady.set(db, (async function () {
      await db.prepare(
        'CREATE TABLE IF NOT EXISTS free_scans (' +
        'mid TEXT PRIMARY KEY, ' +
        'used_at TEXT NOT NULL, ' +
        'verdict TEXT, ' +
        'highs INTEGER, ' +
        'warns INTEGER, ' +
        'pc TEXT, ' +
        'username TEXT, ' +
        'player TEXT, ' +
        'scanner_version TEXT, ' +
        'ip TEXT, ' +
        'report TEXT)'
      ).run();
      try { await db.prepare('ALTER TABLE free_scans ADD COLUMN player TEXT').run(); } catch (e) { }
      await db.prepare(
        'CREATE TABLE IF NOT EXISTS players (' +
        'username TEXT PRIMARY KEY, ' +
        'token TEXT NOT NULL UNIQUE, ' +
        'pw_salt TEXT NOT NULL, ' +
        'pw_hash TEXT NOT NULL, ' +
        'created_at TEXT NOT NULL)'
      ).run();
    })());
  }
  return freeReady.get(db);
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function makeToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function randomHex(n) {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function makeSalt() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

async function hashPassword(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' }, key, 256);
  return bytesToHex(new Uint8Array(bits));
}

function escapeRegex(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function scrubReport(report, pc, user) {
  // Remove personal info from a report before it is stored or shown: names, paths, IPs, emails.
  let t = String(report || '');
  t = t.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email]');
  const full = String(user || '').trim();
  const uname = full.split('\\').pop();
  const dom = full.split('\\')[0];
  [full, pc, dom, uname].forEach(function (n) {
    const v = String(n || '').trim();
    if (v.length >= 3) t = t.replace(new RegExp('(?<![A-Za-z0-9_])' + escapeRegex(v) + '(?![A-Za-z0-9_])', 'gi'), '[hidden]');
  });
  t = t.replace(/([A-Za-z]:\\Users\\)[^\\\s"'<>|]+/gi, '$1[user]');
  t = t.replace(/\bUsers\\[^\\\s"'<>|]+/gi, 'Users\\[user]');
  t = t.replace(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, '[mac]');
  t = t.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[ip]');
  t = t.replace(/(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})*::(?:[0-9A-Fa-f]{0,4}:?){0,7}(?![\w:])/g, '[ip]');
  return t;
}

function cleanUsername(v) {
  return String(v || '').trim().toLowerCase();
}

async function getPlayerByToken(env, token) {
  const t = String(token || '').trim().toLowerCase();
  if (!/^[a-f0-9]{32,64}$/.test(t)) return null;
  const row = await env.DB.prepare('SELECT username, token FROM players WHERE token = ?').bind(t).first();
  return row || null;
}

function cleanMid(v) {
  const s = String(v || '').trim().toLowerCase();
  return /^[a-f0-9]{16,64}$/.test(s) ? s : '';
}

const schemaReady = new WeakMap();
function ensureSchema(env) {
  const db = env.DB;
  if (!schemaReady.has(db)) {
    schemaReady.set(db, db.prepare(
      'CREATE TABLE IF NOT EXISTS scans (' +
      'pin TEXT PRIMARY KEY, ' +
      "note TEXT NOT NULL DEFAULT '', " +
      'created_at TEXT NOT NULL, ' +
      'uploaded_at TEXT, ' +
      'verdict TEXT, ' +
      'highs INTEGER, ' +
      'warns INTEGER, ' +
      'pc TEXT, ' +
      'username TEXT, ' +
      'scanner_version TEXT, ' +
      'ip TEXT, ' +
      'report TEXT, ' +
      'owner TEXT)'
    ).run());
  }
  return schemaReady.get(db);
}

// One-time schema fix for tables made before extra staff keys: an owner column
// on scans and a table for the extra staff keys (hashes only).
const staffReady = new WeakMap();
function ensureStaffSchema(env) {
  const db = env.DB;
  if (!staffReady.has(db)) {
    staffReady.set(db, (async function () {
      try { await db.prepare('ALTER TABLE scans ADD COLUMN owner TEXT').run(); } catch (e) { }
      await db.prepare(
        'CREATE TABLE IF NOT EXISTS staff_keys (' +
        'id TEXT PRIMARY KEY, ' +
        'key_hash TEXT NOT NULL, ' +
        'note TEXT NOT NULL DEFAULT \'\', ' +
        'created_at TEXT NOT NULL)'
      ).run();
    })());
  }
  return staffReady.get(db);
}

async function sha256Hex(text) {
  const bits = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(bits));
}

// Works out who is asking from the x-staff-key header.
// role: 'full' (make and delete scans) or 'view' (read only).
// owner: 'main' for STAFF_KEY and VIEW_KEY, or the id of an extra staff key.
// main: true only for STAFF_KEY and VIEW_KEY.
async function getStaff(request, env) {
  const k = request.headers.get('x-staff-key') || '';
  if (env.STAFF_KEY && env.STAFF_KEY.length >= 8 && safeEqual(k, env.STAFF_KEY)) return { role: 'full', owner: 'main', main: true };
  if (env.VIEW_KEY && env.VIEW_KEY.length >= 8 && safeEqual(k, env.VIEW_KEY)) return { role: 'view', owner: 'main', main: true };
  if (k.length >= 16) {
    const id = await env.DB.prepare('SELECT id FROM staff_keys WHERE key_hash = ?').bind(await sha256Hex(k)).first();
    if (id) return { role: 'full', owner: String(id.id), main: false };
  }
  return null;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === '/' && request.method === 'GET') {
    // Public website page. The page source lives in docs/index.html in the repo.
    try {
      const up = await fetch(RAW_SITE_URL, { cf: { cacheTtl: 60, cacheEverything: true } });
      if (up.ok) return new Response(await up.text(), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
    } catch (e) { }
    return new Response('<!doctype html><title>SageSS</title><p>SageSS is online. The page did not load. Try again in a minute.</p>', { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
  if ((path === '/staff' || path === '/staff/') && request.method === 'GET') {
    return new Response(DASHBOARD_HTML.split('__SCAN_URL__').join(SCAN_URL), { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
  if (path === '/SageSS.ps1' && request.method === 'GET') {
    // Serve the scanner from this site, so the player line has no GitHub username.
    const upstream = await fetch(RAW_SCRIPT_URL, { cf: { cacheTtl: 60, cacheEverything: true } });
    if (!upstream.ok) return new Response('# SageSS script is not available right now. Try again in a minute.\n', { status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    const body = await upstream.text();
    return new Response(body, { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
  }
  if (path === '/favicon.ico') return new Response(null, { status: 204 });
  if (!path.startsWith('/api/')) return json({ error: 'Not found' }, 404);
  if (!env.DB) return json({ error: 'Server not set up: no database binding' }, 500);

  await ensureSchema(env);
  await ensureFreeSchema(env);
  await ensureStaffSchema(env);

  if (path === '/api/pin' && request.method === 'GET') {
    // Public: the scanner checks that the PIN is real before it starts.
    const pin = cleanPin(url.searchParams.get('pin'));
    if (!pinFormatOk(pin)) return json({ valid: false, used: false });
    const row = await env.DB.prepare('SELECT uploaded_at, created_at FROM scans WHERE pin = ?').bind(pin).first();
    if (!row) return json({ valid: false, used: false });
    const old = (Date.now() - Date.parse(row.created_at)) > PIN_MAX_AGE_MS;
    return json({ valid: !old, used: !!row.uploaded_at });
  }

  if (path === '/api/upload' && request.method === 'POST') {
    // Public but needs a real, unused PIN.
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const pin = cleanPin(body.pin);
    if (!pinFormatOk(pin)) return json({ error: 'PIN not found. Ask staff for a new PIN.' }, 404);
    const row = await env.DB.prepare('SELECT pin, created_at, uploaded_at FROM scans WHERE pin = ?').bind(pin).first();
    if (!row) return json({ error: 'PIN not found. Ask staff for a new PIN.' }, 404);
    if (row.uploaded_at) return json({ error: 'This PIN was already used. Ask staff for a new PIN.' }, 409);
    if ((Date.now() - Date.parse(row.created_at)) > PIN_MAX_AGE_MS) return json({ error: 'This PIN is too old. Ask staff for a new PIN.' }, 410);
    const report = scrubReport(typeof body.report === 'string' ? body.report : '', body.pc, body.user);
    if (!report || report.length > REPORT_MAX_CHARS) return json({ error: 'Report is empty or too large' }, 400);
    let verdict = String(body.verdict || '');
    if (VERDICTS.indexOf(verdict) < 0) verdict = 'NEEDS MANUAL REVIEW';
    const highs = Math.max(0, Math.min(9999, parseInt(body.highs, 10) || 0));
    const warns = Math.max(0, Math.min(9999, parseInt(body.warns, 10) || 0));
    const cut = (v, n) => String(v == null ? '' : v).slice(0, n);
    const now = new Date().toISOString();
    const res = await env.DB.prepare(
      'UPDATE scans SET report = ?, uploaded_at = ?, verdict = ?, highs = ?, warns = ?, pc = ?, username = ?, scanner_version = ?, ip = ? WHERE pin = ? AND uploaded_at IS NULL'
    ).bind(report, now, verdict, highs, warns, '', '', cut(body.version, 20), '', pin).run();
    if (res && res.meta && res.meta.changes === 0) return json({ error: 'This PIN was already used. Ask staff for a new PIN.' }, 409);
    return json({ ok: true });
  }

  if (path === '/api/player/register' && request.method === 'POST') {
    // Public: make a player account. Needed for the free scan.
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const username = cleanUsername(body.username);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!/^[a-z0-9_]{3,20}$/.test(username)) return json({ error: 'Username: 3 to 20 letters, numbers or _' }, 400);
    if (password.length < 6 || password.length > 100) return json({ error: 'Password: 6 to 100 characters' }, 400);
    const found = await env.DB.prepare('SELECT username FROM players WHERE username = ?').bind(username).first();
    if (found) return json({ error: 'That username is taken.' }, 409);
    const salt = makeSalt();
    const hash = await hashPassword(password, salt);
    const token = makeToken();
    try {
      await env.DB.prepare('INSERT INTO players (username, token, pw_salt, pw_hash, created_at) VALUES (?, ?, ?, ?, ?)').bind(username, token, salt, hash, new Date().toISOString()).run();
    } catch (e) {
      return json({ error: 'That username is taken.' }, 409);
    }
    return json({ ok: true, username: username, token: token });
  }

  if (path === '/api/player/login' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const username = cleanUsername(body.username);
    const password = typeof body.password === 'string' ? body.password : '';
    const row = await env.DB.prepare('SELECT username, token, pw_salt, pw_hash FROM players WHERE username = ?').bind(username).first();
    if (!row) return json({ error: 'Wrong username or password.' }, 401);
    const hash = await hashPassword(password, row.pw_salt);
    if (!safeEqual(hash, row.pw_hash)) return json({ error: 'Wrong username or password.' }, 401);
    return json({ ok: true, username: row.username, token: row.token });
  }

  if (path === '/api/free' && request.method === 'GET') {
    // Public with a player token: has this PC already used its 1 free scan?
    const mid = cleanMid(url.searchParams.get('mid'));
    if (!mid) return json({ available: false, error: 'Bad PC id' }, 400);
    const player = await getPlayerByToken(env, url.searchParams.get('token'));
    if (!player) return json({ available: false, error: 'Wrong player token. Log in on the website again.' }, 401);
    const row = await env.DB.prepare('SELECT mid FROM free_scans WHERE mid = ?').bind(mid).first();
    return json({ available: !row, player: player.username });
  }

  if (path === '/api/free' && request.method === 'POST') {
    // Public with a player token: send the 1 free scan report for this PC.
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const player = await getPlayerByToken(env, body.token);
    if (!player) return json({ error: 'Wrong player token. Log in on the website again.' }, 401);
    const mid = cleanMid(body.mid);
    if (!mid) return json({ error: 'Bad PC id' }, 400);
    const report = scrubReport(typeof body.report === 'string' ? body.report : '', body.pc, body.user);
    if (!report || report.length > REPORT_MAX_CHARS) return json({ error: 'Report is empty or too large' }, 400);
    let verdict = String(body.verdict || '');
    if (VERDICTS.indexOf(verdict) < 0) verdict = 'NEEDS MANUAL REVIEW';
    const highs = Math.max(0, Math.min(9999, parseInt(body.highs, 10) || 0));
    const warns = Math.max(0, Math.min(9999, parseInt(body.warns, 10) || 0));
    const cut = (v, n) => String(v == null ? '' : v).slice(0, n);
    const now = new Date().toISOString();
    const found = await env.DB.prepare('SELECT mid FROM free_scans WHERE mid = ?').bind(mid).first();
    if (found) return json({ error: 'This PC already used its free scan. Ask staff for a scan code.' }, 409);
    try {
      await env.DB.prepare(
        'INSERT INTO free_scans (mid, used_at, verdict, highs, warns, pc, username, player, scanner_version, ip, report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).bind(mid, now, verdict, highs, warns, '', '', player.username, cut(body.version, 20), '', report).run();
    } catch (e) {
      return json({ error: 'This PC already used its free scan. Ask staff for a scan code.' }, 409);
    }
    return json({ ok: true });
  }

  // Everything below needs a staff key (full), the viewer key (read only) or an
  // extra staff key (full, own results only).
  const auth = await getStaff(request, env);
  if (!auth) return json({ error: 'Wrong staff key' }, 401);
  const full = auth.role === 'full';
  const main = auth.main;
  const owner = auth.owner;

  if (path === '/api/me' && request.method === 'GET') return json({ role: auth.role, main: main });

  if (path === '/api/pins' && request.method === 'GET') {
    const all = await env.DB.prepare("SELECT pin, note, created_at, uploaded_at, verdict, highs, warns, scanner_version FROM scans WHERE COALESCE(owner, 'main') = ? ORDER BY created_at DESC LIMIT 300").bind(owner).all();
    return json({ scans: all.results || [] });
  }

  if (path === '/api/report' && request.method === 'GET') {
    const pin = cleanPin(url.searchParams.get('pin'));
    const row = await env.DB.prepare('SELECT * FROM scans WHERE pin = ?').bind(pin).first();
    if (!row || (row.owner || 'main') !== owner) return json({ error: 'Scan not found' }, 404);
    // Never send personal info to the dashboard.
    row.ip = ''; row.pc = ''; row.username = ''; delete row.owner;
    row.report = scrubReport(row.report || '', '', '');
    return json({ scan: row });
  }

  // Free scans have no staff key owner: only the main staff key and the viewer key see them.
  if (!main && (path === '/api/free-list' || path === '/api/free-report' || path === '/api/free-scan')) {
    return json({ error: 'Free scans show only for the main staff key' }, 403);
  }

  if (path === '/api/free-list' && request.method === 'GET') {
    const all = await env.DB.prepare('SELECT mid, used_at, verdict, highs, warns, player, scanner_version FROM free_scans ORDER BY used_at DESC LIMIT 300').all();
    return json({ scans: all.results || [] });
  }

  if (path === '/api/free-report' && request.method === 'GET') {
    const mid = cleanMid(url.searchParams.get('mid'));
    if (!mid) return json({ error: 'Scan not found' }, 404);
    const row = await env.DB.prepare('SELECT * FROM free_scans WHERE mid = ?').bind(mid).first();
    if (!row) return json({ error: 'Scan not found' }, 404);
    // Never send personal info to the dashboard.
    row.ip = ''; row.pc = ''; row.username = '';
    row.report = scrubReport(row.report || '', '', '');
    return json({ scan: row });
  }

  // Making and deleting scans is for the full staff key only.
  if (!full) return json({ error: 'This key can only view results' }, 403);

  // Extra staff keys: only the main staff key can list, make and remove them.
  if (path === '/api/staff-keys' && (request.method === 'GET' || request.method === 'POST' || request.method === 'DELETE')) {
    if (!main) return json({ error: 'Only the main staff key can manage staff keys' }, 403);
    if (request.method === 'GET') {
      const all = await env.DB.prepare('SELECT id, note, created_at FROM staff_keys ORDER BY created_at DESC').all();
      return json({ keys: all.results || [] });
    }
    if (request.method === 'POST') {
      let body = {};
      try { body = await request.json(); } catch { }
      const note = String(body.note || '').trim().slice(0, 60);
      const key = randomHex(12);
      const id = randomHex(6);
      await env.DB.prepare('INSERT INTO staff_keys (id, key_hash, note, created_at) VALUES (?, ?, ?, ?)').bind(id, await sha256Hex(key), note, new Date().toISOString()).run();
      return json({ id: id, key: key, note: note });
    }
    const id = String(url.searchParams.get('id') || '').trim();
    if (!/^[a-f0-9]{6,32}$/.test(id)) return json({ error: 'Bad key id' }, 400);
    await env.DB.prepare('DELETE FROM scans WHERE owner = ?').bind(id).run();
    await env.DB.prepare('DELETE FROM staff_keys WHERE id = ?').bind(id).run();
    return json({ ok: true });
  }

  if (path === '/api/pins' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch { }
    const note = String(body.note || '').trim().slice(0, 60);
    let pin = '';
    for (let i = 0; i < 5; i++) {
      pin = makePin();
      try {
        await env.DB.prepare('INSERT INTO scans (pin, note, created_at, owner) VALUES (?, ?, ?, ?)').bind(pin, note, new Date().toISOString(), owner).run();
        return json({ pin: pin, note: note });
      } catch (e) { pin = ''; }
    }
    return json({ error: 'Could not make a PIN. Try again.' }, 500);
  }

  if (path === '/api/pins' && request.method === 'DELETE') {
    const pin = cleanPin(url.searchParams.get('pin'));
    if (!pinFormatOk(pin)) return json({ error: 'Bad PIN' }, 400);
    await env.DB.prepare("DELETE FROM scans WHERE pin = ? AND COALESCE(owner, 'main') = ?").bind(pin, owner).run();
    return json({ ok: true });
  }

  if (path === '/api/free-scan' && request.method === 'DELETE') {
    // Staff can reset a PC so it gets its free scan again.
    const mid = cleanMid(url.searchParams.get('mid'));
    if (!mid) return json({ error: 'Bad PC id' }, 400);
    await env.DB.prepare('DELETE FROM free_scans WHERE mid = ?').bind(mid).run();
    return json({ ok: true });
  }

  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env);
    } catch (e) {
      return json({ error: 'Server error: ' + (e && e.message ? e.message : 'unknown') }, 500);
    }
  }
};

const DASHBOARD_HTML = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SageSS Staff Dashboard</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #0e1116; color: #e6e9ef; font: 15px/1.5 "Segoe UI", system-ui, sans-serif; }
  header { padding: 18px 22px; border-bottom: 1px solid #232a35; background: #121722; }
  header h1 { margin: 0; font-size: 20px; letter-spacing: .5px; }
  header h1 span { color: #8b97a8; font-weight: 500; }
  main { max-width: 980px; margin: 0 auto; padding: 20px 16px 60px; }
  .card { background: #141a24; border: 1px solid #232a35; border-radius: 10px; padding: 18px; margin-bottom: 16px; }
  h2 { font-size: 16px; margin: 0 0 8px; }
  p { margin: 6px 0; color: #a9b4c4; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 10px; }
  .row.space { justify-content: space-between; margin-top: 0; }
  input { background: #0e131b; border: 1px solid #2d3746; color: #e6e9ef; border-radius: 7px; padding: 9px 11px; font: inherit; flex: 1 1 200px; }
  button { background: #2f6fed; color: #fff; border: 0; border-radius: 7px; padding: 9px 14px; font: inherit; font-weight: 600; cursor: pointer; }
  button:hover { background: #3c7cf5; }
  button.ghost { background: transparent; border: 1px solid #2d3746; color: #c4cedd; font-weight: 500; }
  button.small { padding: 5px 10px; font-size: 13px; }
  .hidden { display: none !important; }
  .err { color: #ff7b72; }
  .ok { color: #56d364; }
  .pinline { font-size: 30px; font-weight: 700; letter-spacing: 4px; margin: 14px 0 6px; color: #7ee787; }
  .pinline small { font-size: 13px; letter-spacing: 0; color: #8b97a8; font-weight: 500; margin-right: 6px; }
  pre { background: #0b0f15; border: 1px solid #232a35; border-radius: 7px; padding: 12px; overflow: auto; white-space: pre-wrap; word-break: break-word; font: 13px/1.5 Consolas, ui-monospace, monospace; margin: 8px 0; }
  #reportText { max-height: 70vh; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; }
  th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid #1e2530; font-size: 14px; }
  th { color: #8b97a8; font-weight: 600; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 12px; font-weight: 600; }
  .b-wait { background: #252d3a; color: #9aa7b8; }
  .b-bad { background: #4a1414; color: #ff8f87; }
  .b-warn { background: #46380f; color: #ffd166; }
  .b-good { background: #123a22; color: #7ee787; }
  .mono { font-family: Consolas, ui-monospace, monospace; font-weight: 600; letter-spacing: 1px; }
  td.num { text-align: right; }
  #topbar { display: flex; justify-content: flex-end; align-items: center; gap: 10px; margin-bottom: 12px; color: #8b97a8; font-size: 13px; }
  @media (max-width: 640px) { th:nth-child(4), td:nth-child(4) { display: none; } }
</style>
</head>
<body>
<header><h1>SageSS <span>Staff Dashboard</span></h1></header>
<main>
<section id="loginCard" class="card">
  <h2>Staff key</h2>
  <p>Type the staff key to open the dashboard.</p>
  <div class="row"><input id="staffKey" type="password" placeholder="Staff key" autocomplete="off"><button id="loginBtn">Open</button></div>
  <p id="loginErr" class="err"></p>
</section>
<section id="app" class="hidden">
  <div id="topbar"><span id="who">Staff</span> <button id="logoutBtn" class="ghost small">Sign out</button></div>
  <section id="pinCard" class="card">
    <h2>Make a scan PIN</h2>
    <p>Give the PIN to the player. The player runs the command in Command Prompt (cmd). The report shows here when the scan ends.</p>
    <div class="row"><input id="note" maxlength="60" placeholder="Player name (optional)"><button id="pinBtn">Create PIN</button></div>
    <p id="pinErr" class="err"></p>
    <div id="pinBox" class="hidden">
      <div class="pinline"><small>PIN</small><span id="newPin"></span></div>
      <p>Send this line to the player:</p>
      <pre id="cmdLine"></pre>
      <div class="row"><button id="copyBtn" class="small">Copy command</button><span id="copyMsg" class="ok"></span></div>
    </div>
  </section>
  <section class="card">
    <div class="row space"><h2>Scans</h2><button id="refreshBtn" class="ghost small">Refresh</button></div>
    <p id="listMsg"></p>
    <div id="list"></div>
  </section>
  <section id="freeCard" class="card">
    <div class="row space"><h2>Free scans <span style="font-size:13px;color:#8b97a8;font-weight:500">(1 per PC, player login)</span></h2></div>
    <p id="freeMsg"></p>
    <div id="freeList"></div>
  </section>
  <section id="keysCard" class="card hidden">
    <div class="row space"><h2>Staff keys <span style="font-size:13px;color:#8b97a8;font-weight:500">(each key sees only its own results)</span></h2></div>
    <p>Make an extra staff key for another staff member. Results made with that key show only when that key is logged in. The main staff key and the viewer key do not see them.</p>
    <div class="row"><input id="keyNote" maxlength="60" placeholder="Name (optional)"><button id="keyBtn">Create staff key</button></div>
    <p id="keyErr" class="err"></p>
    <div id="keyBox" class="hidden">
      <div class="pinline"><small>KEY</small><span id="newKey" style="font-size:20px;letter-spacing:1px"></span></div>
      <p>Copy this key now. It is shown one time only and cannot be read again.</p>
      <div class="row"><button id="keyCopyBtn" class="small">Copy key</button><span id="keyCopyMsg" class="ok"></span></div>
    </div>
    <div id="keyList"></div>
  </section>
  <section id="reportCard" class="card hidden">
    <div class="row space"><h2 id="reportTitle">Report</h2><button id="closeReport" class="ghost small">Close</button></div>
    <div id="reportMeta"></div>
    <pre id="reportText"></pre>
  </section>
</section>
</main>
<script>
var SCAN_URL = '__SCAN_URL__';
var key = sessionStorage.getItem('sagess_key') || '';
var role = 'full';
var isMain = true;
function $(id) { return document.getElementById(id); }
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]; }); }
function fmtTime(iso) { if (!iso) return '-'; var d = new Date(iso); return isNaN(d) ? iso : d.toLocaleString(); }
function cmdFor(pin) { return 'powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Invoke-RestMethod \'__SCAN_URL__\'))) -Pin ' + pin + '"'; }
function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({ 'x-staff-key': key, 'content-type': 'application/json' }, opts.headers || {});
  return fetch(path, opts).then(function (r) {
    return r.json().catch(function () { return {}; }).then(function (d) {
      if (!r.ok) { var e = new Error(d.error || ('Error ' + r.status)); e.status = r.status; throw e; }
      return d;
    });
  });
}
function showLogin(msg) {
  $('app').classList.add('hidden');
  $('loginCard').classList.remove('hidden');
  $('loginErr').textContent = msg || '';
}
function showApp() {
  $('loginCard').classList.add('hidden');
  $('app').classList.remove('hidden');
  $('keysCard').classList.add('hidden');
  if (role === 'full') { $('pinCard').classList.remove('hidden'); $('who').textContent = isMain ? 'Staff' : 'Staff (own results)'; }
  else { $('pinCard').classList.add('hidden'); $('who').textContent = 'Viewer (read only)'; }
  if (role === 'full' && isMain) { $('keysCard').classList.remove('hidden'); loadKeys(); }
  if (isMain) { $('freeCard').classList.remove('hidden'); }
  else { $('freeCard').classList.add('hidden'); $('freeMsg').textContent = ''; $('freeList').innerHTML = ''; }
  loadList();
}
function loadKeys() {
  api('/api/staff-keys').then(function (d) {
    var keys = d.keys || [];
    var h = '';
    if (keys.length) {
      h += '<table><thead><tr><th>Id</th><th>Name</th><th>Made</th><th></th></tr></thead><tbody>';
      keys.forEach(function (k) {
        h += '<tr><td class="mono">' + esc(k.id) + '</td><td>' + esc(k.note || '-') + '</td><td>' + esc(fmtTime(k.created_at)) + '</td><td><button class="ghost small" data-kid="' + esc(k.id) + '">Revoke</button></td></tr>';
      });
      h += '</tbody></table>';
    }
    $('keyList').innerHTML = h;
    Array.prototype.forEach.call($('keyList').querySelectorAll('button[data-kid]'), function (b) {
      b.onclick = function () {
        if (!confirm('Revoke this staff key? Its scans are deleted too.')) return;
        api('/api/staff-keys?id=' + encodeURIComponent(b.getAttribute('data-kid')), { method: 'DELETE' }).then(function () { loadKeys(); }, function (e) { $('keyErr').textContent = e.message; });
      };
    });
  }).catch(function (e) { $('keyErr').textContent = e.message; });
}
function badge(s) {
  if (!s.uploaded_at) return '<span class="badge b-wait">Waiting for player</span>';
  if (s.verdict === 'EVIDENCE FOUND') return '<span class="badge b-bad">Evidence found</span>';
  if (s.verdict === 'NEEDS MANUAL REVIEW') return '<span class="badge b-warn">Needs review</span>';
  return '<span class="badge b-good">No cheat evidence</span>';
}
function freeBadge(s) {
  if (s.verdict === 'EVIDENCE FOUND') return '<span class="badge b-bad">Evidence found</span>';
  if (s.verdict === 'NEEDS MANUAL REVIEW') return '<span class="badge b-warn">Needs review</span>';
  return '<span class="badge b-good">No cheat evidence</span>';
}
function loadFree() {
  $('freeMsg').textContent = 'Loading...';
  api('/api/free-list').then(function (d) {
    var scans = d.scans || [];
    $('freeMsg').textContent = scans.length ? '' : 'No free scans yet.';
    var h = '';
    if (scans.length) {
      h += '<table><thead><tr><th>Player</th><th>When</th><th>Status</th><th class="num">High</th><th class="num">Warn</th><th></th></tr></thead><tbody>';
      scans.forEach(function (s) {
        h += '<tr><td>' + esc(s.player || '-') + '</td><td>' + esc(fmtTime(s.used_at)) + '</td><td>' + freeBadge(s) + '</td><td class="num">' + (s.highs == null ? '-' : s.highs) + '</td><td class="num">' + (s.warns == null ? '-' : s.warns) + '</td><td><button class="small" data-fmid="' + esc(s.mid) + '">View report</button>' + (role === 'full' ? ' <button class="ghost small" data-freset="' + esc(s.mid) + '">Reset</button>' : '') + '</td></tr>';
      });
      h += '</tbody></table>';
    }
    $('freeList').innerHTML = h;
    Array.prototype.forEach.call($('freeList').querySelectorAll('button[data-fmid]'), function (b) {
      b.onclick = function () { openFreeReport(b.getAttribute('data-fmid')); };
    });
    Array.prototype.forEach.call($('freeList').querySelectorAll('button[data-freset]'), function (b) {
      b.onclick = function () {
        if (!confirm('Reset this PC? It can run its free scan again.')) return;
        api('/api/free-scan?mid=' + encodeURIComponent(b.getAttribute('data-freset')), { method: 'DELETE' }).then(function () { loadFree(); }, function (e) { $('freeMsg').textContent = e.message; });
      };
    });
  }).catch(function (e) {
    if (e.status === 401) showLogin('Wrong staff key.');
    else $('freeMsg').textContent = e.message;
  });
}
function openFreeReport(mid) {
  $('reportCard').classList.remove('hidden');
  $('reportTitle').textContent = 'Free scan ' + String(mid).slice(0, 8);
  $('reportText').textContent = 'Loading...';
  $('reportMeta').innerHTML = '';
  api('/api/free-report?mid=' + encodeURIComponent(mid)).then(function (d) {
    var s = d.scan;
    $('reportTitle').textContent = 'Free scan ' + String(s.mid).slice(0, 8);
    $('reportMeta').innerHTML = '<p>' + freeBadge(s) + ' &nbsp; High: ' + (s.highs == null ? '-' : s.highs) + ' &nbsp; Warn: ' + (s.warns == null ? '-' : s.warns) + ' &nbsp; Player: ' + esc(s.player || '-') + ' &nbsp; Scanner: ' + esc(s.scanner_version || '-') + ' &nbsp; Sent: ' + esc(fmtTime(s.used_at)) + '</p>';
    $('reportText').textContent = s.report || '';
    $('reportCard').scrollIntoView({ behavior: 'smooth' });
  }).catch(function (e) { $('reportText').textContent = e.message; });
}
function loadList() {
  if (isMain) loadFree();
  $('listMsg').textContent = 'Loading...';
  api('/api/pins').then(function (d) {
    var scans = d.scans || [];
    $('listMsg').textContent = scans.length ? '' : 'No scans yet. Make a PIN above.';
    var h = '';
    if (scans.length) {
      h += '<table><thead><tr><th>PIN</th><th>Player</th><th>Made</th><th>Status</th><th class="num">High</th><th class="num">Warn</th><th></th></tr></thead><tbody>';
      scans.forEach(function (s) {
        h += '<tr><td class="mono">' + esc(s.pin) + '</td><td>' + esc(s.note || '-') + '</td><td>' + esc(fmtTime(s.created_at)) + '</td><td>' + badge(s) + '</td><td class="num">' + (s.highs == null ? '-' : s.highs) + '</td><td class="num">' + (s.warns == null ? '-' : s.warns) + '</td><td>';
        if (s.uploaded_at) h += '<button class="small" data-pin="' + esc(s.pin) + '">View report</button>';
        else if (role === 'full') h += '<button class="ghost small" data-cmd="' + esc(s.pin) + '">Copy command</button>';
        h += '</td></tr>';
      });
      h += '</tbody></table>';
    }
    $('list').innerHTML = h;
    Array.prototype.forEach.call($('list').querySelectorAll('button[data-pin]'), function (b) {
      b.onclick = function () { openReport(b.getAttribute('data-pin')); };
    });
    Array.prototype.forEach.call($('list').querySelectorAll('button[data-cmd]'), function (b) {
      b.onclick = function () { copyText(cmdFor(b.getAttribute('data-cmd')), $('listMsg'), 'Command copied for ' + b.getAttribute('data-cmd')); };
    });
  }).catch(function (e) {
    if (e.status === 401) showLogin('Wrong staff key.');
    else $('listMsg').textContent = e.message;
  });
}
function openReport(pin) {
  $('reportCard').classList.remove('hidden');
  $('reportTitle').textContent = 'Report ' + pin;
  $('reportText').textContent = 'Loading...';
  $('reportMeta').innerHTML = '';
  api('/api/report?pin=' + encodeURIComponent(pin)).then(function (d) {
    var s = d.scan;
    $('reportTitle').textContent = 'Report ' + s.pin + (s.note ? ' - ' + s.note : '');
    $('reportMeta').innerHTML = '<p>' + badge(s) + ' &nbsp; High: ' + (s.highs == null ? '-' : s.highs) + ' &nbsp; Warn: ' + (s.warns == null ? '-' : s.warns) + ' &nbsp; Scanner: ' + esc(s.scanner_version || '-') + ' &nbsp; Sent: ' + esc(fmtTime(s.uploaded_at)) + '</p>';
    $('reportText').textContent = s.report || '';
    $('reportCard').scrollIntoView({ behavior: 'smooth' });
  }).catch(function (e) { $('reportText').textContent = e.message; });
}
function copyText(t, msgEl, msg) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(t).then(function () { msgEl.textContent = msg; }, function () { msgEl.textContent = 'Copy failed. Select and copy by hand.'; });
  } else { msgEl.textContent = 'Copy failed. Select and copy by hand.'; }
}
$('loginBtn').onclick = function () {
  key = $('staffKey').value.trim();
  if (!key) { $('loginErr').textContent = 'Type the staff key.'; return; }
  sessionStorage.setItem('sagess_key', key);
  api('/api/me').then(function (d) { role = d.role || 'view'; isMain = d.main !== false; $('loginErr').textContent = ''; showApp(); }, function (e) { showLogin(e.status === 401 ? 'Wrong staff key.' : e.message); });
};
$('keyBtn').onclick = function () {
  $('keyErr').textContent = '';
  $('keyBtn').disabled = true;
  api('/api/staff-keys', { method: 'POST', body: JSON.stringify({ note: $('keyNote').value }) }).then(function (d) {
    $('keyBtn').disabled = false;
    $('newKey').textContent = d.key;
    $('keyCopyMsg').textContent = '';
    $('keyBox').classList.remove('hidden');
    $('keyNote').value = '';
    loadKeys();
  }).catch(function (e) {
    $('keyBtn').disabled = false;
    $('keyErr').textContent = e.message;
  });
};
$('keyCopyBtn').onclick = function () { copyText($('newKey').textContent, $('keyCopyMsg'), 'Copied'); };
$('staffKey').onkeydown = function (ev) { if (ev.key === 'Enter') $('loginBtn').click(); };
$('logoutBtn').onclick = function () { sessionStorage.removeItem('sagess_key'); key = ''; showLogin(''); };
$('refreshBtn').onclick = function () { loadList(); };
$('closeReport').onclick = function () { $('reportCard').classList.add('hidden'); };
$('pinBtn').onclick = function () {
  $('pinErr').textContent = '';
  $('pinBtn').disabled = true;
  api('/api/pins', { method: 'POST', body: JSON.stringify({ note: $('note').value }) }).then(function (d) {
    $('pinBtn').disabled = false;
    $('newPin').textContent = d.pin;
    $('cmdLine').textContent = cmdFor(d.pin);
    $('copyMsg').textContent = '';
    $('pinBox').classList.remove('hidden');
    $('note').value = '';
    loadList();
  }).catch(function (e) {
    $('pinBtn').disabled = false;
    if (e.status === 401) showLogin('Wrong staff key.');
    else $('pinErr').textContent = e.message;
  });
};
$('copyBtn').onclick = function () { copyText($('cmdLine').textContent, $('copyMsg'), 'Copied'); };
if (key) { api('/api/me').then(function (d) { role = d.role || 'view'; isMain = d.main !== false; showApp(); }, function () { key = ''; sessionStorage.removeItem('sagess_key'); showLogin(''); }); }
else { showLogin(''); }
</script>
</body>
</html>`;
