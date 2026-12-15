import { neon } from "@neondatabase/serverless";
import crypto from "node:crypto";

// Which record kinds each role can see and edit. Edit this to change crew access.
export const ROLE_KINDS = {
  admin: ["work", "rev", "exp", "mil", "todo", "est"],
  crew: ["work", "mil", "todo"],
};

export const sql = () => neon(process.env.DATABASE_URL);
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const isUuid = (v) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v || "");
export const fail = (res, code, msg) => res.status(code).json({ error: msg });

const secret = () => {
  if (!process.env.SESSION_SECRET) throw new Error("SESSION_SECRET is not set in Vercel");
  return process.env.SESSION_SECRET;
};
const sig = (p) => crypto.createHmac("sha256", secret()).update(p).digest("base64url");

export function makeCookie(uid) {
  const p = Buffer.from(JSON.stringify({ uid, exp: Date.now() + 30 * 864e5 })).toString("base64url");
  return `go_session=${p}.${sig(p)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`;
}
export const clearCookie = "go_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

export function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString("hex") + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
}
export function checkPw(pw, stored) {
  const [s, h] = String(stored || ":").split(":");
  const a = crypto.scryptSync(pw, Buffer.from(s, "hex"), 64);
  const b = Buffer.from(h, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function currentUser(req) {
  const m = (req.headers.cookie || "").match(/(?:^|;\s*)go_session=([^;]+)/);
  if (!m) return null;
  const [p, s] = m[1].split(".");
  if (!p || !s) return null;
  const good = sig(p);
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  let d;
  try { d = JSON.parse(Buffer.from(p, "base64url").toString()); } catch { return null; }
  if (!d.exp || d.exp < Date.now() || !isUuid(d.uid)) return null;
  const r = await sql().query("select id, username, name, role from users where id = $1", [d.uid]);
  return r[0] ? { ...r[0], kinds: ROLE_KINDS[r[0].role] || [] } : null;
}

export function errorMessage(e) {
  console.error(e);
  return /SESSION_SECRET|connection string/i.test(e.message || "")
    ? e.message
    : "Server error";
}

// kind -> table and columns. Types: d = date, n = number, s = text
export const T = {
  work: { t: "work_log", c: { date: "d", employee: "s", type: "s", location: "s", hours: "n", notes: "s" } },
  rev:  { t: "revenue",  c: { date: "d", client: "s", desc: "s", amount: "n", inv: "s" } },
  exp:  { t: "expenses", c: { date: "d", cat: "s", vendor: "s", amount: "n", notes: "s" } },
  mil:  { t: "mileage",  c: { date: "d", route: "s", purpose: "s", miles: "n" } },
  todo: { t: "todos",    c: { category: "s", desc: "s", notes: "s", assignee: "s", due: "d", status: "s" } },
};
export const selectFor = (k) =>
  `select '${k}' as kind, id::text as id, ` +
  Object.entries(T[k].c).map(([c, t]) => (t === "d" ? `to_char("${c}", 'YYYY-MM-DD') as "${c}"` : `"${c}"::text as "${c}"`)).join(", ") +
  ` from "${T[k].t}"`;

export const EST_SELECT = `select 'est' as kind, e.id::text as id, e.num, to_char(e.date, 'YYYY-MM-DD') as date, e.client, e.addr, e.job, e.status,
  coalesce((select json_agg(json_build_object('desc', l."desc", 'qty', l.qty, 'unit', l.unit, 'price', l.price) order by l.line_no)
            from estimate_lines l where l.estimate_id = e.id), '[]'::json) as lines
  from estimates e order by e.num`;


export const SETTINGS_SQL =
  'select mileage_rate::float as rate, tax_rate::float as tax, mileage_is_expense as "mileExp", profit_per_hr_service_only as "phSvc" from settings where id = 1';

// Full copy of everything an admin can see (users and password hashes are never included).
export async function snapshot(db) {
  const parts = ROLE_KINDS.admin.map((k) => db.query(k === "est" ? EST_SELECT : selectFor(k)));
  const sets = await Promise.all([...parts, db.query(SETTINGS_SQL)]);
  const cfg = sets.pop()[0] || {};
  return { taken_at: new Date().toISOString(), rows: sets.flat(), cfg };
}
