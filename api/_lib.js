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
