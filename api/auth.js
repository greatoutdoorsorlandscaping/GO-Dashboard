import crypto from "node:crypto";
import { sql, currentUser, makeCookie, clearCookie, hashPw, checkPw, sleep, fail, errorMessage } from "./_lib.js";

const DUMMY = hashPw("not-a-real-password"); // keeps login timing similar for unknown users
const cleanName = (v) => String(v || "").trim().toLowerCase();

export default async function handler(req, res) {
  try {
    const db = sql();
    if (req.method === "GET") {
      const u = await currentUser(req);
      if (u) return res.json({ user: u });
      const c = await db.query("select count(*)::int as n from users");
      return res.json({ user: null, needsSetup: c[0].n === 0 });
    }
    if (req.method !== "POST") return fail(res, 405, "Method not allowed");
    const b = req.body || {};

    if (b.action === "logout") {
      res.setHeader("Set-Cookie", clearCookie);
      return res.json({ ok: true });
    }

    if (b.action === "login") {
      const r = await db.query("select id, password_hash from users where username = $1", [cleanName(b.username)]);
      const u = r[0];
      const ok = checkPw(String(b.password || ""), u ? u.password_hash : DUMMY);
      if (!u || !ok) { await sleep(500); return fail(res, 401, "Wrong username or password"); }
      res.setHeader("Set-Cookie", makeCookie(u.id));
      return res.json({ ok: true });
    }

    if (b.action === "setup") {
      const code = process.env.SETUP_CODE;
      if (!code) return fail(res, 400, "Set the SETUP_CODE environment variable in Vercel first");
      const a = Buffer.from(String(b.setupCode || "")), c = Buffer.from(code);
      if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) { await sleep(500); return fail(res, 403, "Wrong setup code"); }
      const un = cleanName(b.username), name = String(b.name || "").trim(), pw = String(b.password || "");
      if (!/^[a-z0-9._-]{3,30}$/.test(un)) return fail(res, 400, "Username: 3-30 letters, numbers, . _ -");
      if (!name) return fail(res, 400, "Enter your name");
      if (pw.length < 8) return fail(res, 400, "Password must be at least 8 characters");
      const r = await db.query(
        "insert into users (username, name, role, password_hash) select $1, $2, 'admin', $3 where not exists (select 1 from users) returning id",
        [un, name, hashPw(pw)]);
      if (!r[0]) return fail(res, 409, "An account already exists. Sign in instead.");
      res.setHeader("Set-Cookie", makeCookie(r[0].id));
      return res.json({ ok: true });
    }

    if (b.action === "password") {
      const me = await currentUser(req);
      if (!me) return fail(res, 401, "Not signed in");
      const r = await db.query("select password_hash from users where id = $1", [me.id]);
      if (!checkPw(String(b.current || ""), r[0].password_hash)) { await sleep(500); return fail(res, 403, "Current password is wrong"); }
      const pw = String(b.password || "");
      if (pw.length < 8) return fail(res, 400, "Password must be at least 8 characters");
      await db.query("update users set password_hash = $1 where id = $2", [hashPw(pw), me.id]);
      return res.json({ ok: true });
    }
    return fail(res, 400, "Unknown action");
  } catch (e) {
    return fail(res, 500, errorMessage(e));
  }
}
