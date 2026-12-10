import { sql, currentUser, hashPw, isUuid, fail, errorMessage } from "./_lib.js";

export default async function handler(req, res) {
  try {
    const me = await currentUser(req);
    if (!me) return fail(res, 401, "Not signed in");
    if (me.role !== "admin") return fail(res, 403, "Admins only");
    const db = sql();
    const b = req.body || {};

    if (req.method === "GET") {
      const users = await db.query("select id, username, name, role from users order by created_at");
      return res.json({ users });
    }
    if (req.method === "POST") {
      const un = String(b.username || "").trim().toLowerCase(), name = String(b.name || "").trim(), pw = String(b.password || "");
      const role = b.role === "admin" ? "admin" : "crew";
      if (!/^[a-z0-9._-]{3,30}$/.test(un)) return fail(res, 400, "Username: 3-30 letters, numbers, . _ -");
      if (!name) return fail(res, 400, "Enter a name");
      if (pw.length < 8) return fail(res, 400, "Password must be at least 8 characters");
      try {
        await db.query("insert into users (username, name, role, password_hash) values ($1, $2, $3, $4)", [un, name, role, hashPw(pw)]);
      } catch (e) {
        if (e.code === "23505") return fail(res, 409, "That username is taken");
        throw e;
      }
      return res.json({ ok: true });
    }
    if (req.method === "PATCH") {
      if (!isUuid(b.id)) return fail(res, 400, "Bad id");
      if (b.password !== undefined) {
        if (String(b.password).length < 8) return fail(res, 400, "Password must be at least 8 characters");
        await db.query("update users set password_hash = $1 where id = $2", [hashPw(String(b.password)), b.id]);
      }
      if (b.role !== undefined) {
        if (b.id === me.id) return fail(res, 400, "You can't change your own role");
        await db.query("update users set role = $1 where id = $2", [b.role === "admin" ? "admin" : "crew", b.id]);
      }
      return res.json({ ok: true });
    }
    if (req.method === "DELETE") {
      const id = req.query.id;
      if (!isUuid(id)) return fail(res, 400, "Bad id");
      if (id === me.id) return fail(res, 400, "You can't delete your own account");
      await db.query("delete from users where id = $1", [id]);
      return res.json({ ok: true });
    }
    return fail(res, 405, "Method not allowed");
  } catch (e) {
    return fail(res, 500, errorMessage(e));
  }
}
