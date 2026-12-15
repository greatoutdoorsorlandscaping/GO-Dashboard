import crypto from "node:crypto";
import { sql, currentUser, isUuid, snapshot, fail, errorMessage } from "./_lib.js";

const KEEP = 36; // newest backups kept

async function take(db, kind) {
  const snap = await snapshot(db);
  const period = new Date().toISOString().slice(0, 7); // YYYY-MM
  const r = await db.query(
    `insert into backups (kind, period, row_count, data) values ($1, $2, $3, $4::jsonb)
     ${kind === "auto" ? "on conflict (period) where kind = 'auto' do nothing" : ""} returning id`,
    [kind, period, snap.rows.length, JSON.stringify(snap)]);
  await db.query("delete from backups where id in (select id from backups order by created_at desc offset $1)", [KEEP]);
  return r[0] ? r[0].id : null;
}

function isCron(req) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return false;
  const a = Buffer.from(String(req.headers.authorization || "")), b = Buffer.from(`Bearer ${secret}`);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  try {
    const db = sql();
    if (req.method === "GET" && isCron(req)) {
      const id = await take(db, "auto");
      return res.json({ ok: true, created: !!id });
    }
    const me = await currentUser(req);
    if (!me) return fail(res, 401, "Not signed in");
    if (me.role !== "admin") return fail(res, 403, "Admins only");

    if (req.method === "POST") {
      await take(db, "manual");
      return res.json({ ok: true });
    }
    if (req.method === "GET") {
      const id = req.query.id;
      if (id) {
        if (!isUuid(id)) return fail(res, 400, "Bad id");
        const r = await db.query("select period, data from backups where id = $1", [id]);
        if (!r[0]) return fail(res, 404, "Not found");
        res.setHeader("Content-Disposition", `attachment; filename="go-backup-${r[0].period}.json"`);
        return res.json(r[0].data);
      }
      const backups = await db.query("select id, kind, period, row_count, created_at from backups order by created_at desc");
      return res.json({ backups });
    }
    return fail(res, 405, "Method not allowed");
  } catch (e) {
    return fail(res, 500, errorMessage(e));
  }
}
