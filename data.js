import crypto from "node:crypto";
import { sql, currentUser, isUuid, fail, errorMessage } from "./_lib.js";

// kind -> table and columns. Types: d = date, n = number, s = text
const T = {
  work: { t: "work_log", c: { date: "d", employee: "s", type: "s", location: "s", hours: "n", notes: "s" } },
  rev:  { t: "revenue",  c: { date: "d", client: "s", desc: "s", amount: "n", inv: "s" } },
  exp:  { t: "expenses", c: { date: "d", cat: "s", vendor: "s", amount: "n", notes: "s" } },
  mil:  { t: "mileage",  c: { date: "d", route: "s", purpose: "s", miles: "n" } },
  todo: { t: "todos",    c: { category: "s", desc: "s", notes: "s", assignee: "s", due: "d", status: "s" } },
};
const PG = { d: "date", n: "numeric", s: "text" };
const EST_STATUS = ["Draft", "Sent", "Accepted", "Declined", "Completed"];
const TODO_STATUS = ["Not started", "In progress", "Blocked", "Done"];
const num = (v) => { const x = parseFloat(String(v ?? "").replace(/[$,]/g, "")); return Number.isFinite(x) ? x : 0; };
const day = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v || "") ? v : null);
const txt = (v) => String(v ?? "").slice(0, 2000);
const newId = (v) => (isUuid(v) ? v : crypto.randomUUID());

function clean(kind, r) {
  const o = { id: newId(r.id) };
  for (const [c, t] of Object.entries(T[kind].c)) o[c] = t === "d" ? day(r[c]) : t === "n" ? num(r[c]) : txt(r[c]);
  if (kind === "todo") {
    if (!o.desc.trim()) return null;
    if (!TODO_STATUS.includes(o.status)) o.status = "Not started";
  } else if (!o.date) return null;
  return o;
}

const selectFor = (k) =>
  `select '${k}' as kind, id::text as id, ` +
  Object.entries(T[k].c).map(([c, t]) => (t === "d" ? `to_char("${c}", 'YYYY-MM-DD') as "${c}"` : `"${c}"::text as "${c}"`)).join(", ") +
  ` from "${T[k].t}"`;

const EST_SELECT = `select 'est' as kind, e.id::text as id, e.num, to_char(e.date, 'YYYY-MM-DD') as date, e.client, e.addr, e.job, e.status,
  coalesce((select json_agg(json_build_object('desc', l."desc", 'qty', l.qty, 'unit', l.unit, 'price', l.price) order by l.line_no)
            from estimate_lines l where l.estimate_id = e.id), '[]'::json) as lines
  from estimates e order by e.num`;

async function saveEstimates(db, list) {
  const ests = [], lines = [];
  for (const r of list) {
    const id = newId(r.id), num_ = txt(r.num).trim();
    if (!num_) continue;
    ests.push({ id, num: num_, date: day(r.date), client: txt(r.client), addr: txt(r.addr), job: txt(r.job),
                status: EST_STATUS.includes(r.status) ? r.status : "Draft" });
    (Array.isArray(r.lines) ? r.lines.slice(0, 200) : []).forEach((l, i) =>
      lines.push({ estimate_id: id, line_no: i + 1, desc: txt(l.desc), qty: num(l.qty), unit: txt(l.unit), price: num(l.price) }));
  }
  if (!ests.length) return;
  await db.query(
    `with e as (
       insert into estimates (id, num, date, client, addr, job, status)
       select id, num, date, client, addr, job, status
       from jsonb_to_recordset($1::jsonb) as x(id uuid, num text, date date, client text, addr text, job text, status text)
       on conflict (id) do update set num = excluded.num, date = excluded.date, client = excluded.client,
         addr = excluded.addr, job = excluded.job, status = excluded.status
       returning id),
     d as (delete from estimate_lines where estimate_id in (select id from e))
     insert into estimate_lines (estimate_id, line_no, "desc", qty, unit, price)
     select estimate_id, line_no, "desc", qty, unit, price
     from jsonb_to_recordset($2::jsonb) as y(estimate_id uuid, line_no int, "desc" text, qty numeric, unit text, price numeric)`,
    [JSON.stringify(ests), JSON.stringify(lines)]);
}

export default async function handler(req, res) {
  try {
    const me = await currentUser(req);
    if (!me) return fail(res, 401, "Not signed in");
    const db = sql();

    if (req.method === "GET") {
      const parts = me.kinds.map((k) => (k === "est" ? db.query(EST_SELECT) : db.query(selectFor(k))));
      const sets = await Promise.all([...parts, db.query(
        "select mileage_rate::float as rate, tax_rate::float as tax, mileage_is_expense as \"mileExp\", profit_per_hr_service_only as \"phSvc\" from settings where id = 1")]);
      const settings = sets.pop()[0] || {};
      return res.json({ rows: sets.flat(), settings });
    }

    if (req.method === "POST") {
      const { rows, settings } = req.body || {};
      if (settings) {
        if (me.role !== "admin") return fail(res, 403, "Only admins can change settings");
        await db.query(
          `insert into settings (id, mileage_rate, tax_rate, mileage_is_expense, profit_per_hr_service_only)
           values (1, $1, $2, $3, $4)
           on conflict (id) do update set mileage_rate = excluded.mileage_rate, tax_rate = excluded.tax_rate,
             mileage_is_expense = excluded.mileage_is_expense, profit_per_hr_service_only = excluded.profit_per_hr_service_only`,
          [num(settings.rate), Math.min(Math.max(num(settings.tax), 0), 1), !!settings.mileExp, !!settings.phSvc]);
      }
      if (Array.isArray(rows)) {
        if (rows.length > 2000) return fail(res, 400, "Too many rows in one request (max 2000)");
        const by = {};
        for (const r of rows) {
          const k = r && r.kind;
          if (!k || (!T[k] && k !== "est")) continue;
          if (!me.kinds.includes(k)) return fail(res, 403, "Not allowed");
          (by[k] = by[k] || []).push(r);
        }
        for (const [k, list] of Object.entries(by)) {
          if (k === "est") { await saveEstimates(db, list); continue; }
          const cl = list.map((r) => clean(k, r)).filter(Boolean);
          if (!cl.length) continue;
          const cols = Object.entries(T[k].c);
          await db.query(
            `insert into "${T[k].t}" (id, ${cols.map(([c]) => `"${c}"`).join(", ")})
             select id, ${cols.map(([c]) => `"${c}"`).join(", ")}
             from jsonb_to_recordset($1::jsonb) as x(id uuid, ${cols.map(([c, t]) => `"${c}" ${PG[t]}`).join(", ")})
             on conflict (id) do update set ${cols.map(([c]) => `"${c}" = excluded."${c}"`).join(", ")}`,
            [JSON.stringify(cl)]);
        }
      }
      return res.json({ ok: true });
    }

    if (req.method === "DELETE") {
      const { kind, id } = req.query;
      if (!isUuid(id) || !me.kinds.includes(kind)) return fail(res, 400, "Bad request");
      await db.query(`delete from "${kind === "est" ? "estimates" : T[kind].t}" where id = $1`, [id]);
      return res.json({ ok: true });
    }
    return fail(res, 405, "Method not allowed");
  } catch (e) {
    if (e.code === "23505") return fail(res, 409, "That estimate number is already used");
    return fail(res, 500, errorMessage(e));
  }
}
