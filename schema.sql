-- Postgres / Supabase schema matching the tracker's fields.
create table work_log (
  id uuid primary key default gen_random_uuid(),
  date date not null, employee text, type text, location text,
  hours numeric(6,2) not null default 0, notes text,
  category text generated always as (
    case when type in ('Estimating','Drive Time','Admin / Bookkeeping','Equipment Maintenance','Training')
         then 'Other' else 'Service' end) stored
);
create table revenue (
  id uuid primary key default gen_random_uuid(),
  date date not null, client text, "desc" text,
  amount numeric(12,2) not null default 0, inv text
);
create table expenses (
  id uuid primary key default gen_random_uuid(),
  date date not null, cat text, vendor text,
  amount numeric(12,2) not null default 0, notes text
);
create table mileage (
  id uuid primary key default gen_random_uuid(),
  date date not null, route text, purpose text,
  miles numeric(8,1) not null default 0
);
create table estimates (
  id uuid primary key default gen_random_uuid(),
  num text unique not null, date date, client text, addr text, job text,
  status text default 'Draft' check (status in ('Draft','Sent','Accepted','Declined','Completed'))
);
create table estimate_lines (
  id uuid primary key default gen_random_uuid(),
  estimate_id uuid not null references estimates(id) on delete cascade,
  line_no int, "desc" text, qty numeric(10,2) default 1, unit text, price numeric(12,2) default 0
);
create index estimate_lines_est_idx on estimate_lines (estimate_id);
create table todos (
  id uuid primary key default gen_random_uuid(),
  category text, "desc" text not null, notes text, assignee text,
  due date,
  status text not null default 'Not started'
    check (status in ('Not started','In progress','Blocked','Done')),
  created_at timestamptz not null default now()
);
create index todos_due_idx on todos (due);
-- One-row settings table (mirrors the dashboard settings).
create table settings (
  id int primary key default 1 check (id = 1),
  mileage_rate numeric(6,3) not null default 0.725,
  mileage_is_expense boolean not null default true,
  profit_per_hr_service_only boolean not null default false,
  tax_rate numeric(5,4) not null default 0
);
insert into settings default values on conflict do nothing;
-- Logins (passwords are stored as salted scrypt hashes, never plain text).
create table users (
  id uuid primary key default gen_random_uuid(),
  username text unique not null,
  name text not null,
  role text not null check (role in ('admin','crew')),
  password_hash text not null,
  created_at timestamptz not null default now()
);
-- CSV bulk load example (psql):
-- \copy work_log(date,employee,type,location,hours,notes) from 'work_log.csv' csv header
-- \copy revenue(date,client,"desc",amount,inv) from 'revenue.csv' csv header
-- \copy expenses(date,cat,vendor,amount,notes) from 'expenses.csv' csv header
-- \copy mileage(date,route,purpose,miles) from 'mileage.csv' csv header
-- \copy todos(category,"desc",notes,assignee,due,status) from 'todos.csv' csv header
