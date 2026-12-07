-- TripSplit Secure Relational Schema (Supabase / PostgreSQL)
-- Run in Supabase SQL Editor. Enforces Supabase Auth, strict RLS, invite tokens, and atomic concurrency RPCs.

create extension if not exists pgcrypto;

-- 1. Core tables (relational columns + constraints + optimistic concurrency version)
create table if not exists public.ts_trips (
  trip_code   text primary key,
  name        text not null,
  origin      text not null,
  dest        text not null,
  start_date  date not null,
  days        integer not null check (days >= 1),
  currency    text not null default '₹',
  closed      boolean not null default false,
  created_by  uuid not null references auth.users(id),
  version     integer not null default 1,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

create table if not exists public.ts_members (
  id         uuid primary key default gen_random_uuid(),
  trip_code  text not null references public.ts_trips(trip_code) on delete cascade,
  user_id    uuid references auth.users(id) on delete set null,
  name       text not null,
  role       text not null default 'member' check (role in ('admin', 'member')),
  join_day   integer not null default 1 check (join_day >= 1),
  leave_day  integer null check (leave_day is null or leave_day >= join_day),
  version    integer not null default 1,
  joined_at  timestamptz not null default now(),
  unique (trip_code, user_id),
  unique (trip_code, id)
);

create table if not exists public.ts_invites (
  token       text primary key default replace(gen_random_uuid()::text, '-', ''),
  trip_code   text not null references public.ts_trips(trip_code) on delete cascade,
  created_by  uuid not null references auth.users(id),
  expires_at  timestamptz not null default (now() + interval '7 days'),
  max_uses    integer null check (max_uses is null or max_uses > 0),
  uses        integer not null default 0,
  revoked     boolean not null default false,
  created_at  timestamptz not null default now()
);

create table if not exists public.ts_stops (
  id          uuid primary key default gen_random_uuid(),
  trip_code   text not null references public.ts_trips(trip_code) on delete cascade,
  name        text not null,
  sort_order  double precision not null,
  mode        text not null default 'cab' check (mode in ('cab', 'bus', 'train', 'flight', 'bike', 'walk')),
  arr         text not null default '',
  dep         text not null default '',
  stay        text not null default '',
  notes       text not null default '',
  version     integer not null default 1,
  updated_at  timestamptz not null default now()
);

create table if not exists public.ts_expenses (
  id           uuid primary key default gen_random_uuid(),
  trip_code    text not null references public.ts_trips(trip_code) on delete cascade,
  title        text not null,
  amount_paise integer not null check (amount_paise > 0),
  category     text not null check (category in ('stay', 'food', 'transport', 'activities', 'shopping', 'other')),
  expense_day  integer not null check (expense_day >= 1),
  paid_by      uuid not null,
  split_type   text not null default 'equal' check (split_type in ('equal', 'exact')),
  shares       jsonb not null check (jsonb_typeof(shares) = 'object'),
  created_by   uuid not null references auth.users(id),
  version      integer not null default 1,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  foreign key (trip_code, paid_by) references public.ts_members(trip_code, id) on delete restrict
);

create index if not exists idx_ts_members_trip_user on public.ts_members (trip_code, user_id);
create index if not exists idx_ts_stops_trip_order  on public.ts_stops   (trip_code, sort_order);
create index if not exists idx_ts_exp_trip_day      on public.ts_expenses(trip_code, expense_day);
create index if not exists idx_ts_invites_trip      on public.ts_invites (trip_code);

-- 2. RLS helper functions (SECURITY DEFINER avoids recursive RLS checks on ts_members)
create or replace function public.is_trip_member(p_trip_code text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.ts_members
    where trip_code = p_trip_code and user_id = auth.uid()
  );
$$;

create or replace function public.is_trip_admin(p_trip_code text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.ts_members
    where trip_code = p_trip_code and user_id = auth.uid() and role = 'admin'
  );
$$;

create or replace function public.is_trip_open(p_trip_code text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.ts_trips
    where trip_code = p_trip_code and closed = false
  );
$$;

-- 3. Enable RLS & drop any legacy open policies
do $$ declare t text; begin
  foreach t in array array['ts_trips', 'ts_members', 'ts_invites', 'ts_stops', 'ts_expenses'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists open_all on public.%I', t);
  end loop;
end $$;

-- ts_trips policies
drop policy if exists trips_select on public.ts_trips;
create policy trips_select on public.ts_trips
  for select to authenticated
  using (public.is_trip_member(trip_code));

drop policy if exists trips_insert on public.ts_trips;
create policy trips_insert on public.ts_trips
  for insert to authenticated
  with check (auth.uid() = created_by);

drop policy if exists trips_update on public.ts_trips;
create policy trips_update on public.ts_trips
  for update to authenticated
  using (public.is_trip_admin(trip_code))
  with check (public.is_trip_admin(trip_code));

drop policy if exists trips_delete on public.ts_trips;
create policy trips_delete on public.ts_trips
  for delete to authenticated
  using (public.is_trip_admin(trip_code));

-- ts_members policies
drop policy if exists members_select on public.ts_members;
create policy members_select on public.ts_members
  for select to authenticated
  using (public.is_trip_member(trip_code));

drop policy if exists members_insert on public.ts_members;
create policy members_insert on public.ts_members
  for insert to authenticated
  with check (public.is_trip_admin(trip_code));

drop policy if exists members_update on public.ts_members;
create policy members_update on public.ts_members
  for update to authenticated
  using (public.is_trip_admin(trip_code))
  with check (public.is_trip_admin(trip_code));

drop policy if exists members_delete on public.ts_members;
create policy members_delete on public.ts_members
  for delete to authenticated
  using (public.is_trip_admin(trip_code));

-- ts_invites policies (admins only)
drop policy if exists invites_select on public.ts_invites;
create policy invites_select on public.ts_invites
  for select to authenticated
  using (public.is_trip_admin(trip_code));

drop policy if exists invites_insert on public.ts_invites;
create policy invites_insert on public.ts_invites
  for insert to authenticated
  with check (public.is_trip_admin(trip_code) and auth.uid() = created_by);

drop policy if exists invites_update on public.ts_invites;
create policy invites_update on public.ts_invites
  for update to authenticated
  using (public.is_trip_admin(trip_code))
  with check (public.is_trip_admin(trip_code));

drop policy if exists invites_delete on public.ts_invites;
create policy invites_delete on public.ts_invites
  for delete to authenticated
  using (public.is_trip_admin(trip_code));

-- ts_stops policies (members when trip is open)
drop policy if exists stops_select on public.ts_stops;
create policy stops_select on public.ts_stops
  for select to authenticated
  using (public.is_trip_member(trip_code));

drop policy if exists stops_insert on public.ts_stops;
create policy stops_insert on public.ts_stops
  for insert to authenticated
  with check (public.is_trip_member(trip_code) and public.is_trip_open(trip_code));

drop policy if exists stops_update on public.ts_stops;
create policy stops_update on public.ts_stops
  for update to authenticated
  using (public.is_trip_member(trip_code) and public.is_trip_open(trip_code))
  with check (public.is_trip_member(trip_code) and public.is_trip_open(trip_code));

drop policy if exists stops_delete on public.ts_stops;
create policy stops_delete on public.ts_stops
  for delete to authenticated
  using (public.is_trip_member(trip_code) and public.is_trip_open(trip_code));

-- ts_expenses policies (members when trip is open)
drop policy if exists expenses_select on public.ts_expenses;
create policy expenses_select on public.ts_expenses
  for select to authenticated
  using (public.is_trip_member(trip_code));

drop policy if exists expenses_insert on public.ts_expenses;
create policy expenses_insert on public.ts_expenses
  for insert to authenticated
  with check (public.is_trip_member(trip_code) and public.is_trip_open(trip_code) and auth.uid() = created_by);

drop policy if exists expenses_update on public.ts_expenses;
create policy expenses_update on public.ts_expenses
  for update to authenticated
  using (public.is_trip_member(trip_code) and public.is_trip_open(trip_code))
  with check (public.is_trip_member(trip_code) and public.is_trip_open(trip_code));

drop policy if exists expenses_delete on public.ts_expenses;
create policy expenses_delete on public.ts_expenses
  for delete to authenticated
  using (public.is_trip_member(trip_code) and public.is_trip_open(trip_code));

-- 4. Atomic RPCs for trip setup, invite joining, stop reordering, and demo trip
create or replace function public.create_trip_with_setup(
  p_name text,
  p_origin text,
  p_dest text,
  p_start_date date,
  p_days integer,
  p_currency text,
  p_member_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_code text;
  v_token text;
begin
  if v_uid is null then
    raise exception 'Authentication required';
  end if;

  loop
    v_code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 6));
    exit when not exists (select 1 from public.ts_trips where trip_code = v_code);
  end loop;

  insert into public.ts_trips (trip_code, name, origin, dest, start_date, days, currency, closed, created_by)
  values (v_code, trim(p_name), trim(p_origin), trim(p_dest), p_start_date, greatest(1, p_days), coalesce(nullif(trim(p_currency), ''), '₹'), false, v_uid);

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, v_uid, trim(p_member_name), 'admin', 1);

  insert into public.ts_stops (trip_code, name, sort_order, mode)
  values
    (v_code, trim(p_origin), 1, 'cab'),
    (v_code, trim(p_dest),   2, 'cab');

  insert into public.ts_invites (trip_code, created_by)
  values (v_code, v_uid)
  returning token into v_token;

  return jsonb_build_object('trip_code', v_code, 'invite_token', v_token);
end;
$$;

create or replace function public.join_trip_with_token(
  p_trip_code text,
  p_token text,
  p_member_name text,
  p_join_day integer default 1
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_code text := upper(trim(p_trip_code));
  v_existing uuid;
  v_days integer;
  v_closed boolean;
  v_inv record;
  v_member_id uuid;
begin
  if v_uid is null then
    raise exception 'Authentication required';
  end if;

  select id into v_existing
  from public.ts_members
  where trip_code = v_code and user_id = v_uid;

  if v_existing is not null then
    return v_existing;
  end if;

  select days, closed into v_days, v_closed
  from public.ts_trips
  where trip_code = v_code;

  if not found then
    raise exception 'Trip not found';
  end if;
  if v_closed then
    raise exception 'Trip is closed and no longer accepting new members';
  end if;

  select * into v_inv
  from public.ts_invites
  where trip_code = v_code and token = trim(p_token)
  for update;

  if not found or v_inv.revoked or v_inv.expires_at <= now() then
    raise exception 'Invalid or expired invite link';
  end if;
  if v_inv.max_uses is not null and v_inv.uses >= v_inv.max_uses then
    raise exception 'Invite link has reached its usage limit';
  end if;

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, v_uid, trim(p_member_name), 'member', least(greatest(1, coalesce(p_join_day, 1)), v_days))
  returning id into v_member_id;

  update public.ts_invites set uses = uses + 1 where token = v_inv.token;

  return v_member_id;
end;
$$;

create or replace function public.swap_stop_orders(
  p_trip_code text,
  p_stop_a uuid,
  p_stop_b uuid,
  p_ver_a integer,
  p_ver_b integer
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_a record;
  v_b record;
  v_first uuid := least(p_stop_a, p_stop_b);
  v_second uuid := greatest(p_stop_a, p_stop_b);
begin
  if not public.is_trip_member(p_trip_code) then
    raise exception 'Not a trip member';
  end if;
  if not public.is_trip_open(p_trip_code) then
    raise exception 'Trip is closed';
  end if;

  -- Lock in deterministic UUID order to avoid deadlocks
  perform 1 from public.ts_stops where trip_code = p_trip_code and id = v_first for update;
  perform 1 from public.ts_stops where trip_code = p_trip_code and id = v_second for update;

  select sort_order, version into v_a from public.ts_stops where trip_code = p_trip_code and id = p_stop_a;
  select sort_order, version into v_b from public.ts_stops where trip_code = p_trip_code and id = p_stop_b;

  if v_a is null or v_b is null then
    raise exception 'Stop not found';
  end if;
  if v_a.version <> p_ver_a or v_b.version <> p_ver_b then
    raise exception 'CONFLICT: Stop order was updated by another member';
  end if;

  update public.ts_stops
    set sort_order = v_b.sort_order, version = version + 1, updated_at = now()
    where id = p_stop_a and trip_code = p_trip_code;

  update public.ts_stops
    set sort_order = v_a.sort_order, version = version + 1, updated_at = now()
    where id = p_stop_b and trip_code = p_trip_code;
end;
$$;

create or replace function public.create_demo_trip(p_member_name text default 'Aman')
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_code text;
  v_token text;
  v_aman uuid;
  v_riya uuid;
  v_karan uuid;
  v_neha uuid;
begin
  if v_uid is null then
    raise exception 'Authentication required';
  end if;

  loop
    v_code := 'DM' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 4));
    exit when not exists (select 1 from public.ts_trips where trip_code = v_code);
  end loop;

  insert into public.ts_trips (trip_code, name, origin, dest, start_date, days, currency, closed, created_by)
  values (v_code, 'Rajasthan Trip', 'Delhi', 'Udaipur', (current_date - 3), 6, '₹', false, v_uid);

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, v_uid, coalesce(nullif(trim(p_member_name), ''), 'Aman'), 'admin', 1)
  returning id into v_aman;

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, null, 'Riya', 'member', 1)
  returning id into v_riya;

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, null, 'Karan', 'member', 1)
  returning id into v_karan;

  insert into public.ts_members (trip_code, user_id, name, role, join_day)
  values (v_code, null, 'Neha', 'member', 4)
  returning id into v_neha;

  insert into public.ts_stops (trip_code, name, sort_order, mode, stay)
  values
    (v_code, 'Delhi',   1, 'train', ''),
    (v_code, 'Jaipur',  2, 'cab',   '1 night'),
    (v_code, 'Ajmer',   3, 'cab',   '1 night'),
    (v_code, 'Pushkar', 4, 'bus',   '1 night'),
    (v_code, 'Udaipur', 5, 'cab',   '');

  insert into public.ts_expenses (trip_code, title, amount_paise, category, expense_day, paid_by, split_type, shares, created_by)
  values
    (v_code, 'Jaipur hotel',     900000, 'stay',      1, v_aman,  'equal', jsonb_build_object(v_aman::text, 300000, v_riya::text, 300000, v_karan::text, 300000), v_uid),
    (v_code, 'Dinner in Jaipur', 240000, 'food',      2, v_riya,  'equal', jsonb_build_object(v_aman::text,  80000, v_riya::text,  80000, v_karan::text,  80000), v_uid),
    (v_code, 'Scooter rental',   120000, 'transport', 4, v_karan, 'equal', jsonb_build_object(v_aman::text,  30000, v_riya::text,  30000, v_karan::text,  30000, v_neha::text, 30000), v_uid);

  insert into public.ts_invites (trip_code, created_by)
  values (v_code, v_uid)
  returning token into v_token;

  return jsonb_build_object('trip_code', v_code, 'invite_token', v_token);
end;
$$;

-- 5. Enable Realtime replication (idempotent)
do $$ declare t text; begin
  foreach t in array array['ts_trips', 'ts_members', 'ts_invites', 'ts_stops', 'ts_expenses'] loop
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t
    ) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end $$;

-- 6. Restrict function execution strictly to authenticated users
revoke all on function public.is_trip_member(text) from public;
revoke all on function public.is_trip_admin(text) from public;
revoke all on function public.is_trip_open(text) from public;
revoke all on function public.create_trip_with_setup(text, text, text, date, integer, text, text) from public;
revoke all on function public.join_trip_with_token(text, text, text, integer) from public;
revoke all on function public.swap_stop_orders(text, uuid, uuid, integer, integer) from public;
revoke all on function public.create_demo_trip(text) from public;

grant execute on function public.is_trip_member(text) to authenticated;
grant execute on function public.is_trip_admin(text) to authenticated;
grant execute on function public.is_trip_open(text) to authenticated;
grant execute on function public.create_trip_with_setup(text, text, text, date, integer, text, text) to authenticated;
grant execute on function public.join_trip_with_token(text, text, text, integer) to authenticated;
grant execute on function public.swap_stop_orders(text, uuid, uuid, integer, integer) to authenticated;
grant execute on function public.create_demo_trip(text) to authenticated;

-- 7. Server-side data integrity triggers (cannot be bypassed via direct Supabase API calls)
create or replace function public.validate_expense_row()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_days integer;
  v_key text;
  v_val jsonb;
  v_member_uuid uuid;
  v_sum bigint := 0;
  v_count integer := 0;
begin
  select days into v_days from public.ts_trips where trip_code = new.trip_code;
  if not found then
    raise exception 'Trip % does not exist', new.trip_code;
  end if;

  if new.expense_day < 1 or new.expense_day > v_days then
    raise exception 'expense_day (%) must be between 1 and trip duration (%)', new.expense_day, v_days;
  end if;

  if jsonb_typeof(new.shares) <> 'object' then
    raise exception 'shares must be a JSON object';
  end if;

  for v_key, v_val in select key, value from jsonb_each(new.shares) loop
    v_count := v_count + 1;
    begin
      v_member_uuid := v_key::uuid;
    exception when invalid_text_representation then
      raise exception 'Invalid member UUID in shares: %', v_key;
    end;

    if not exists (
      select 1 from public.ts_members
      where trip_code = new.trip_code and id = v_member_uuid
    ) then
      raise exception 'Share member % does not belong to trip %', v_key, new.trip_code;
    end if;

    if jsonb_typeof(v_val) <> 'number' then
      raise exception 'Share value for % must be a number', v_key;
    end if;

    if (v_val::text)::numeric < 0 or (v_val::text)::numeric <> trunc((v_val::text)::numeric) then
      raise exception 'Share value for % must be a non-negative integer in paise', v_key;
    end if;

    v_sum := v_sum + ((v_val::text)::numeric)::bigint;
  end loop;

  if v_count = 0 then
    raise exception 'shares must include at least one trip member';
  end if;

  if v_sum <> new.amount_paise then
    raise exception 'Sum of shares (%) must equal amount_paise (%)', v_sum, new.amount_paise;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_validate_expense on public.ts_expenses;
create trigger trg_validate_expense
  before insert or update on public.ts_expenses
  for each row execute function public.validate_expense_row();

create or replace function public.validate_member_row()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_days integer;
  v_other_admins integer;
begin
  if tg_op = 'DELETE' then
    if old.role = 'admin' and exists (select 1 from public.ts_trips where trip_code = old.trip_code) then
      select count(*) into v_other_admins
      from public.ts_members
      where trip_code = old.trip_code and role = 'admin' and id <> old.id;
      if v_other_admins = 0 then
        raise exception 'Cannot remove the last admin of trip %', old.trip_code;
      end if;
    end if;
    return old;
  end if;

  select days into v_days from public.ts_trips where trip_code = new.trip_code;
  if not found then
    raise exception 'Trip % does not exist', new.trip_code;
  end if;

  if new.join_day < 1 or new.join_day > v_days then
    raise exception 'join_day (%) must be between 1 and trip duration (%)', new.join_day, v_days;
  end if;

  if new.leave_day is not null and (new.leave_day < new.join_day or new.leave_day > v_days) then
    raise exception 'leave_day (%) must be between join_day (%) and trip duration (%)', new.leave_day, new.join_day, v_days;
  end if;

  if tg_op = 'UPDATE' then
    if old.user_id is not null and new.user_id is distinct from old.user_id then
      raise exception 'Cannot reassign linked user_id on an existing member';
    end if;

    if old.role = 'admin' and new.role <> 'admin' then
      select count(*) into v_other_admins
      from public.ts_members
      where trip_code = new.trip_code and role = 'admin' and id <> new.id;
      if v_other_admins = 0 then
        raise exception 'Cannot demote the last admin of trip %', new.trip_code;
      end if;
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_validate_member on public.ts_members;
create trigger trg_validate_member
  before insert or update or delete on public.ts_members
  for each row execute function public.validate_member_row();

-- Table-level grants for authenticated role (RLS still enforces per-row access; anon gets no grants)
grant usage on schema public to authenticated;
grant select, insert, update, delete on table
  public.ts_trips,
  public.ts_members,
  public.ts_invites,
  public.ts_stops,
  public.ts_expenses
to authenticated;