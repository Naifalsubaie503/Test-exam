-- SAFETY OFFICER GUIDE: private employee accounts and profile records.
-- Run after supabase-schema.sql and supabase-security-hardening.sql.
-- The employee allowlist is private; only the server-side hse-identity function
-- can read or change it. No employee activation codes are stored in this file.

begin;

create table if not exists public.hse_employee_allowlist (
  employee_id text primary key check (employee_id ~ '^[0-9]{6}$'),
  status text not null default 'available'
    check (status in ('available', 'active', 'disabled')),
  activation_code_hash text
    check (activation_code_hash is null or activation_code_hash ~ '^[0-9a-f]{64}$'),
  activation_code_expires_at timestamptz,
  auth_user_id uuid unique references auth.users(id) on delete set null,
  password_reset_required boolean not null default false,
  contact_phone text check (contact_phone is null or contact_phone ~ '^9665[0-9]{8}$'),
  activated_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist
  add column if not exists activation_code_expires_at timestamptz;
alter table public.hse_employee_allowlist
  add column if not exists password_reset_required boolean not null default false;
alter table public.hse_employee_allowlist
  add column if not exists contact_phone text;
alter table public.hse_employee_allowlist
  drop constraint if exists hse_employee_allowlist_contact_phone_check;
alter table public.hse_employee_allowlist
  add constraint hse_employee_allowlist_contact_phone_check
  check (contact_phone is null or contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;
alter table public.hse_activation_requests enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_activation_requests from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;



-- Create an activation request and reserve the employee's one-time code atomically.
create or replace function public.create_hse_activation_request(
  p_employee_id text,
  p_full_name text,
  p_contact_phone text,
  p_activation_code_hash text,
  p_activation_code_ciphertext text,
  p_activation_code_expires_at timestamptz,
  p_approve_token_hash text,
  p_reject_token_hash text
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
  v_request_id uuid;
begin
  if p_employee_id !~ '^[0-9]{6}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or length(btrim(p_full_name)) < 2
     or p_contact_phone !~ '^9665[0-9]{8}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or p_activation_code_hash !~ '^[0-9a-f]{64}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or p_approve_token_hash !~ '^[0-9a-f]{64}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or p_reject_token_hash !~ '^[0-9a-f]{64}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or p_activation_code_ciphertext = ''
     or p_activation_code_expires_at <= now() then
    raise exception 'Invalid activation request parameters.' using errcode = '22023';
  end if;

  update public.hse_activation_requests
  set status = 'expired', approve_token_hash = null, reject_token_hash = null, updated_at = now()
  where employee_id = p_employee_id and status = 'pending'
    and activation_code_expires_at <= now();

  update public.hse_employee_allowlist
  set activation_code_hash = null, activation_code_expires_at = null, updated_at = now()
  where employee_id = p_employee_id and status = 'available'
    and auth_user_id is null and activation_code_expires_at <= now();

  update public.hse_employee_allowlist
  set activation_code_hash = p_activation_code_hash,
      activation_code_expires_at = p_activation_code_expires_at,
      contact_phone = p_contact_phone,
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and auth_user_id is null
    and (activation_code_hash is null or activation_code_expires_at is null or activation_code_expires_at <= now())
  returning employee_id into v_claimed;

  if v_claimed is null then
    return null;
  end if;

  insert into public.hse_activation_requests (
    employee_id, full_name, contact_phone, activation_code_hash,
    activation_code_ciphertext, activation_code_expires_at,
    approve_token_hash, reject_token_hash
  ) values (
    p_employee_id, btrim(p_full_name), p_contact_phone, p_activation_code_hash,
    p_activation_code_ciphertext, p_activation_code_expires_at,
    p_approve_token_hash, p_reject_token_hash
  ) returning id into v_request_id;

  return v_request_id;
end;
$function$;

revoke all on function public.create_hse_activation_request(text, text, text, text, text, timestamptz, text, text)
  from public, anon, authenticated;
grant execute on function public.create_hse_activation_request(text, text, text, text, text, timestamptz, text, text)
  to service_role;


-- Resolve only a pending request whose one-time button token matches.
create or replace function public.decide_hse_activation_request(
  p_token_hash text,
  p_admin_wa_id text,
  p_message_id text
)
returns table (
  request_id uuid,
  employee_id text,
  full_name text,
  contact_phone text,
  activation_code_ciphertext text,
  activation_code_expires_at timestamptz,
  decision text
)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_request public.hse_activation_requests%rowtype;
  v_decision text;
begin
  if p_token_hash !~ '^[0-9a-f]{64}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or p_admin_wa_id !~ '^9665[0-9]{8}
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;

     or coalesce(length(p_message_id), 0) > 160 then
    raise exception 'Invalid activation decision parameters.' using errcode = '22023';
  end if;

  select * into v_request
  from public.hse_activation_requests
  where status = 'pending'
    and (approve_token_hash = p_token_hash or reject_token_hash = p_token_hash)
  for update;

  if not found then
    return;
  end if;

  if v_request.activation_code_expires_at <= now() then
    v_decision := 'expired';
  elsif v_request.approve_token_hash = p_token_hash then
    v_decision := 'approved';
  else
    v_decision := 'rejected';
  end if;

  update public.hse_activation_requests
  set status = v_decision,
      approve_token_hash = null,
      reject_token_hash = null,
      admin_wa_id = p_admin_wa_id,
      decision_message_id = p_message_id,
      decided_at = now(),
      updated_at = now()
  where id = v_request.id;

  if v_decision in ('rejected', 'expired') then
    update public.hse_employee_allowlist
    set activation_code_hash = null, activation_code_expires_at = null, updated_at = now()
    where employee_id = v_request.employee_id
      and activation_code_hash = v_request.activation_code_hash;
  end if;

  return query select
    v_request.id,
    v_request.employee_id,
    v_request.full_name,
    v_request.contact_phone,
    case when v_decision = 'approved' then v_request.activation_code_ciphertext else '' end,
    v_request.activation_code_expires_at,
    v_decision;
end;
$function$;

revoke all on function public.decide_hse_activation_request(text, text, text)
  from public, anon, authenticated;
grant execute on function public.decide_hse_activation_request(text, text, text)
  to service_role;


-- Store whether the approved code was successfully sent to the employee.
create or replace function public.complete_hse_activation_delivery(
  p_request_id uuid,
  p_message_id text,
  p_delivered boolean
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
begin
  update public.hse_activation_requests
  set status = case when p_delivered then 'delivered' else 'approved_delivery_failed' end,
      employee_message_id = nullif(p_message_id, ''),
      updated_at = now()
  where id = p_request_id and status = 'approved';
  return found;
end;
$function$;

revoke all on function public.complete_hse_activation_delivery(uuid, text, boolean)
  from public, anon, authenticated;
grant execute on function public.complete_hse_activation_delivery(uuid, text, boolean)
  to service_role;

notify pgrst, 'reload schema';
commit;
);

-- Pending activation requests hold encrypted codes until an administrator decides.
-- Raw approval/rejection tokens are never stored; only their SHA-256 hashes are kept.
create table if not exists public.hse_activation_requests (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.hse_employee_allowlist(employee_id) on delete cascade,
  full_name text not null check (length(btrim(full_name)) between 2 and 100),
  contact_phone text not null check (contact_phone ~ '^9665[0-9]{8}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_hash text not null check (activation_code_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  activation_code_ciphertext text not null,
  activation_code_expires_at timestamptz not null,
  approve_token_hash text check (approve_token_hash is null or approve_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  reject_token_hash text check (reject_token_hash is null or reject_token_hash ~ '^[0-9a-f]{64}

create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'delivered', 'approved_delivery_failed', 'notification_failed', 'expired')),
  admin_message_id text,
  admin_wa_id text,
  decision_message_id text,
  employee_message_id text,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);

create unique index if not exists hse_activation_requests_one_pending_employee_idx
  on public.hse_activation_requests(employee_id) where status = 'pending';
create index if not exists hse_activation_requests_created_idx
  on public.hse_activation_requests(created_at desc);


create table if not exists public.hse_employee_records (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  record_type text not null check (record_type in ('report', 'observation')),
  title text not null check (length(btrim(title)) between 3 and 160),
  details text not null check (length(btrim(details)) between 5 and 12000),
  location text not null default '' check (length(location) <= 240),
  status text not null default 'submitted'
    check (status in ('submitted', 'under_review', 'closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create index if not exists hse_employee_records_owner_date_idx
  on public.hse_employee_records (employee_user_id, created_at desc);
create index if not exists hse_employee_records_type_date_idx
  on public.hse_employee_records (record_type, created_at desc);

create table if not exists public.hse_employee_audit_log (
  id bigint generated always as identity primary key,
  record_id uuid references public.hse_employee_records(id) on delete set null,
  employee_user_id uuid references auth.users(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null check (action in ('record_created', 'record_updated', 'profile_updated', 'employee_disabled', 'employee_enabled', 'activation_code_issued', 'employee_registered')),
  old_values jsonb not null default '{}'::jsonb,
  new_values jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);


alter table public.hse_employee_audit_log
  drop constraint if exists hse_employee_audit_log_action_check;
alter table public.hse_employee_audit_log
  add constraint hse_employee_audit_log_action_check
  check (action in (
    'record_created', 'record_updated', 'profile_updated',
    'employee_disabled', 'employee_enabled',
    'activation_code_issued', 'activation_request_received', 'employee_registered', 'password_reset', 'password_change_completed'
  ));

create index if not exists hse_employee_audit_log_created_idx
  on public.hse_employee_audit_log (created_at desc);
create index if not exists hse_employee_audit_log_employee_idx
  on public.hse_employee_audit_log (employee_user_id, created_at desc);

create table if not exists public.hse_identity_rate_limits (
  identity_hash text primary key check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hse_employee_allowlist enable row level security;
alter table public.hse_employee_profiles enable row level security;
alter table public.hse_employee_records enable row level security;
alter table public.hse_employee_audit_log enable row level security;
alter table public.hse_identity_rate_limits enable row level security;

revoke all on public.hse_employee_allowlist from anon, authenticated;
revoke all on public.hse_identity_rate_limits from anon, authenticated;
revoke all on public.hse_employee_profiles from anon, authenticated;
revoke all on public.hse_employee_records from anon, authenticated;
revoke all on public.hse_employee_audit_log from anon, authenticated;

grant select on public.hse_employee_profiles, public.hse_employee_records to authenticated;
revoke insert, update, delete on public.hse_employee_records from anon, authenticated;
grant select on public.hse_employee_audit_log to authenticated;
grant all on public.hse_employee_allowlist, public.hse_employee_profiles,
  public.hse_employee_records, public.hse_employee_audit_log,
  public.hse_identity_rate_limits to service_role;
grant usage, select on sequence public.hse_employee_audit_log_id_seq to service_role;

create or replace function public.is_hse_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from public.hse_admins where user_id = auth.uid()
  );
$function$;

revoke all on function public.is_hse_admin() from public, anon;
grant execute on function public.is_hse_admin() to authenticated;

drop policy if exists hse_employee_profile_read_own_or_admin on public.hse_employee_profiles;
create policy hse_employee_profile_read_own_or_admin
on public.hse_employee_profiles
for select to authenticated
using (user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_read_own_or_admin on public.hse_employee_records;
create policy hse_employee_record_read_own_or_admin
on public.hse_employee_records
for select to authenticated
using (employee_user_id = auth.uid() or public.is_hse_admin());

drop policy if exists hse_employee_record_insert_own on public.hse_employee_records;
create policy hse_employee_record_insert_own
on public.hse_employee_records
for insert to authenticated
with check (employee_user_id = auth.uid() and status = 'submitted' and updated_by is null);

drop policy if exists hse_employee_record_update_admin on public.hse_employee_records;
create policy hse_employee_record_update_admin
on public.hse_employee_records
for update to authenticated
using (public.is_hse_admin())
with check (public.is_hse_admin());

drop policy if exists hse_employee_audit_read_admin on public.hse_employee_audit_log;
create policy hse_employee_audit_read_admin
on public.hse_employee_audit_log
for select to authenticated
using (public.is_hse_admin());

-- Claim an allowlisted employee ID and create the profile in one transaction.
create or replace function public.claim_hse_employee_access(
  p_employee_id text,
  p_activation_hash text,
  p_user_id uuid,
  p_full_name text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_claimed text;
begin
  if p_employee_id !~ '^[0-9]{6}$'
     or p_activation_hash !~ '^[0-9a-f]{64}$'
     or p_user_id is null
     or length(btrim(p_full_name)) < 2
     or length(p_full_name) > 100 then
    return false;
  end if;

  update public.hse_employee_allowlist
  set status = 'active',
      activation_code_hash = null,
      activation_code_expires_at = null,
      auth_user_id = p_user_id,
      activated_at = now(),
      updated_at = now()
  where employee_id = p_employee_id
    and status = 'available'
    and activation_code_hash = p_activation_hash
    and activation_code_expires_at > now()
    and auth_user_id is null
  returning employee_id into v_claimed;

  if v_claimed is null then
    return false;
  end if;

  insert into public.hse_employee_profiles (user_id, employee_id, full_name)
  values (p_user_id, p_employee_id, btrim(p_full_name));

  insert into public.hse_employee_audit_log (
    employee_user_id, actor_user_id, action, new_values
  ) values (
    p_user_id, p_user_id, 'employee_registered',
    jsonb_build_object('employee_id', p_employee_id, 'full_name', btrim(p_full_name))
  );

  return true;
end;
$function$;

revoke all on function public.claim_hse_employee_access(text, text, uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_hse_employee_access(text, text, uuid, text)
  to service_role;

-- Atomic registration limit: five attempts per source fingerprint in 30 minutes,
-- followed by a 30-minute block. Only a keyed HMAC of the IP is stored.
create or replace function public.consume_hse_identity_limit(
  p_identity_hash text,
  p_max_attempts integer default 5,
  p_window_seconds integer default 1800,
  p_block_seconds integer default 1800
)
returns table (allowed boolean, attempt_count integer, retry_after_seconds integer)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_identity_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
begin
  if p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1 or p_window_seconds < 1 or p_block_seconds < 1 then
    raise exception 'Invalid identity rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_identity_rate_limits (identity_hash)
  values (p_identity_hash)
  on conflict (identity_hash) do nothing;

  select * into v_row
  from public.hse_identity_rate_limits
  where identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    return query select false, v_row.attempts,
      greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_identity_rate_limits
    set window_started_at = v_now, attempts = 1, blocked_until = null, updated_at = v_now
    where identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;

  update public.hse_identity_rate_limits
  set attempts = v_attempts,
      blocked_until = case when v_blocked then v_now + make_interval(secs => p_block_seconds) else null end,
      updated_at = v_now
  where identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts,
    case when v_blocked then p_block_seconds else 0 end;
end;
$function$;

revoke all on function public.consume_hse_identity_limit(text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_identity_limit(text, integer, integer, integer)
  to service_role;

-- Approved employee IDs: 21 entries, 191600 through 191620 inclusive.
insert into public.hse_employee_allowlist (employee_id)
select employee_number::text
from generate_series(191600, 191620) as seed(employee_number)
on conflict (employee_id) do nothing;



create or replace function public.prune_hse_identity_rate_limits()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_identity_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_identity_rate_limits() from public, anon, authenticated;
grant execute on function public.prune_hse_identity_rate_limits() to service_role;

notify pgrst, 'reload schema';
commit;
