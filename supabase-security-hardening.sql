-- SAFETY OFFICER GUIDE: security hardening migration
-- Run only after supabase-schema.sql. This creates server-only rate-limit
-- counters and a privacy-minimised security event log.

begin;

create table if not exists public.hse_security_rate_limits (
  scope text not null check (scope in ('questions', 'submission', 'turnstile_failure')),
  identity_hash text not null check (identity_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0 check (attempts >= 0),
  blocked_until timestamptz,
  updated_at timestamptz not null default now(),
  primary key (scope, identity_hash)
);

create table if not exists public.hse_security_events (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  event_type text not null check (event_type in (
    'rate_limited',
    'turnstile_rejected',
    'turnstile_blocked',
    'security_unavailable',
    'submission_saved',
    'admin_denied',
    'invalid_request'
  )),
  identity_hash text check (identity_hash is null or identity_hash ~ '^[0-9a-f]{64}$'),
  exam_id text check (exam_id is null or exam_id in ('general', 'scenario', 'standard')),
  http_status smallint,
  details jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object')
);

create index if not exists hse_security_events_created_at_idx
  on public.hse_security_events (created_at desc);

alter table public.hse_security_rate_limits enable row level security;
alter table public.hse_security_events enable row level security;

revoke all on public.hse_security_rate_limits from anon, authenticated;
revoke all on public.hse_security_events from anon, authenticated;
grant all on public.hse_security_rate_limits to service_role;
grant all on public.hse_security_events to service_role;
grant usage, select on sequence public.hse_security_events_id_seq to service_role;

create or replace function public.consume_hse_security_limit(
  p_scope text,
  p_identity_hash text,
  p_max_attempts integer,
  p_window_seconds integer,
  p_block_seconds integer
)
returns table (
  allowed boolean,
  attempt_count integer,
  retry_after_seconds integer
)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_now timestamptz := clock_timestamp();
  v_row public.hse_security_rate_limits%rowtype;
  v_attempts integer;
  v_blocked boolean;
  v_retry integer;
begin
  if p_scope not in ('questions', 'submission', 'turnstile_failure')
     or p_identity_hash !~ '^[0-9a-f]{64}$'
     or p_max_attempts < 1
     or p_window_seconds < 1
     or p_block_seconds < 1 then
    raise exception 'Invalid rate-limit parameters.' using errcode = '22023';
  end if;

  insert into public.hse_security_rate_limits (scope, identity_hash)
  values (p_scope, p_identity_hash)
  on conflict (scope, identity_hash) do nothing;

  select * into v_row
  from public.hse_security_rate_limits
  where scope = p_scope and identity_hash = p_identity_hash
  for update;

  if v_row.blocked_until is not null and v_row.blocked_until > v_now then
    v_retry := greatest(1, ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer);
    return query select false, v_row.attempts, v_retry;
    return;
  end if;

  if v_row.blocked_until is not null
     or v_row.window_started_at <= v_now - make_interval(secs => p_window_seconds) then
    update public.hse_security_rate_limits
    set window_started_at = v_now,
        attempts = 1,
        blocked_until = null,
        updated_at = v_now
    where scope = p_scope and identity_hash = p_identity_hash;
    return query select true, 1, 0;
    return;
  end if;

  v_attempts := v_row.attempts + 1;
  v_blocked := v_attempts > p_max_attempts;
  v_retry := case when v_blocked then p_block_seconds else 0 end;

  update public.hse_security_rate_limits
  set attempts = v_attempts,
      blocked_until = case
        when v_blocked then v_now + make_interval(secs => p_block_seconds)
        else null
      end,
      updated_at = v_now
  where scope = p_scope and identity_hash = p_identity_hash;

  return query select not v_blocked, v_attempts, v_retry;
end;
$function$;

revoke all on function public.consume_hse_security_limit(text, text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.consume_hse_security_limit(text, text, integer, integer, integer)
  to service_role;

-- Run this function periodically to remove old event records and stale counters.
create or replace function public.prune_hse_security_events()
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_deleted integer;
begin
  delete from public.hse_security_events
  where created_at < now() - interval '90 days';
  get diagnostics v_deleted = row_count;
  delete from public.hse_security_rate_limits
  where updated_at < now() - interval '2 days'
    and (blocked_until is null or blocked_until < now());
  return v_deleted;
end;
$function$;

revoke all on function public.prune_hse_security_events() from public, anon, authenticated;
grant execute on function public.prune_hse_security_events() to service_role;

commit;
