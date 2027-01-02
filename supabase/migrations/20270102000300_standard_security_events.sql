-- STANDARD BASIC SAFETY: include its submissions in the shared security event log.
-- Apply after supabase-security-hardening.sql. This does not touch question banks.

begin;

alter table public.hse_security_events
  drop constraint if exists hse_security_events_exam_id_check;

alter table public.hse_security_events
  add constraint hse_security_events_exam_id_check
  check (exam_id is null or exam_id in ('general', 'scenario', 'standard'));

notify pgrst, 'reload schema';

commit;
