-- Permit the existing Standard examination to write its own security events.
-- No question, answer-key, attempt or employee data is modified by this migration.

begin;

alter table public.hse_security_events
  drop constraint if exists hse_security_events_exam_id_check;

alter table public.hse_security_events
  add constraint hse_security_events_exam_id_check
  check (exam_id is null or exam_id in ('general', 'scenario', 'standard'));

notify pgrst, 'reload schema';

commit;
