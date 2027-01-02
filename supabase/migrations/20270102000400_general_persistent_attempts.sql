-- GENERAL CONSTRUCTION HSE: persistent 100-question employee attempts.
-- Keeps General attempts and answers isolated from Standard and Scenario.

begin;

create table if not exists public.hse_general_attempts (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  employee_id text not null,
  candidate_name text not null,
  department text not null default '',
  email text not null default '',
  question_positions integer[] not null,
  answers jsonb not null default '[]'::jsonb,
  score integer,
  correct smallint,
  total smallint not null default 100 check (total = 100),
  unanswered smallint,
  passed boolean,
  status text not null default 'in_progress' check (status in ('in_progress','submitted')),
  started_at timestamptz not null default now(),
  submitted_at timestamptz,
  constraint hse_general_attempt_has_100_questions check (cardinality(question_positions) = 100)
);

create unique index if not exists hse_general_one_open_attempt_per_employee
  on public.hse_general_attempts(employee_user_id)
  where status = 'in_progress';

create index if not exists hse_general_attempts_employee_history
  on public.hse_general_attempts(employee_user_id, started_at desc);

alter table public.hse_general_attempts enable row level security;
revoke all on public.hse_general_attempts from public, anon, authenticated;
grant all on public.hse_general_attempts to service_role;

create or replace function public.start_hse_general_attempt(
  p_employee_user_id uuid,
  p_employee_id text,
  p_candidate_name text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_attempt public.hse_general_attempts%rowtype;
  v_positions integer[];
  v_questions jsonb;
  v_question_count integer;
  v_key_count integer;
begin
  if p_employee_user_id is null
     or coalesce(length(btrim(p_employee_id)), 0) = 0
     or coalesce(length(btrim(p_candidate_name)), 0) = 0 then
    raise exception 'Verified employee identity is required.' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtext('general:' || p_employee_user_id::text));

  select * into v_attempt
  from public.hse_general_attempts
  where employee_user_id = p_employee_user_id
    and status = 'in_progress'
  order by started_at desc
  limit 1
  for update;

  if v_attempt.id is null then
    select count(*)::integer into v_question_count
    from public.hse_exam_questions;
    select count(*)::integer into v_key_count
    from public.hse_exam_answer_keys;

    if v_question_count <> 100 or v_key_count <> 100 then
      return jsonb_build_object(
        'error','invalid_bank',
        'questionCount',v_question_count,
        'answerKeyCount',v_key_count
      );
    end if;

    select array_agg(position order by position)
      into v_positions
    from public.hse_exam_questions;

    if coalesce(cardinality(v_positions),0) <> 100
       or v_positions[1] <> 1
       or v_positions[100] <> 100 then
      return jsonb_build_object('error','invalid_bank','questionCount',v_question_count);
    end if;

    insert into public.hse_general_attempts (
      employee_user_id, employee_id, candidate_name, question_positions, answers
    ) values (
      p_employee_user_id, btrim(p_employee_id), btrim(p_candidate_name), v_positions,
      (select jsonb_agg('null'::jsonb) from generate_series(1,100))
    )
    returning * into v_attempt;
  end if;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.position::text,
        'position', selected.ordinality,
        'section', q.section,
        'question', q.question,
        'options', q.options
      ) order by selected.ordinality
    ),
    '[]'::jsonb
  )
  into v_questions
  from unnest(v_attempt.question_positions) with ordinality as selected(position, ordinality)
  join public.hse_exam_questions q on q.position = selected.position;

  if jsonb_array_length(v_questions) <> 100 then
    raise exception 'The General examination bank changed during an active attempt.'
      using errcode = '55000';
  end if;

  return jsonb_build_object(
    'attemptId',v_attempt.id,
    'savedAnswers',v_attempt.answers,
    'questions',v_questions
  );
end;
$function$;

create or replace function public.save_hse_general_attempt_progress(
  p_employee_user_id uuid,
  p_attempt_id uuid,
  p_answers jsonb
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 100
     or exists (
       select 1 from jsonb_array_elements(p_answers) as a(value)
       where value <> 'null'::jsonb
         and (
           jsonb_typeof(value) <> 'number'
           or (value #>> '{}') !~ '^[0-3]$'
         )
     ) then
    raise exception 'The saved General examination progress is invalid.' using errcode = '22023';
  end if;

  update public.hse_general_attempts
  set answers = p_answers
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
    and status = 'in_progress';

  if not found then
    raise exception 'This General examination attempt is no longer active.' using errcode = '55000';
  end if;

  return true;
end;
$function$;

create or replace function public.submit_hse_general_attempt(
  p_employee_user_id uuid,
  p_attempt_id uuid,
  p_answers jsonb,
  p_department text default '',
  p_email text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_attempt public.hse_general_attempts%rowtype;
  v_answer_json jsonb;
  v_answer integer;
  v_key integer;
  v_correct integer := 0;
  v_unanswered integer := 0;
  v_score integer;
  i integer;
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 100
     or coalesce(length(p_department),0) > 100
     or coalesce(length(p_email),0) > 150 then
    raise exception 'The submitted General examination attempt is invalid.' using errcode = '22023';
  end if;

  if length(btrim(coalesce(p_email,''))) > 0
     and btrim(p_email) !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' then
    raise exception 'The candidate email address is invalid.' using errcode = '22023';
  end if;

  select * into v_attempt
  from public.hse_general_attempts
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
  for update;

  if not found or v_attempt.status <> 'in_progress' then
    raise exception 'This General examination attempt is no longer active.' using errcode = '55000';
  end if;

  if cardinality(v_attempt.question_positions) <> 100 then
    raise exception 'The General attempt question list is incomplete.' using errcode = '55000';
  end if;

  for i in 1..100 loop
    v_answer_json := p_answers -> (i - 1);

    select k.answer into v_key
    from public.hse_exam_answer_keys k
    where k.position = v_attempt.question_positions[i];

    if v_key is null then
      raise exception 'The General examination answer key is incomplete.' using errcode = '55000';
    end if;

    if v_answer_json = 'null'::jsonb then
      v_unanswered := v_unanswered + 1;
    else
      if jsonb_typeof(v_answer_json) <> 'number'
         or (v_answer_json #>> '{}') !~ '^[0-3]$' then
        raise exception 'A General examination answer is outside the valid option range.' using errcode = '22023';
      end if;
      v_answer := (v_answer_json #>> '{}')::integer;
      if v_answer = v_key then
        v_correct := v_correct + 1;
      end if;
    end if;
  end loop;

  v_score := round((v_correct::numeric / 100) * 100)::integer;

  update public.hse_general_attempts
  set answers = p_answers,
      department = left(coalesce(p_department,''),100),
      email = left(coalesce(p_email,''),150),
      score = v_score,
      correct = v_correct,
      unanswered = v_unanswered,
      passed = v_correct >= 60,
      status = 'submitted',
      submitted_at = now()
  where id = p_attempt_id;

  return jsonb_build_object(
    'submitted',true,
    'score',v_score,
    'correct',v_correct,
    'total',100,
    'unanswered',v_unanswered,
    'passed',v_correct >= 60
  );
end;
$function$;

revoke all on function public.start_hse_general_attempt(uuid,text,text)
  from public, anon, authenticated;
revoke all on function public.save_hse_general_attempt_progress(uuid,uuid,jsonb)
  from public, anon, authenticated;
revoke all on function public.submit_hse_general_attempt(uuid,uuid,jsonb,text,text)
  from public, anon, authenticated;

grant execute on function public.start_hse_general_attempt(uuid,text,text) to service_role;
grant execute on function public.save_hse_general_attempt_progress(uuid,uuid,jsonb) to service_role;
grant execute on function public.submit_hse_general_attempt(uuid,uuid,jsonb,text,text) to service_role;

notify pgrst, 'reload schema';

commit;
