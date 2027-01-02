-- SCENARIO-BASED EXAM: same protected 25-of-100 learning and attempt model as STANDARD BASIC SAFETY.
-- This migration preserves the existing Scenario questions and private answer keys.
-- It adds per-question learning metadata, personal attempts, progress, mastery and review.

begin;

alter table public.hse_scenario_questions
  add column if not exists difficulty text not null default 'intermediate';
alter table public.hse_scenario_questions
  add column if not exists arabic_explanation text not null default '';
alter table public.hse_scenario_questions
  add column if not exists references_json jsonb not null default '[]'::jsonb;
alter table public.hse_scenario_questions
  add column if not exists option_explanations jsonb not null default '{}'::jsonb;

alter table public.hse_scenario_questions
  drop constraint if exists hse_scenario_difficulty_check;
alter table public.hse_scenario_questions
  add constraint hse_scenario_difficulty_check
  check (difficulty in ('basic','intermediate','advanced'));

alter table public.hse_scenario_questions
  drop constraint if exists hse_scenario_references_array_check;
alter table public.hse_scenario_questions
  add constraint hse_scenario_references_array_check
  check (jsonb_typeof(references_json) = 'array');

alter table public.hse_scenario_questions
  drop constraint if exists hse_scenario_option_explanations_object_check;
alter table public.hse_scenario_questions
  add constraint hse_scenario_option_explanations_object_check
  check (jsonb_typeof(option_explanations) = 'object');

create table if not exists public.hse_scenario_attempts (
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
  total smallint not null default 25 check (total = 25),
  unanswered smallint,
  passed boolean,
  status text not null default 'in_progress' check (status in ('in_progress','submitted')),
  started_at timestamptz not null default now(),
  submitted_at timestamptz,
  constraint hse_scenario_attempt_has_25_questions check (cardinality(question_positions) = 25)
);

create unique index if not exists hse_scenario_one_open_attempt_per_employee
  on public.hse_scenario_attempts(employee_user_id)
  where status = 'in_progress';

create index if not exists hse_scenario_attempts_employee_history
  on public.hse_scenario_attempts(employee_user_id, submitted_at desc);

create table if not exists public.hse_scenario_question_mastery (
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  question_position integer not null references public.hse_scenario_questions(position) on delete cascade,
  last_correct_attempt_id uuid not null references public.hse_scenario_attempts(id) on delete cascade,
  correctly_answered_at timestamptz not null default now(),
  primary key (employee_user_id, question_position)
);

alter table public.hse_scenario_attempts enable row level security;
alter table public.hse_scenario_question_mastery enable row level security;
revoke all on public.hse_scenario_attempts from public, anon, authenticated;
revoke all on public.hse_scenario_question_mastery from public, anon, authenticated;
grant all on public.hse_scenario_attempts to service_role;
grant all on public.hse_scenario_question_mastery to service_role;

create or replace function public.start_hse_scenario_attempt(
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
  v_attempt public.hse_scenario_attempts%rowtype;
  v_positions integer[];
  v_questions jsonb;
  v_remaining integer;
  v_bank_count integer;
begin
  if p_employee_user_id is null
     or coalesce(length(btrim(p_employee_id)), 0) = 0
     or coalesce(length(btrim(p_candidate_name)), 0) = 0 then
    raise exception 'Verified employee identity is required.' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtext('scenario:' || p_employee_user_id::text));

  select * into v_attempt
  from public.hse_scenario_attempts
  where employee_user_id = p_employee_user_id
    and status = 'in_progress'
  order by started_at desc
  limit 1
  for update;

  select count(*)::integer into v_bank_count
  from public.hse_scenario_questions;

  if v_bank_count <> 100 then
    return jsonb_build_object('error','invalid_bank','questionCount',v_bank_count);
  end if;

  if (select count(*) from public.hse_scenario_questions
      where length(btrim(arabic_explanation)) > 0
        and jsonb_typeof(references_json) = 'array'
        and jsonb_array_length(references_json) > 0) <> 100 then
    return jsonb_build_object('error','incomplete_learning_content');
  end if;

  select count(*)::integer into v_remaining
  from public.hse_scenario_questions q
  where not exists (
    select 1 from public.hse_scenario_question_mastery m
    where m.employee_user_id = p_employee_user_id
      and m.question_position = q.position
  );

  if v_attempt.id is not null then
    v_positions := v_attempt.question_positions;
  else
    if v_remaining < 25 then
      return jsonb_build_object(
        'error','not_enough_questions',
        'remainingEligible',v_remaining
      );
    end if;

    select array_agg(selected.position order by selected.random_order)
      into v_positions
    from (
      select q.position, random() as random_order
      from public.hse_scenario_questions q
      where not exists (
        select 1 from public.hse_scenario_question_mastery m
        where m.employee_user_id = p_employee_user_id
          and m.question_position = q.position
      )
      order by random()
      limit 25
    ) as selected;

    if coalesce(cardinality(v_positions),0) <> 25 then
      return jsonb_build_object(
        'error','not_enough_questions',
        'remainingEligible',coalesce(v_remaining,0)
      );
    end if;

    insert into public.hse_scenario_attempts (
      employee_user_id, employee_id, candidate_name, question_positions, answers
    ) values (
      p_employee_user_id, btrim(p_employee_id), btrim(p_candidate_name), v_positions,
      (select jsonb_agg(null::jsonb) from generate_series(1,25))
    )
    returning * into v_attempt;
  end if;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.position::text,
        'position', selected.ordinality,
        'section', q.section,
        'difficulty', q.difficulty,
        'question', q.question,
        'options', q.options
      ) order by selected.ordinality
    ),
    '[]'::jsonb
  )
  into v_questions
  from unnest(v_positions) with ordinality as selected(position, ordinality)
  join public.hse_scenario_questions q on q.position = selected.position;

  return jsonb_build_object(
    'attemptId',v_attempt.id,
    'remainingEligible',v_remaining,
    'savedAnswers',v_attempt.answers,
    'questions',v_questions
  );
end;
$function$;

create or replace function public.save_hse_scenario_attempt_progress(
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
     or jsonb_array_length(p_answers) <> 25
     or exists (
       select 1 from jsonb_array_elements(p_answers) as a(value)
       where value <> 'null'::jsonb
         and (jsonb_typeof(value) <> 'number' or (value #>> '{}') !~ '^[0-3]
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
  v_attempt public.hse_scenario_attempts%rowtype;
  v_answer_json jsonb;
  v_answer integer;
  v_key integer;
  v_correct integer := 0;
  v_unanswered integer := 0;
  v_score integer;
  v_correct_positions integer[] := array[]::integer[];
  v_review jsonb;
  i integer;
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 25 then
    raise exception 'The submitted Scenario attempt is invalid.' using errcode = '22023';
  end if;

  select * into v_attempt
  from public.hse_scenario_attempts
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
  for update;

  if not found or v_attempt.status <> 'in_progress' then
    raise exception 'This Scenario attempt is no longer active.' using errcode = '55000';
  end if;

  for i in 1..25 loop
    v_answer_json := p_answers -> (i - 1);

    select k.answer into v_key
    from public.hse_scenario_answer_keys k
    where k.position = v_attempt.question_positions[i];

    if v_key is null then
      raise exception 'The Scenario answer key is incomplete.' using errcode = '55000';
    end if;

    if v_answer_json = 'null'::jsonb then
      v_unanswered := v_unanswered + 1;
    else
      if jsonb_typeof(v_answer_json) <> 'number'
         or (v_answer_json #>> '{}') !~ '^[0-3]$' then
        raise exception 'A Scenario answer is outside the valid option range.' using errcode = '22023';
      end if;

      v_answer := (v_answer_json #>> '{}')::integer;
      if v_answer = v_key then
        v_correct := v_correct + 1;
        v_correct_positions := array_append(v_correct_positions, v_attempt.question_positions[i]);
      end if;
    end if;
  end loop;

  v_score := round((v_correct::numeric / 25) * 100)::integer;

  update public.hse_scenario_attempts
  set answers = p_answers,
      department = left(coalesce(p_department,''),100),
      email = left(coalesce(p_email,''),150),
      score = v_score,
      correct = v_correct,
      unanswered = v_unanswered,
      passed = v_correct >= 15,
      status = 'submitted',
      submitted_at = now()
  where id = p_attempt_id;

  insert into public.hse_scenario_question_mastery (
    employee_user_id, question_position, last_correct_attempt_id, correctly_answered_at
  )
  select p_employee_user_id, correct_question.position, p_attempt_id, now()
  from unnest(v_correct_positions) as correct_question(position)
  on conflict (employee_user_id, question_position)
  do update set
    last_correct_attempt_id = excluded.last_correct_attempt_id,
    correctly_answered_at = excluded.correctly_answered_at;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.position::text,
        'position', selected.ordinality,
        'question', q.question,
        'options', q.options,
        'selectedAnswer', case
          when jsonb_typeof(p_answers -> (selected.ordinality - 1)) = 'number'
          then ((p_answers -> (selected.ordinality - 1)) #>> '{}')::integer
          else null
        end,
        'correctAnswer', k.answer,
        'isCorrect', case
          when jsonb_typeof(p_answers -> (selected.ordinality - 1)) = 'number'
          then (((p_answers -> (selected.ordinality - 1)) #>> '{}')::integer = k.answer)
          else false
        end,
        'arabicExplanation', q.arabic_explanation,
        'references', q.references_json,
        'optionExplanations', q.option_explanations
      ) order by selected.ordinality
    ),
    '[]'::jsonb
  )
  into v_review
  from unnest(v_attempt.question_positions) with ordinality as selected(position, ordinality)
  join public.hse_scenario_questions q on q.position = selected.position
  join public.hse_scenario_answer_keys k on k.position = selected.position;

  return jsonb_build_object(
    'submitted',true,
    'score',v_score,
    'correct',v_correct,
    'total',25,
    'unanswered',v_unanswered,
    'passed',v_correct >= 15,
    'review',v_review
  );
end;
$function$;

create or replace function public.publish_hse_scenario_learning_content(
  p_questions jsonb,
  p_published_by uuid
)
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_count integer;
begin
  if p_published_by is null or jsonb_typeof(p_questions) <> 'array'
     or jsonb_array_length(p_questions) <> 100 then
    raise exception 'The Scenario learning content requires exactly 100 question explanations.'
      using errcode = '22023';
  end if;

  select count(*)::integer into v_count
  from jsonb_array_elements(p_questions) as q(item)
  join public.hse_scenario_questions existing
    on existing.position = (q.item ->> 'position')::integer
   and existing.question = q.item ->> 'question'
  where coalesce(length(btrim(q.item ->> 'arabicExplanation')),0) > 0
    and jsonb_typeof(q.item -> 'references') = 'array'
    and jsonb_typeof(q.item -> 'optionExplanations') = 'object'
    and q.item ->> 'difficulty' in ('basic','intermediate','advanced');

  if v_count <> 100 then
    raise exception 'Scenario explanations must match every existing question exactly and include Arabic explanations, references, difficulty and option explanations.'
      using errcode = '22023';
  end if;

  if exists (select 1 from public.hse_scenario_attempts where status = 'in_progress') then
    raise exception 'Cannot update Scenario learning metadata while an attempt is in progress.'
      using errcode = '55000';
  end if;

  update public.hse_scenario_questions existing
  set difficulty = q.item ->> 'difficulty',
      arabic_explanation = btrim(q.item ->> 'arabicExplanation'),
      references_json = q.item -> 'references',
      option_explanations = q.item -> 'optionExplanations'
  from jsonb_array_elements(p_questions) as q(item)
  where existing.position = (q.item ->> 'position')::integer
    and existing.question = q.item ->> 'question';

  return 100;
end;
$function$;

revoke all on function public.start_hse_scenario_attempt(uuid,text,text) from public, anon, authenticated;
revoke all on function public.submit_hse_scenario_attempt(uuid,uuid,jsonb,text,text) from public, anon, authenticated;
revoke all on function public.save_hse_scenario_attempt_progress(uuid,uuid,jsonb) from public, anon, authenticated;
revoke all on function public.publish_hse_scenario_learning_content(jsonb,uuid) from public, anon, authenticated;
grant execute on function public.start_hse_scenario_attempt(uuid,text,text) to service_role;
grant execute on function public.submit_hse_scenario_attempt(uuid,uuid,jsonb,text,text) to service_role;
grant execute on function public.save_hse_scenario_attempt_progress(uuid,uuid,jsonb) to service_role;
grant execute on function public.publish_hse_scenario_learning_content(jsonb,uuid) to service_role;

notify pgrst, 'reload schema';
commit;
)
     ) then
    raise exception 'Invalid Scenario progress data.' using errcode = '22023';
  end if;

  update public.hse_scenario_attempts
  set answers = p_answers
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
    and status = 'in_progress';

  if not found then
    raise exception 'Scenario attempt not found or already submitted.' using errcode = '55000';
  end if;
  return true;
end;
$function$;

create or replace function public.submit_hse_scenario_attempt(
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
  v_attempt public.hse_scenario_attempts%rowtype;
  v_answer_json jsonb;
  v_answer integer;
  v_key integer;
  v_correct integer := 0;
  v_unanswered integer := 0;
  v_score integer;
  v_correct_positions integer[] := array[]::integer[];
  v_review jsonb;
  i integer;
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 25 then
    raise exception 'The submitted Scenario attempt is invalid.' using errcode = '22023';
  end if;

  select * into v_attempt
  from public.hse_scenario_attempts
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
  for update;

  if not found or v_attempt.status <> 'in_progress' then
    raise exception 'This Scenario attempt is no longer active.' using errcode = '55000';
  end if;

  for i in 1..25 loop
    v_answer_json := p_answers -> (i - 1);

    select k.answer into v_key
    from public.hse_scenario_answer_keys k
    where k.position = v_attempt.question_positions[i];

    if v_key is null then
      raise exception 'The Scenario answer key is incomplete.' using errcode = '55000';
    end if;

    if v_answer_json = 'null'::jsonb then
      v_unanswered := v_unanswered + 1;
    else
      if jsonb_typeof(v_answer_json) <> 'number'
         or (v_answer_json #>> '{}') !~ '^[0-3]$' then
        raise exception 'A Scenario answer is outside the valid option range.' using errcode = '22023';
      end if;

      v_answer := (v_answer_json #>> '{}')::integer;
      if v_answer = v_key then
        v_correct := v_correct + 1;
        v_correct_positions := array_append(v_correct_positions, v_attempt.question_positions[i]);
      end if;
    end if;
  end loop;

  v_score := round((v_correct::numeric / 25) * 100)::integer;

  update public.hse_scenario_attempts
  set answers = p_answers,
      department = left(coalesce(p_department,''),100),
      email = left(coalesce(p_email,''),150),
      score = v_score,
      correct = v_correct,
      unanswered = v_unanswered,
      passed = v_correct >= 15,
      status = 'submitted',
      submitted_at = now()
  where id = p_attempt_id;

  insert into public.hse_scenario_question_mastery (
    employee_user_id, question_position, last_correct_attempt_id, correctly_answered_at
  )
  select p_employee_user_id, correct_question.position, p_attempt_id, now()
  from unnest(v_correct_positions) as correct_question(position)
  on conflict (employee_user_id, question_position)
  do update set
    last_correct_attempt_id = excluded.last_correct_attempt_id,
    correctly_answered_at = excluded.correctly_answered_at;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.position::text,
        'position', selected.ordinality,
        'question', q.question,
        'options', q.options,
        'selectedAnswer', case
          when jsonb_typeof(p_answers -> (selected.ordinality - 1)) = 'number'
          then ((p_answers -> (selected.ordinality - 1)) #>> '{}')::integer
          else null
        end,
        'correctAnswer', k.answer,
        'isCorrect', case
          when jsonb_typeof(p_answers -> (selected.ordinality - 1)) = 'number'
          then (((p_answers -> (selected.ordinality - 1)) #>> '{}')::integer = k.answer)
          else false
        end,
        'arabicExplanation', q.arabic_explanation,
        'references', q.references_json,
        'optionExplanations', q.option_explanations
      ) order by selected.ordinality
    ),
    '[]'::jsonb
  )
  into v_review
  from unnest(v_attempt.question_positions) with ordinality as selected(position, ordinality)
  join public.hse_scenario_questions q on q.position = selected.position
  join public.hse_scenario_answer_keys k on k.position = selected.position;

  return jsonb_build_object(
    'submitted',true,
    'score',v_score,
    'correct',v_correct,
    'total',25,
    'unanswered',v_unanswered,
    'passed',v_correct >= 15,
    'review',v_review
  );
end;
$function$;

create or replace function public.publish_hse_scenario_learning_content(
  p_questions jsonb,
  p_published_by uuid
)
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_count integer;
begin
  if p_published_by is null or jsonb_typeof(p_questions) <> 'array'
     or jsonb_array_length(p_questions) <> 100 then
    raise exception 'The Scenario learning content requires exactly 100 question explanations.'
      using errcode = '22023';
  end if;

  select count(*)::integer into v_count
  from jsonb_array_elements(p_questions) as q(item)
  join public.hse_scenario_questions existing
    on existing.position = (q.item ->> 'position')::integer
   and existing.question = q.item ->> 'question'
  where coalesce(length(btrim(q.item ->> 'arabicExplanation')),0) > 0
    and jsonb_typeof(q.item -> 'references') = 'array'
    and jsonb_typeof(q.item -> 'optionExplanations') = 'object'
    and q.item ->> 'difficulty' in ('basic','intermediate','advanced');

  if v_count <> 100 then
    raise exception 'Scenario explanations must match every existing question exactly and include Arabic explanations, references, difficulty and option explanations.'
      using errcode = '22023';
  end if;

  update public.hse_scenario_questions existing
  set difficulty = q.item ->> 'difficulty',
      arabic_explanation = btrim(q.item ->> 'arabicExplanation'),
      references_json = q.item -> 'references',
      option_explanations = q.item -> 'optionExplanations'
  from jsonb_array_elements(p_questions) as q(item)
  where existing.position = (q.item ->> 'position')::integer
    and existing.question = q.item ->> 'question';

  return 100;
end;
$function$;

revoke all on function public.start_hse_scenario_attempt(uuid,text,text) from public, anon, authenticated;
revoke all on function public.submit_hse_scenario_attempt(uuid,uuid,jsonb,text,text) from public, anon, authenticated;
revoke all on function public.publish_hse_scenario_learning_content(jsonb,uuid) from public, anon, authenticated;
grant execute on function public.start_hse_scenario_attempt(uuid,text,text) to service_role;
grant execute on function public.submit_hse_scenario_attempt(uuid,uuid,jsonb,text,text) to service_role;
grant execute on function public.publish_hse_scenario_learning_content(jsonb,uuid) to service_role;

notify pgrst, 'reload schema';
commit;
