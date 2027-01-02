-- STANDARD BASIC SAFETY: isolated 25-question MCQ engine.
-- Apply this migration only after reviewing the Standard bank and confirming
-- the Supabase project already has the base, security-hardening and employee
-- security migrations applied.

begin;

create table if not exists public.hse_standard_questions (
  question_id text primary key,
  position integer not null unique check (position between 1 and 100),
  section text not null,
  difficulty text not null check (difficulty in ('basic','intermediate','advanced')),
  question text not null,
  options jsonb not null,
  arabic_explanation text not null,
  references_json jsonb not null default '[]'::jsonb,
  option_explanations jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint hse_standard_options_are_array check (jsonb_typeof(options) = 'array' and jsonb_array_length(options) = 4),
  constraint hse_standard_references_are_array check (jsonb_typeof(references_json) = 'array'),
  constraint hse_standard_option_explanations_object check (jsonb_typeof(option_explanations) = 'object')
);

create table if not exists public.hse_standard_answer_keys (
  question_id text primary key references public.hse_standard_questions(question_id) on delete cascade,
  answer smallint not null check (answer between 0 and 3)
);

create table if not exists public.hse_standard_attempts (
  id uuid primary key default gen_random_uuid(),
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  employee_id text not null,
  candidate_name text not null,
  department text not null default '',
  email text not null default '',
  question_ids text[] not null,
  answers jsonb not null default '[]'::jsonb,
  score integer,
  correct smallint,
  total smallint not null default 25 check (total = 25),
  unanswered smallint,
  passed boolean,
  status text not null default 'in_progress' check (status in ('in_progress','submitted')),
  started_at timestamptz not null default now(),
  submitted_at timestamptz,
  constraint hse_standard_attempt_has_25_questions check (cardinality(question_ids) = 25)
);

create unique index if not exists hse_standard_one_open_attempt_per_employee
  on public.hse_standard_attempts(employee_user_id)
  where status = 'in_progress';

create index if not exists hse_standard_attempts_employee_history
  on public.hse_standard_attempts(employee_user_id, submitted_at desc);

create table if not exists public.hse_standard_question_mastery (
  employee_user_id uuid not null references auth.users(id) on delete cascade,
  question_id text not null references public.hse_standard_questions(question_id) on delete cascade,
  last_correct_attempt_id uuid not null references public.hse_standard_attempts(id) on delete cascade,
  correctly_answered_at timestamptz not null default now(),
  primary key (employee_user_id, question_id)
);

alter table public.hse_standard_questions enable row level security;
alter table public.hse_standard_answer_keys enable row level security;
alter table public.hse_standard_attempts enable row level security;
alter table public.hse_standard_question_mastery enable row level security;

revoke all on public.hse_standard_questions from public, anon, authenticated;
revoke all on public.hse_standard_answer_keys from public, anon, authenticated;
revoke all on public.hse_standard_attempts from public, anon, authenticated;
revoke all on public.hse_standard_question_mastery from public, anon, authenticated;
grant all on public.hse_standard_questions to service_role;
grant all on public.hse_standard_answer_keys to service_role;
grant all on public.hse_standard_attempts to service_role;
grant all on public.hse_standard_question_mastery to service_role;

create or replace function public.publish_hse_standard_question_bank(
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
  if p_published_by is null
     or jsonb_typeof(p_questions) <> 'array'
     or jsonb_array_length(p_questions) <> 100 then
    raise exception 'Standard Basic Safety requires exactly 100 questions and an administrator.'
      using errcode = '22023';
  end if;

  select count(*) into v_count
  from jsonb_array_elements(p_questions) as q(item)
  where jsonb_typeof(q.item) = 'object'
    and coalesce(length(btrim(q.item ->> 'id')), 0) between 1 and 100
    and coalesce(length(btrim(q.item ->> 'section')), 0) between 1 and 150
    and q.item ->> 'difficulty' in ('basic','intermediate','advanced')
    and coalesce(length(btrim(q.item ->> 'question')), 0) between 1 and 1000
    and jsonb_typeof(q.item -> 'options') = 'array'
    and jsonb_array_length(q.item -> 'options') = 4
    and (q.item ->> 'answer') ~ '^[0-3]$'
    and coalesce(length(btrim(q.item ->> 'arabicExplanation')), 0) > 0
    and jsonb_typeof(q.item -> 'references') = 'array';

  if v_count <> 100 then
    raise exception 'One or more Standard questions failed validation.'
      using errcode = '22023';
  end if;

  if (
    select count(distinct q.item ->> 'id')
    from jsonb_array_elements(p_questions) as q(item)
  ) <> 100 then
    raise exception 'Duplicate Standard question IDs are not allowed.'
      using errcode = '22023';
  end if;

  if (
    select count(distinct lower(btrim(q.item ->> 'question')))
    from jsonb_array_elements(p_questions) as q(item)
  ) <> 100 then
    raise exception 'Duplicate Standard question text is not allowed.'
      using errcode = '22023';
  end if;

  if exists (
    select 1
    from jsonb_array_elements(p_questions) as q(item)
    where (
      select count(distinct lower(btrim(opt.value)))
      from jsonb_array_elements_text(q.item -> 'options') as opt(value)
    ) <> 4
  ) then
    raise exception 'Each Standard question must contain four distinct options.'
      using errcode = '22023';
  end if;

  if exists (select 1 from public.hse_standard_questions)
     or exists (select 1 from public.hse_standard_attempts) then
    raise exception 'A Standard bank or attempt history already exists; refusing to overwrite it.'
      using errcode = '55000';
  end if;

  insert into public.hse_standard_questions (
    question_id, position, section, difficulty, question, options, arabic_explanation, references_json, option_explanations
  )
  select
    item ->> 'id',
    ordinality::integer,
    btrim(item ->> 'section'),
    item ->> 'difficulty',
    btrim(item ->> 'question'),
    item -> 'options',
    btrim(item ->> 'arabicExplanation'),
    item -> 'references',
    coalesce(item -> 'optionExplanations','{}'::jsonb)
  from jsonb_array_elements(p_questions) with ordinality as q(item, ordinality);

  insert into public.hse_standard_answer_keys (question_id, answer)
  select item ->> 'id', (item ->> 'answer')::smallint
  from jsonb_array_elements(p_questions) as q(item);

  return 100;
end;
$function$;

create or replace function public.start_hse_standard_attempt(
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
  v_attempt public.hse_standard_attempts%rowtype;
  v_question_ids text[];
  v_questions jsonb;
  v_remaining integer;
begin
  if p_employee_user_id is null
     or coalesce(length(btrim(p_employee_id)), 0) = 0
     or coalesce(length(btrim(p_candidate_name)), 0) = 0 then
    raise exception 'Verified employee identity is required.' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtext(p_employee_user_id::text));

  select * into v_attempt
  from public.hse_standard_attempts
  where employee_user_id = p_employee_user_id
    and status = 'in_progress'
  order by started_at desc
  limit 1
  for update;

  if (select count(*) from public.hse_standard_questions
      where length(btrim(arabic_explanation)) > 0
        and jsonb_typeof(references_json) = 'array'
        and jsonb_array_length(references_json) > 0) <> 100 then
    return jsonb_build_object('error','incomplete_learning_content');
  end if;

  select count(*)::integer into v_remaining
  from public.hse_standard_questions q
  where not exists (
    select 1 from public.hse_standard_question_mastery m
    where m.employee_user_id = p_employee_user_id
      and m.question_id = q.question_id
  );

  if v_attempt.id is not null then
    v_question_ids := v_attempt.question_ids;
  else
    if v_remaining < 25 then
      return jsonb_build_object(
        'error', 'not_enough_questions',
        'remainingEligible', v_remaining
      );
    end if;

    select array_agg(selected.question_id order by selected.random_order)
      into v_question_ids
    from (
      select q.question_id, random() as random_order
      from public.hse_standard_questions q
      where not exists (
        select 1 from public.hse_standard_question_mastery m
        where m.employee_user_id = p_employee_user_id
          and m.question_id = q.question_id
      )
      order by random()
      limit 25
    ) as selected;

    if coalesce(cardinality(v_question_ids), 0) <> 25 then
      return jsonb_build_object(
        'error', 'not_enough_questions',
        'remainingEligible', coalesce(v_remaining, 0)
      );
    end if;

    insert into public.hse_standard_attempts (
      employee_user_id, employee_id, candidate_name, question_ids, answers
    ) values (
      p_employee_user_id, btrim(p_employee_id), btrim(p_candidate_name), v_question_ids,
      (select jsonb_agg(null::jsonb) from generate_series(1,25))
    )
    returning * into v_attempt;
  end if;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.question_id,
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
  from unnest(v_question_ids) with ordinality as selected(question_id, ordinality)
  join public.hse_standard_questions q on q.question_id = selected.question_id;

  return jsonb_build_object(
    'attemptId', v_attempt.id,
    'remainingEligible', v_remaining,
    'savedAnswers', v_attempt.answers,
    'questions', v_questions
  );
end;
$function$;

create or replace function public.save_hse_standard_attempt_progress(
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
  v_attempt public.hse_standard_attempts%rowtype;
  v_answer_json jsonb;
  v_answer integer;
  v_key integer;
  v_correct integer := 0;
  v_unanswered integer := 0;
  v_score integer;
  v_correct_ids text[] := array[]::text[];
  v_review jsonb;
  i integer;
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 25 then
    raise exception 'The submitted Standard attempt is invalid.' using errcode = '22023';
  end if;

  select * into v_attempt
  from public.hse_standard_attempts
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
  for update;

  if not found or v_attempt.status <> 'in_progress' then
    raise exception 'This Standard attempt is no longer active.' using errcode = '55000';
  end if;

  for i in 1..25 loop
    v_answer_json := p_answers -> (i - 1);

    select k.answer into v_key
    from public.hse_standard_answer_keys k
    where k.question_id = v_attempt.question_ids[i];

    if v_key is null then
      raise exception 'The Standard answer key is incomplete.' using errcode = '55000';
    end if;

    if v_answer_json = 'null'::jsonb then
      v_unanswered := v_unanswered + 1;
    else
      if jsonb_typeof(v_answer_json) <> 'number'
         or (v_answer_json #>> '{}') !~ '^[0-3]$' then
        raise exception 'An answer is outside the valid option range.' using errcode = '22023';
      end if;

      v_answer := (v_answer_json #>> '{}')::integer;
      if v_answer = v_key then
        v_correct := v_correct + 1;
        v_correct_ids := array_append(v_correct_ids, v_attempt.question_ids[i]);
      end if;
    end if;
  end loop;

  v_score := round((v_correct::numeric / 25) * 100)::integer;

  update public.hse_standard_attempts
  set answers = p_answers,
      department = left(coalesce(p_department, ''), 100),
      email = left(coalesce(p_email, ''), 150),
      score = v_score,
      correct = v_correct,
      unanswered = v_unanswered,
      passed = v_correct >= 15,
      status = 'submitted',
      submitted_at = now()
  where id = p_attempt_id;

  insert into public.hse_standard_question_mastery (
    employee_user_id, question_id, last_correct_attempt_id, correctly_answered_at
  )
  select p_employee_user_id, correct_question.question_id, p_attempt_id, now()
  from unnest(v_correct_ids) as correct_question(question_id)
  on conflict (employee_user_id, question_id)
  do update set
    last_correct_attempt_id = excluded.last_correct_attempt_id,
    correctly_answered_at = excluded.correctly_answered_at;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.question_id,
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
  from unnest(v_attempt.question_ids) with ordinality as selected(question_id, ordinality)
  join public.hse_standard_questions q on q.question_id = selected.question_id
  join public.hse_standard_answer_keys k on k.question_id = selected.question_id;

  return jsonb_build_object(
    'submitted', true,
    'score', v_score,
    'correct', v_correct,
    'total', 25,
    'unanswered', v_unanswered,
    'passed', v_correct >= 15,
    'review', v_review
  );
end;
$function$;

revoke all on function public.publish_hse_standard_question_bank(jsonb, uuid) from public, anon, authenticated;
revoke all on function public.start_hse_standard_attempt(uuid, text, text) from public, anon, authenticated;
revoke all on function public.submit_hse_standard_attempt(uuid, uuid, jsonb, text, text) from public, anon, authenticated;
revoke all on function public.save_hse_standard_attempt_progress(uuid, uuid, jsonb) from public, anon, authenticated;
grant execute on function public.publish_hse_standard_question_bank(jsonb, uuid) to service_role;
grant execute on function public.start_hse_standard_attempt(uuid, text, text) to service_role;
grant execute on function public.submit_hse_standard_attempt(uuid, uuid, jsonb, text, text) to service_role;
grant execute on function public.save_hse_standard_attempt_progress(uuid, uuid, jsonb) to service_role;

notify pgrst, 'reload schema';
commit;
)
     ) then
    raise exception 'Invalid Standard progress data.' using errcode = '22023';
  end if;

  update public.hse_standard_attempts
  set answers = p_answers
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
    and status = 'in_progress';

  if not found then
    raise exception 'Standard attempt not found or already submitted.' using errcode = '55000';
  end if;
  return true;
end;
$function$;

create or replace function public.submit_hse_standard_attempt(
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
  v_attempt public.hse_standard_attempts%rowtype;
  v_answer_json jsonb;
  v_answer integer;
  v_key integer;
  v_correct integer := 0;
  v_unanswered integer := 0;
  v_score integer;
  v_correct_ids text[] := array[]::text[];
  v_review jsonb;
  i integer;
begin
  if p_employee_user_id is null or p_attempt_id is null or p_answers is null
     or jsonb_typeof(p_answers) <> 'array'
     or jsonb_array_length(p_answers) <> 25 then
    raise exception 'The submitted Standard attempt is invalid.' using errcode = '22023';
  end if;

  select * into v_attempt
  from public.hse_standard_attempts
  where id = p_attempt_id
    and employee_user_id = p_employee_user_id
  for update;

  if not found or v_attempt.status <> 'in_progress' then
    raise exception 'This Standard attempt is no longer active.' using errcode = '55000';
  end if;

  for i in 1..25 loop
    v_answer_json := p_answers -> (i - 1);

    select k.answer into v_key
    from public.hse_standard_answer_keys k
    where k.question_id = v_attempt.question_ids[i];

    if v_key is null then
      raise exception 'The Standard answer key is incomplete.' using errcode = '55000';
    end if;

    if v_answer_json = 'null'::jsonb then
      v_unanswered := v_unanswered + 1;
    else
      if jsonb_typeof(v_answer_json) <> 'number'
         or (v_answer_json #>> '{}') !~ '^[0-3]$' then
        raise exception 'An answer is outside the valid option range.' using errcode = '22023';
      end if;

      v_answer := (v_answer_json #>> '{}')::integer;
      if v_answer = v_key then
        v_correct := v_correct + 1;
        v_correct_ids := array_append(v_correct_ids, v_attempt.question_ids[i]);
      end if;
    end if;
  end loop;

  v_score := round((v_correct::numeric / 25) * 100)::integer;

  update public.hse_standard_attempts
  set answers = p_answers,
      department = left(coalesce(p_department, ''), 100),
      email = left(coalesce(p_email, ''), 150),
      score = v_score,
      correct = v_correct,
      unanswered = v_unanswered,
      passed = v_correct >= 15,
      status = 'submitted',
      submitted_at = now()
  where id = p_attempt_id;

  insert into public.hse_standard_question_mastery (
    employee_user_id, question_id, last_correct_attempt_id, correctly_answered_at
  )
  select p_employee_user_id, correct_question.question_id, p_attempt_id, now()
  from unnest(v_correct_ids) as correct_question(question_id)
  on conflict (employee_user_id, question_id)
  do update set
    last_correct_attempt_id = excluded.last_correct_attempt_id,
    correctly_answered_at = excluded.correctly_answered_at;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'questionId', q.question_id,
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
  from unnest(v_attempt.question_ids) with ordinality as selected(question_id, ordinality)
  join public.hse_standard_questions q on q.question_id = selected.question_id
  join public.hse_standard_answer_keys k on k.question_id = selected.question_id;

  return jsonb_build_object(
    'submitted', true,
    'score', v_score,
    'correct', v_correct,
    'total', 25,
    'unanswered', v_unanswered,
    'passed', v_correct >= 15,
    'review', v_review
  );
end;
$function$;

revoke all on function public.publish_hse_standard_question_bank(jsonb, uuid) from public, anon, authenticated;
revoke all on function public.start_hse_standard_attempt(uuid, text, text) from public, anon, authenticated;
revoke all on function public.submit_hse_standard_attempt(uuid, uuid, jsonb, text, text) from public, anon, authenticated;
grant execute on function public.publish_hse_standard_question_bank(jsonb, uuid) to service_role;
grant execute on function public.start_hse_standard_attempt(uuid, text, text) to service_role;
grant execute on function public.submit_hse_standard_attempt(uuid, uuid, jsonb, text, text) to service_role;

notify pgrst, 'reload schema';
commit;
