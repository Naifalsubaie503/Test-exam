-- SAFETY OFFICER GUIDE: Standard Basic Safety 25-question random-attempt exam.
-- Apply only after reviewing this migration and confirming the existing project schema.
-- This migration is additive: it does not alter General or Scenario data.

begin;

create table if not exists public.hse_standard_questions (
  position integer primary key check (position between 1 and 100),
  source_id text not null unique,
  section text not null,
  difficulty text not null check (difficulty in ('basic', 'intermediate', 'advanced')),
  question text not null check (length(btrim(question)) between 1 and 1000),
  options jsonb not null check (
    case when jsonb_typeof(options) = 'array'
      then jsonb_array_length(options) = 4
      else false
    end
  ),
  arabic_explanation text not null check (length(btrim(arabic_explanation)) > 0),
  option_explanations jsonb,
  source_references jsonb not null default '[]'::jsonb check (jsonb_typeof(source_references) = 'array'),
  visual_url text,
  is_critical boolean not null default false
);

create table if not exists public.hse_standard_answer_keys (
  position integer primary key references public.hse_standard_questions(position) on delete cascade,
  answer integer not null check (answer between 0 and 3)
);

create table if not exists public.hse_exam_attempts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  exam_id text not null check (exam_id in ('general', 'scenario', 'standard')),
  question_positions integer[] not null check (cardinality(question_positions) = 25),
  option_orders jsonb not null check (jsonb_typeof(option_orders) = 'array' and jsonb_array_length(option_orders) = 25),
  saved_answers jsonb,
  current_index integer not null default 0 check (current_index between 0 and 24),
  started_at timestamptz not null default now(),
  expires_at timestamptz,
  last_saved_at timestamptz,
  submitted_at timestamptz
);

create index if not exists hse_exam_attempts_user_started_idx
  on public.hse_exam_attempts (user_id, started_at desc);
create index if not exists hse_exam_attempts_exam_started_idx
  on public.hse_exam_attempts (exam_id, started_at desc);

alter table public.hse_submissions
  add column if not exists attempt_id uuid references public.hse_exam_attempts(id) on delete restrict;
alter table public.hse_scenario_submissions
  add column if not exists attempt_id uuid references public.hse_exam_attempts(id) on delete restrict;
create unique index if not exists hse_submissions_attempt_id_unique
  on public.hse_submissions(attempt_id) where attempt_id is not null;
create unique index if not exists hse_scenario_submissions_attempt_id_unique
  on public.hse_scenario_submissions(attempt_id) where attempt_id is not null;

alter table public.hse_submissions
  add column if not exists question_review jsonb not null default '[]'::jsonb;
alter table public.hse_submissions
  add column if not exists section_summary jsonb not null default '[]'::jsonb;
alter table public.hse_scenario_submissions
  add column if not exists question_review jsonb not null default '[]'::jsonb;
alter table public.hse_scenario_submissions
  add column if not exists section_summary jsonb not null default '[]'::jsonb;
alter table public.hse_submissions
  add column if not exists user_id uuid references auth.users(id) on delete set null;
alter table public.hse_scenario_submissions
  add column if not exists user_id uuid references auth.users(id) on delete set null;
alter table public.hse_exam_questions
  add column if not exists explanation text;
alter table public.hse_exam_questions
  add column if not exists option_explanations jsonb;
alter table public.hse_exam_questions
  add column if not exists reference_links jsonb;
alter table public.hse_exam_questions
  add column if not exists visual_url text;
alter table public.hse_exam_questions
  add column if not exists is_critical boolean not null default false;
alter table public.hse_scenario_questions
  add column if not exists explanation text;
alter table public.hse_scenario_questions
  add column if not exists option_explanations jsonb;
alter table public.hse_scenario_questions
  add column if not exists reference_links jsonb;
alter table public.hse_scenario_questions
  add column if not exists visual_url text;
alter table public.hse_scenario_questions
  add column if not exists is_critical boolean not null default false;

create table if not exists public.hse_exam_bookmarks (
  user_id uuid not null references auth.users(id) on delete cascade,
  exam_id text not null check (exam_id in ('general', 'scenario', 'standard')),
  question_position integer not null check (question_position between 1 and 100),
  created_at timestamptz not null default now(),
  primary key (user_id, exam_id, question_position)
);
alter table public.hse_exam_bookmarks enable row level security;
revoke all on public.hse_exam_bookmarks from anon, authenticated;
grant all on public.hse_exam_bookmarks to service_role;

create table if not exists public.hse_standard_submissions (
  id bigint generated by default as identity primary key,
  user_id uuid references auth.users(id) on delete set null,
  attempt_id uuid not null unique references public.hse_exam_attempts(id) on delete restrict,
  submitted_at timestamptz not null default now(),
  candidate_name text not null,
  student_id text not null,
  department text,
  email text,
  score integer not null check (score between 0 and 100),
  correct integer not null check (correct between 0 and 25),
  total integer not null check (total = 25),
  unanswered integer not null check (unanswered between 0 and 25),
  passed boolean not null,
  answers jsonb not null check (
    case when jsonb_typeof(answers) = 'array'
      then jsonb_array_length(answers) = 25
      else false
    end
  ),
  question_review jsonb not null default '[]'::jsonb check (jsonb_typeof(question_review) = 'array'),
  section_summary jsonb not null default '[]'::jsonb check (jsonb_typeof(section_summary) = 'array')
);

alter table public.hse_standard_questions enable row level security;
alter table public.hse_standard_answer_keys enable row level security;
alter table public.hse_exam_attempts enable row level security;
alter table public.hse_standard_submissions enable row level security;

revoke all on public.hse_standard_questions from anon, authenticated;
revoke all on public.hse_standard_answer_keys from anon, authenticated;
revoke all on public.hse_exam_attempts from anon, authenticated;
revoke all on public.hse_standard_submissions from anon, authenticated;

grant all on public.hse_standard_questions to service_role;
grant all on public.hse_standard_answer_keys to service_role;
grant all on public.hse_exam_attempts to service_role;
grant all on public.hse_standard_submissions to service_role;
grant usage, select on sequence public.hse_standard_submissions_id_seq to service_role;

create or replace function public.publish_hse_standard_question_bank(p_questions jsonb)
returns integer
language plpgsql
set search_path = ''
as $function$
declare
  item jsonb;
  question_count integer;
begin
  if jsonb_typeof(p_questions) is distinct from 'array' then
    raise exception 'Standard Basic Safety bank must be a JSON array.' using errcode = '22023';
  end if;

  question_count := jsonb_array_length(p_questions);
  if question_count <> 100 then
    raise exception 'Standard Basic Safety requires exactly 100 source questions.' using errcode = '22023';
  end if;

  for item in select value from jsonb_array_elements(p_questions) as q(value) loop
    if jsonb_typeof(item) is distinct from 'object'
       or jsonb_typeof(item -> 'id') is distinct from 'string'
       or length(btrim(item ->> 'id')) = 0
       or jsonb_typeof(item -> 'section') is distinct from 'string'
       or length(btrim(item ->> 'section')) = 0
       or jsonb_typeof(item -> 'difficulty') is distinct from 'string'
       or item ->> 'difficulty' not in ('basic', 'intermediate', 'advanced')
       or jsonb_typeof(item -> 'question') is distinct from 'string'
       or length(btrim(item ->> 'question')) = 0
       or length(item ->> 'question') > 1000
       or jsonb_typeof(item -> 'options') is distinct from 'array'
       or jsonb_typeof(item -> 'answer') is distinct from 'number'
       or (item ->> 'answer') !~ '^[0-3]$'
       or jsonb_typeof(item -> 'arabicExplanation') is distinct from 'string'
       or length(btrim(item ->> 'arabicExplanation')) = 0
       or jsonb_typeof(item -> 'references') is distinct from 'array' then
      raise exception 'Standard Basic Safety bank contains an invalid question.' using errcode = '22023';
    end if;

    if jsonb_array_length(item -> 'options') <> 4 then
      raise exception 'Every Standard Basic Safety question must contain exactly four options.' using errcode = '22023';
    end if;

    if exists (
      select 1
      from jsonb_array_elements(item -> 'options') as option_item(value)
      where jsonb_typeof(value) is distinct from 'string'
         or length(btrim(value #>> '{}')) = 0
         or length(value #>> '{}') > 1000
    ) or (
      select count(distinct lower(btrim(value #>> '{}')))
      from jsonb_array_elements(item -> 'options') as option_item(value)
    ) <> 4 then
      raise exception 'Standard Basic Safety options must be four distinct non-empty strings.' using errcode = '22023';
    end if;
  end loop;

  if exists (select 1 from public.hse_standard_questions) then
    raise exception 'Standard Basic Safety bank is not empty; refusing to overwrite existing questions.'
      using errcode = '55000';
  end if;

  insert into public.hse_standard_questions
    (position, source_id, section, difficulty, question, options, arabic_explanation, source_references)
  select
    ordinality::integer,
    item ->> 'id',
    item ->> 'section',
    item ->> 'difficulty',
    item ->> 'question',
    item -> 'options',
    item ->> 'arabicExplanation',
    item -> 'references'
  from jsonb_array_elements(p_questions) with ordinality as q(item, ordinality);

  insert into public.hse_standard_answer_keys (position, answer)
  select ordinality::integer, (item ->> 'answer')::integer
  from jsonb_array_elements(p_questions) with ordinality as q(item, ordinality);

  return question_count;
end;
$function$;

revoke all on function public.publish_hse_standard_question_bank(jsonb)
  from public, anon, authenticated;
grant execute on function public.publish_hse_standard_question_bank(jsonb)
  to service_role;

notify pgrst, 'reload schema';
commit;
