# SAFETY OFFICER GUIDE — Protected Employee Platform

This repository contains the SAFETY OFFICER GUIDE website, three separate HSE examinations, a private employee area, administrator tools, and Supabase server functions.

**Important deployment status:** this is the Vercel preview branch for the three-exam launch. The application build and repository security regression checks have passed, but the live service is not production-ready until the Supabase SQL migrations are applied, both Edge Functions are deployed, Turnstile is configured, the approved exam banks are loaded, and account/submission flows pass real integration tests. The existing GitHub Pages address does not run the Vercel middleware and remains publicly reachable until GitHub Pages is disabled after a verified cutover. Do not describe it as protected.

## Employee access model

The approved employee allowlist is seeded with **21 IDs: 191600 through 191620 inclusive**. The ID 161900 is not included.

Employees use the separate employee portal at /login.html:
- First registration requires full name, Employee ID, a one-time activation code issued by an administrator, and a new password.
- Activation codes are random, stored only as a SHA-256 hash, single-use, and expire after 24 hours.
- After registration, employees sign in using only their Employee ID and password. The internal synthetic email alias is generated server-side; employees do not need to enter an email.
- Passwords must be 12–72 characters. Never store or send passwords through the administrator or GitHub tools.
- Employee accounts do not have email-based password recovery because the internal login alias is not a mailbox. Administrators can issue a one-time temporary password from Employee access management. After a reset, the employee is restricted to My Profile until they verify their current temporary password, set a new password, and complete the security check. Access to exams and other pages remains blocked until that change is completed.

The administrator portal remains separate at /admin.html and uses the existing Supabase administrator account. Only the user UUID listed in public.hse_admins is an administrator. Employees cannot promote themselves.

## My Profile and private records

Every employee has a private /profile.html profile showing their name, Employee ID, reports, and safety observations.

- Employees can create and view records linked by the server to their own account.
- Employees cannot choose another owner, edit a submitted record, or read another employee's records.
- Administrators can list all employee profiles and records, correct profile names, edit records, change record status, and enable or disable employee access.
- Administrative changes to records, profiles, account status, activation-code issuance and password resets are written to hse_employee_audit_log. Passwords and one-time credentials are never written to the audit log.
- Employees can change their own password from My Profile after verifying the current password and completing a human-verification challenge. A password reset sets a server-side must-change flag; the middleware and exam API enforce it.

The Edge Function enforces ownership. The database also has Row Level Security policies as a second layer. Do not move employee records into public static JSON, HTML, JavaScript, or a public GitHub file.

## Required setup — perform in this order

### 1. Back up and migrate Supabase

Run the SQL files in the Supabase SQL Editor in this exact order:

1. supabase-schema.sql
2. supabase-security-hardening.sql
3. supabase-employee-security.sql
4. supabase/migrations/20270102000100_standard_basic_safety.sql
5. supabase/migrations/20270102000200_scenario_attempts.sql
6. supabase/migrations/20270102000300_standard_security_events.sql
7. supabase/migrations/20270102000400_general_persistent_attempts.sql

The employee-security SQL creates the private employee allowlist, employee profiles, employee records, audit log, registration rate-limit table, one-time activation claim function, and the 21 approved employee IDs. It does not add activation codes; administrators issue those after deployment. The numbered migrations add the isolated Standard attempt engine, Scenario attempt engine, Standard security-event support, and persistent General attempts/progress. Back up the database and inspect existing tables before applying them. Do not seed or publish an exam bank until its approved question source has passed technical review.

### 2. Configure Cloudflare Turnstile

Create a Turnstile widget for the final Cloudflare Pages hostname (and any custom domain that will be used).

- Put the public site key into turnstileSiteKey in config.js.
- Keep the Turnstile secret key out of GitHub and all browser files.
- In Supabase Dashboard → Authentication → Bot and Abuse Protection, enable CAPTCHA and select Cloudflare Turnstile with the secret key.
- In Supabase Edge Function secrets, set CLOUDFLARE_TURNSTILE_SECRET_KEY.
- Set HSE_TURNSTILE_HOSTNAMES to the exact comma-separated hostnames allowed by the Turnstile widget, for example your-project.pages.dev,your-domain.example.

Registration and administrator login fail closed if CAPTCHA is not configured. Exam submission also requires server-side Turnstile verification.

### 3. Lock down Supabase Auth settings

- Disable public self-service sign-ups in the Supabase Auth settings. Employee registration is performed only by the server-side allowlist workflow using the Auth Admin API.
- Set the minimum password length to 12 characters in Supabase Auth password policy. The browser form also checks this, but the server-side Auth policy is the authoritative control for direct API requests.
- Keep CAPTCHA protection enabled for password sign-in. Configure the Turnstile secret as described above.

### 4. Configure Supabase Edge Function secrets

In Supabase Dashboard → Edge Functions → Secrets, ensure these server secrets exist:

- SUPABASE_URL
- SUPABASE_ANON_KEY
- SUPABASE_SERVICE_ROLE_KEY
- CLOUDFLARE_TURNSTILE_SECRET_KEY
- HSE_TURNSTILE_HOSTNAMES
- HSE_ALLOWED_ORIGINS

Set HSE_ALLOWED_ORIGINS to the exact HTTPS origins that will host the site, comma-separated if there is more than one. For example: https://your-project.pages.dev,https://your-domain.example. Do not use a wildcard.

Never place the service-role key in config.js, JavaScript, HTML, GitHub Actions logs, or a public repository.

### 5. Deploy both Edge Functions

From the repository root with the Supabase CLI:

~~~sh
supabase login
supabase link --project-ref YOUR_PROJECT_REF
supabase functions deploy hse-exam --no-verify-jwt
supabase functions deploy hse-identity --no-verify-jwt
~~~

The hse-identity function validates employee activation, creates employee Auth accounts server-side, checks employee/admin roles, serves private profiles and records, and restricts administrator actions. The hse-exam function now requires an active employee or administrator session to retrieve question banks or submit an exam.

### 6. Deploy the three-exam launch branch to Vercel Preview

Use the existing Vercel project `safety-officer-guide`, already linked to this repository. Deploy the `three-exams-launch` branch as a Preview deployment only. Do not promote it to Production or merge it into `main` until the release checklist is complete.

Use the repository root as the static output. The Vercel `middleware.js` file handles `/api/session`, `/api/logout`, protected pages, role checks, Secure/HttpOnly session cookies and security response headers. Keep `_routes.json` and `functions/_middleware.js` for the historical Pages deployment; they do not replace Vercel middleware.

Set `SUPABASE_URL` and `SUPABASE_ANON_KEY` in the Vercel Preview environment for this branch. The `config.js` publishable key is public client configuration; never place a service-role key or other server secret in it.

Use this branch alias for testing so the browser origin remains stable:

`https://safety-officer-guide-git-three-exam-4e9405-safety-officer-guide.vercel.app`

The Edge Functions must allow the Vercel branch alias and the intended production hostname in `HSE_ALLOWED_ORIGINS` and `HSE_TURNSTILE_HOSTNAMES`. Keep those values limited to the exact approved hosts. The Vercel Preview deployment has SSO protection; it is not the public production domain.

The client Turnstile site key is currently blank in `config.js`. Configure a real site key for the Vercel preview hostname and place the matching secret only in Supabase Edge Function secrets as `CLOUDFLARE_TURNSTILE_SECRET_KEY`. Do not disable verification to make tests pass.

### 7. Register the administrator and issue employee activation codes

The administrator account is provisioned separately:

1. In Supabase Dashboard → Authentication → Users, create or select the administrator's email/password account.
2. Copy that Auth user's UUID.
3. Run the following SQL with that UUID:

~~~sql
insert into public.hse_admins (user_id)
values ('PASTE_ADMIN_USER_UUID_HERE'::uuid)
on conflict (user_id) do nothing;
~~~

4. Sign in at /admin.html.
5. In Employee access management, issue an activation code for each employee ID and deliver that code privately to the matching employee. The code is displayed once and expires after 24 hours.
6. Employees register at /login.html, then sign in with their Employee ID and password. They can change their password from My Profile.
7. If an employee loses access, use Reset password on the employee row. Deliver the one-time temporary password privately. The server will restrict that account to My Profile until the employee changes the temporary password.

### 8. Disable the old public GitHub Pages deployment only after cutover

The existing address `https://naifalsubaie503.github.io/Test-exam/` is hosted by GitHub Pages and does not run the new Vercel middleware. It must be disabled after Vercel and Supabase have been fully configured and tested. Otherwise visitors can bypass Vercel by opening the old GitHub Pages URL.

**Repository visibility is a release blocker:** the GitHub repository is currently public and contains Standard MCQ source/review files that include correct-answer information. Vercel SSO does not protect files in a public GitHub repository. Before any real exam launch, make the repository private and review the public Git history; deleting a file in a new commit does not remove its earlier public versions. Do not publish answer keys to browser assets, public JSON, or a public repository.

## Existing HSE examination and security controls

- General Construction HSE remains a separate 100-question examination.
- General saves the full 100-question attempt and progress on the server; employees can resume an unfinished attempt from their account.
- Standard Basic Safety and Scenario-Based remain separate 100-question banks, with 25-question attempts.
- Answer keys remain server-side; the browser receives question text and options only. The Standard MCQ bank is marked technical-review-required and must not be published until an authorized administrator confirms its Saudi/client/project technical review.
- The 60% pass mark is enforced server-side.
- Exam access and submissions require a valid employee or administrator session.
- Exam submissions, question retrieval, registration, employee report creation and authentication have server-side validation and abuse controls. Employee accounts are limited to 20 report/observation submissions per hour.
- The rate-limit tables and security activity log are private to the service role.
- Run select public.prune_hse_security_events(); and select public.prune_hse_identity_rate_limits(); periodically to remove old security and registration rate-limit entries.

## Review checklist before any production release

Do not merge this branch to main or announce the platform as protected until all of the following have been completed:

- [ ] Supabase base SQL and numbered migrations applied in the order above.
- [ ] Both Edge Functions deployed with the required secrets and verified on the Vercel host.
- [ ] Real Turnstile site key configured in `config.js` and matching server secret configured in Supabase.
- [ ] Vercel Preview environment variables set and Vercel branch alias tested.
- [ ] Employee registration tested with one valid activation code.
- [ ] Reused, expired and incorrect activation codes rejected.
- [ ] A normal employee cannot access another employee's profile or records.
- [ ] A normal employee cannot open administrator pages or use administrator actions.
- [ ] A disabled employee loses access.
- [ ] A direct URL request to every protected HTML, JS, SQL, JSON and activity file redirects or is denied without a valid session.
- [ ] A direct unauthenticated call to question retrieval and exam submission is rejected.
- [ ] Admin record edits and status changes appear in the audit log.
- [ ] Public repository answer-key exposure is resolved, including historical versions; repository visibility is private before launch.
- [ ] The old GitHub Pages deployment is disabled.
- [ ] Browser tests completed on desktop and mobile.

This is a layered access-control implementation, not a promise that any system is impossible to hack. Production protection depends on the migrations, Edge Function secrets, Cloudflare deployment, repository visibility and direct-access tests being completed.

## Home page service modes

The current launch scope exposes only three examinations: General Construction HSE, Standard Basic Safety, and Construction HSE Scenario-Based. All other HSE tools and services are displayed as Coming Soon and are not selectable. The previous service-mode and workspace plans remain deferred.


## Home page cleanup

The home page no longer repeats the same quick-link strip already available in the header and the On-site / Off-site selector. The activity library shows the one complete activity guide as an active link and groups planned activity topics into a single **In Development** panel rather than presenting non-clickable placeholder cards as if they were finished tools.

## TBT & Toolbox Talk Assistant

The On-site HSE workspace contains two independent TBT tools:

- **Full TBT Builder:** choose an activity, a briefing focus, and optionally enter a site-specific observation. The prepared talk includes an objective, hazards, controls, Do/Do Not points, a realistic scenario, worker discussion questions and Arabic presenter guidance.
- **Quick TBT:** choose an activity independently and generate a short briefing with the main hazards, essential controls, a worker question and an Arabic reminder.

The initial activity library covers excavation, lifting, loading/unloading, welding/fabrication, blasting/painting, hydrotesting, backfilling, vehicle/equipment maintenance and general site safety. Content is a curated local reference library rendered in the browser; it is not live AI advice and does not fetch external data. Users can copy or print either result.

Every generated briefing is a draft for toolbox discussion. It must be checked against the actual worksite, approved JSA, Permit to Work, project/client procedures and competent supervision. It does not authorize work or replace required controls.
