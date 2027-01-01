# HSE Professional Examination

The static student and administrator pages are hosted on GitHub Pages. Examination answers, scoring, and result records are handled by a Supabase Edge Function; answer keys and submissions are not available to the public browser.

The homepage offers two independent examination banks: General Construction HSE and Construction HSE Scenario-Based. Both require four distinct options and use a 60% pass mark. The scenario question bank and answer keys are stored separately from the existing general bank and results.

## Safe Supabase setup

1. Back up the database, then run `supabase-schema.sql` in its SQL Editor. The migration preserves existing rows, copies the legacy `hse_questions` bank only if the split General bank is empty, removes the prototype's permissive policies, and creates the service-role-only `publish_hse_question_bank` transaction used by the Edge Function. It never replaces an existing bank.
2. Deploy the Edge Function from the repository root with the Supabase CLI:

   ```sh
   supabase login
   supabase link --project-ref YOUR_PROJECT_REF
   supabase functions deploy hse-exam --no-verify-jwt
   ```

   The function reads `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY` from its server environment. If the service-role secret is not present in Edge Function secrets, set it in the Supabase Dashboard under **Edge Functions → Secrets**. Never put it in `config.js`, browser storage, GitHub, or any public file.
3. In `config.js`, set the Supabase **Project URL** and **anon/publishable key**. These two values are public client configuration; database RLS and the Edge Function enforce access. Never substitute a service-role key.
4. Create the first administrator from the Supabase Dashboard, not from the public website:
   - Open **Authentication → Users** and add a user with your own email address. Set a strong password privately, or use Supabase's invitation flow and set it from the email you receive. Do not put the password in this repository or send it to anyone.
   - Copy the new user's UUID. In the Supabase SQL Editor, register only that UUID as an administrator:

   ```sql
   insert into public.hse_admins (user_id)
   values ('PASTE_THE_USER_UUID_HERE'::uuid)
   on conflict (user_id) do nothing;

   select user_id
   from public.hse_admins
   where user_id = 'PASTE_THE_USER_UUID_HERE'::uuid;
   ```

   The verification query should return exactly that user. Only `hse_admins` members can read all results or publish questions. There is no public signup or admin-promotion flow. If this project should only have administrator logins, disable public signups in Supabase Auth settings; students do not need Supabase accounts to take exams.
5. To reset access, use Supabase Authentication's user-management/recovery flow for the registered email; complete the recovery link from that mailbox and choose a new password privately. If the email must change, update it through Supabase Auth and complete any required email confirmation before requesting recovery. Never change credentials in public files.
6. Open `/admin.html` and sign in. The dashboard verifies administrator membership before it opens. The General bank is migrated from `hse_questions` when the new bank is empty. Do not import over it. The Scenario bank requires the original approved 100-question bank as JSON with four approved options and a correct-answer index for each question. No approved Scenario question bank is included here; do not generate options from a model-answer guide. The import operation refuses to overwrite a non-empty bank. Answer keys stay server-side; after a saved submission, the student receives only their score and pass/fail status.

Students can open either examination without accounts. Their browser sends the selected exam ID and answers to the Edge Function, which returns the saved score, correct-answer count, and pass/fail status without revealing the answer key. General and Scenario submissions are stored in separate tables; only registered administrators can retrieve results.

## Free anti-bot and abuse protection

1. Run `supabase-security-hardening.sql` in the Supabase SQL Editor **after** `supabase-schema.sql`. It creates server-only atomic rate-limit counters and a security-event log. It does not change existing exam questions or submission rows.
2. Create a Cloudflare Turnstile widget and allow the hostname `naifalsubaie503.github.io`. Put its **site key** in `turnstileSiteKey` in `config.js`. The site key is public; never add the secret key to GitHub or browser code.
3. In Supabase Dashboard → Authentication → Bot and Abuse Protection, enable CAPTCHA protection, choose Cloudflare Turnstile and enter the Turnstile secret key. The administrator login sends the human-verification token to Supabase Auth.
4. In Supabase Dashboard → Edge Functions → Secrets, set `CLOUDFLARE_TURNSTILE_SECRET_KEY` to the same Turnstile secret key. Optionally set `HSE_TURNSTILE_HOSTNAMES` to a comma-separated list of approved hostnames; by default, only `naifalsubaie503.github.io` is accepted.
5. Deploy the updated `hse-exam` Edge Function. Exam submissions fail closed until both the SQL migration and the server-side Turnstile secret are configured. The function validates the single-use token, expected action and hostname.
5. The Edge Function applies server-side limits: question retrieval is limited to 80 requests per 5 minutes; submissions to 5 per 15 minutes followed by a 30-minute block; failed human checks to 5 per 10 minutes followed by a 30-minute block. The administrator page shows the latest 100 recorded security events. Visitor IP addresses are not stored; an HMAC fingerprint is used for temporary rate-limit grouping.
6. Run `select public.prune_hse_security_events();` periodically (for example, monthly) to delete security events older than 90 days and stale rate-limit rows.

This is a free layered baseline, not a guarantee against every attack. Turnstile is free for most production use and requires server-side Siteverify validation. The default `github.io` hostname is not a domain controlled by this project, so Cloudflare DNS proxy and domain-level Bot Fight Mode cannot be enabled on that hostname. A custom domain owned by the project would be needed for Cloudflare's network-level protections.

## GitHub Pages

GitHub Pages should use `main` and `/ (root)`.

- Student page: `https://naifalsubaie503.github.io/Test-exam/`
- Admin page: `https://naifalsubaie503.github.io/Test-exam/admin.html`
