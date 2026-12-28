# HSE Professional Examination

The static student and administrator pages are hosted on GitHub Pages. Examination answers, scoring, and result records are handled by a Supabase Edge Function; answer keys and submissions are not available to the public browser.

The current app supports one examination bank, requires exactly four options per question, and uses a 60% pass mark. The repository does not contain a published question bank or a Scenario-Based exam. Until Supabase is configured and questions are published, the public student page intentionally disables starting an exam.

## Safe Supabase setup

1. Create a Supabase project and run `supabase-schema.sql` in its SQL Editor. The migration preserves any existing rows in the earlier `hse_questions` and `hse_submissions` tables, copies the previous question bank into public question text/options plus protected answer keys, and removes the prototype's permissive policies.
2. Deploy the Edge Function from the repository root with the Supabase CLI:

   ```sh
   supabase login
   supabase link --project-ref YOUR_PROJECT_REF
   supabase functions deploy hse-exam
   ```

   The function reads `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY` from its server environment. If the service-role secret is not present in Edge Function secrets, set it in the Supabase Dashboard under **Edge Functions → Secrets**. Never put it in `config.js`, browser storage, GitHub, or any public file.
3. In `config.js`, set the Supabase **Project URL** and **anon/publishable key**. These two values are public client configuration; database RLS and the Edge Function enforce access. Never substitute a service-role key.
4. In Supabase **Authentication → Users**, create the administrator login. Then copy that user's UUID and register that UUID in the SQL Editor:

   ```sql
   insert into public.hse_admins (user_id)
   select id from auth.users where email = 'admin@example.com'
   on conflict (user_id) do nothing;
   ```

   Only users registered in `hse_admins` can read all results or publish questions. Do not share the administrator password.
5. Open `/admin.html`, sign in, and upload the existing 100-question HTML guide to publish it. The question wording is retained; the browser receives only question text and options, while correct-answer indices are stored separately.

Students can open the examination without accounts. Their browser sends answers to the Edge Function and receives only a submission receipt; only registered administrators can retrieve results.

## GitHub Pages

GitHub Pages should use `main` and `/ (root)`.

- Student page: `https://naifalsubaie503.github.io/Test-exam/`
- Admin page: `https://naifalsubaie503.github.io/Test-exam/admin.html`
