# HSE Professional Examination

A static multiple-choice examination for students, suitable for GitHub Pages.

## Student page

Open `index.html` for the examination. It includes candidate details, question navigation, progress tracking, answer review and pass/fail scoring.

## Import the supplied 100 questions

1. Open `admin.html`.
2. Upload `General_Construction_HSE_Interview_Guide.html`.
3. The importer converts each interview answer into the correct choice and creates three distractors from other answers.
4. Save the Supabase connection and sign in to publish the questions to all student devices.

The uploaded HTML can also be exported from the browser as JSON.

## Supabase setup

1. Create a Supabase project.
2. Run `supabase-schema.sql` in the SQL Editor.
3. Enable Email authentication and create an administrator user.
4. Open `admin.html`, enter the Project URL and Anon public key, then sign in.
5. Upload the HTML and import it. The question bank becomes available publicly, while submissions remain visible only to authenticated administrators.

Students do not need accounts. Their submissions are inserted through the anonymous public key.

## GitHub Pages

Enable Pages for this repository and select `main` as the branch and `/ (root)` as the folder.

The student and administration pages use the free GitHub Pages URLs:

- Student: `https://naifalsubaie503.github.io/Test-exam/`
- Administration: `https://naifalsubaie503.github.io/Test-exam/admin.html`
