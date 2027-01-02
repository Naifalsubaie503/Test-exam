import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const root = process.cwd();
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");
const sql = read("supabase-employee-security.sql");
const config = read("supabase/config.toml");
const identity = read("supabase/functions/hse-identity/index.ts");
const exam = read("supabase/functions/hse-exam/index.ts");
const middleware = read("middleware.js");
const routes = JSON.parse(read("_routes.json"));
const adminHtml = read("admin.html");
const loginHtml = read("login.html");
const auth = read("auth.js");
const admin = read("admin.js");
const profileHtml = read("profile.html");
const profile = read("profile.js");
const dailyFieldCheck = read("daily-field-check.js");
const serviceMode = read("service-mode.js");
const tbtContentSource = read("tbt-content.js");
const tbtBuilder = read("tbt-builder.js");
const tbtContext = { window: {} };
vm.runInNewContext(tbtContentSource, tbtContext);
const tbtLibrary = tbtContext.window.TBT_CONTENT;

test("approved employee allowlist contains exactly 21 sequential IDs", () => {
  assert.match(sql, /generate_series\(191600,\s*191620\)/);
  assert.match(sql, /seed\(employee_number\)/);
  assert.doesNotMatch(sql, /161900/);
  assert.match(sql, /on conflict \(employee_id\) do nothing/i);
});

test("allowlist, profiles, records, audit and rate-limit tables use RLS", () => {
  for (const table of [
    "hse_employee_allowlist",
    "hse_employee_profiles",
    "hse_employee_records",
    "hse_employee_audit_log",
    "hse_identity_rate_limits",
  ]) {
    assert.ok(sql.toLowerCase().includes("alter table public." + table + " enable row level security"), table + " must have RLS enabled");
  }
  assert.match(sql, /revoke all on public\.hse_employee_allowlist from anon, authenticated/i);
  assert.match(sql, /revoke all on public\.hse_employee_audit_log from anon, authenticated/i);
  assert.match(sql, /revoke insert, update, delete on public\.hse_employee_records from anon, authenticated/i);
});

test("employee profile and records are owner-scoped in database policies", () => {
  assert.match(sql, /user_id = auth\.uid\(\) or public\.is_hse_admin\(\)/i);
  assert.match(sql, /employee_user_id = auth\.uid\(\) or public\.is_hse_admin\(\)/i);
  assert.match(sql, /employee_user_id = auth\.uid\(\) and status = 'submitted'/i);
  assert.match(sql, /using \(public\.is_hse_admin\(\)\)/i);
});

test("activation claim is atomic, single-use, and expires", () => {
  const start = sql.indexOf("create or replace function public.claim_hse_employee_access");
  const end = sql.indexOf("$function$;", start + 1);
  assert.ok(start >= 0 && end > start);
  const fn = sql.slice(start, end);
  assert.match(fn, /update public\.hse_employee_allowlist/i);
  assert.match(fn, /status = 'available'/i);
  assert.match(fn, /activation_code_hash = p_activation_hash/i);
  assert.match(fn, /activation_code_expires_at > now\(\)/i);
  assert.match(fn, /auth_user_id is null/i);
  assert.match(fn, /return false/i);
  assert.match(fn, /insert into public\.hse_employee_profiles/i);
});

test("employee registration verifies CAPTCHA and rate limit before creating Auth user", () => {
  const start = identity.indexOf("async function registerEmployee");
  const end = identity.indexOf("async function getIdentity", start);
  assert.ok(start >= 0 && end > start);
  const fn = identity.slice(start, end);
  assert.ok(fn.indexOf("consumeRegistrationLimit") >= 0);
  assert.ok(fn.indexOf("verifyTurnstile") > fn.indexOf("consumeRegistrationLimit"));
  assert.ok(fn.indexOf("verifyTurnstile") < fn.indexOf("createUser"));
  assert.match(fn, /activation_code_hash/);
  assert.match(fn, /activation_code_expires_at/);
  assert.match(fn, /claim_hse_employee_access/);
  assert.match(fn, /deleteUser\(created\.user\.id\)/);
  assert.match(fn, /password\.length < 12/);
});

test("identity requires valid Supabase user and active employee allowlist entry", () => {
  const start = identity.indexOf("async function getIdentity");
  const end = identity.indexOf("async function verifyTurnstile", start);
  assert.ok(start >= 0 && end > start);
  const fn = identity.slice(start, end);
  assert.match(fn, /auth\.getUser\(token\)/);
  assert.match(fn, /hse_admins/);
  assert.match(fn, /hse_employee_allowlist/);
  assert.match(fn, /employee\.status !== "active"/);
});

test("administrator-only endpoints have a server-side role gate", () => {
  assert.match(identity, /if \(!identity\.isAdmin\)\s*\{\s*return json\(request, \{ error: "Administrator access required\." \}, 403\)/);
  for (const action of [
    "admin_list_employees",
    "admin_issue_activation",
    "admin_set_employee_status",
    "admin_reset_password",
    "admin_list_records",
    "admin_update_record",
    "admin_update_profile",
    "admin_audit_log",
  ]) assert.ok(identity.includes('"' + action + '"'), "Missing action " + action);
});

test("employee record creation binds ownership to the authenticated identity", () => {
  const start = identity.indexOf('if (body.action === "create_record")');
  const end = identity.indexOf('if (!identity.isAdmin)', start);
  assert.ok(start >= 0 && end > start);
  const block = identity.slice(start, end);
  assert.match(block, /identity\.userId/);
  assert.doesNotMatch(block, /body\.employeeUserId|body\.userId|body\.ownerId/);
  assert.match(block, /record_created/);
});

test("administrative record and profile updates create audit entries", () => {
  assert.match(identity, /action: "record_updated"/);
  assert.match(identity, /action: "profile_updated"/);
  assert.match(identity, /action: requestedStatus === "disabled" \? "employee_disabled" : "employee_enabled"/);
  assert.match(identity, /action: "password_reset"/);
  assert.match(identity, /action: "activation_code_issued"/);
});

test("Vercel middleware secures the exam-only website and creates HttpOnly sessions", () => {
  assert.match(middleware, /export default async function middleware/);
  assert.match(middleware, /path === "\/api\/session"/);
  assert.match(middleware, /path === "\/api\/logout"/);
  assert.match(middleware, /await authorize\(token\)/);
  assert.match(middleware, /HttpOnly; SameSite=Strict/);
  assert.match(middleware, /Cache-Control.*private, no-store/);
  assert.match(middleware, /identity\.role !== "admin"/);
  assert.match(middleware, /identity\.mustChangePassword === true/);
  const publicSet = middleware.split("const PUBLIC_PATHS = new Set([")[1].split("]);")[0];
  for (const page of ["/profile.html", "/index.html", "/admin.html"]) {
    assert.ok(!publicSet.includes('"' + page + '"'), page + " must not be a public application page");
  }
});

test("Standard and Scenario use the same 25-question adaptive exam rules", () => {
  const standardExam = read("supabase/migrations/20270102000100_standard_basic_safety.sql");
  const scenarioExam = read("supabase/migrations/20270102000200_scenario_attempts.sql");
  for (const [name, source] of [["Standard", standardExam], ["Scenario", scenarioExam]]) {
    assert.match(source, /limit 25/i, name + " must select 25 questions");
    assert.match(source, /random\(\)/i, name + " must randomize eligible questions");
    assert.match(source, /v_correct >= 15/, name + " must use a 15/25 pass mark");
    assert.match(source, /not exists \([\s\S]*question_mastery/i, name + " must exclude mastered questions");
    assert.match(source, /save_hse_.*_attempt_progress/, name + " must save in-progress answers");
    assert.match(source, /arabic_explanation/, name + " must return Arabic answer review");
    assert.match(source, /references_json/, name + " must retain technical references");
  }
  const app = read("app.js");
  assert.match(app, /examId === 'general' \? 100 : 25/);
  assert.match(app, /action:'save_progress'/);
  assert.match(app, /action:'my_exam_history'/);
});

test("Exam-only homepage exposes all three separate examinations and keeps other services inactive", () => {
  const home = read("index.html");
  for (const examId of ["general", "standard", "scenario"]) {
    assert.ok(home.includes('href="?exam=' + examId + '"'), examId + " must be selectable");
  }
  assert.match(home, /Three separate examinations/);
  assert.match(home, /All three examinations remain separate/);
  assert.match(home, /COMING SOON/);
  assert.doesNotMatch(home, /href="\?exam=general"[\s\S]{0,300}COMING SOON/);
  for (const inactiveScript of ["help.js", "daily-field-check.js", "tbt-content.js", "tbt-builder.js", "service-mode.js"]) {
    assert.doesNotMatch(home, new RegExp('<script[^>]+src="' + inactiveScript.replace(".", "\\.") + '"'));
  }
});

test("General question bank publishing requires administrator technical-review confirmation", () => {
  assert.match(exam, /examId === "general" && body\.technicalReviewConfirmed !== true/);
  assert.match(exam, /General bank has completed technical review/);
  assert.match(admin, /General Construction HSE bank has completed technical review/);
});

test("Administrator can import a missing General bank without overwriting an existing bank", () => {
  const admin = read("admin.js");
  const html = read("admin.html");
  const schema = read("supabase-schema.sql");
  assert.match(html, /option value="general">General Construction HSE Exam/);
  assert.match(admin, /if \(examId === 'general'\)/);
  assert.match(admin, /normalizeGeneralQuestions/);
  assert.match(admin, /General Construction HSE bank has completed technical review/);
  assert.match(admin, /function normalizeGeneralQuestions\(input\)/);
  assert.match(schema, /General exam bank is not empty; refusing to overwrite existing questions/i);
});

test("Administrator bank readiness checks include General, Standard and Scenario independently", () => {
  assert.match(exam, /getGeneralBankStatus\(service\)/);
  assert.match(exam, /examId: "general",[\s\S]*answerKeyCount: keys\.length/);
  assert.match(admin, /bank\.examId === 'general'/);
  assert.match(admin, /General Construction HSE/);
  assert.match(admin, /Standard Basic Safety/);
});

test("General exam persists its full 100-question attempt and progress on the employee account", () => {
  const migration = read("supabase/migrations/20270102000400_general_persistent_attempts.sql");
  assert.match(migration, /create table if not exists public\.hse_general_attempts/);
  assert.match(migration, /alter table public\.hse_general_attempts enable row level security/i);
  assert.match(migration, /revoke all on public\.hse_general_attempts from public, anon, authenticated/i);
  assert.match(migration, /start_hse_general_attempt/);
  assert.match(migration, /save_hse_general_attempt_progress/);
  assert.match(migration, /submit_hse_general_attempt/);
  assert.match(migration, /jsonb_array_length\(p_answers\) <> 100/);
  assert.match(exam, /start_hse_general_attempt/);
  assert.match(exam, /save_hse_general_attempt_progress/);
  assert.match(exam, /submit_hse_general_attempt/);
  assert.match(exam, /getGeneralAttemptSubmissions/);
  const app = read("app.js");
  assert.match(app, /serverAttempt = examId === 'general' \|\| adaptiveExam/);
  assert.match(app, /\['general','standard','scenario'\]\.includes\(examId\)/);
});

test("General exam uses its own 100-question bank while Standard and Scenario keep isolated 25-question attempts", () => {
  const app = read("app.js");
  assert.match(app, /examId === 'general' \? 100 : 25/);
  assert.match(app, /serverAttempt && \(typeof payload\.attemptId/);
  assert.match(app, /questionId: item\.questionId \|\| String\(item\.position\)/);
  assert.match(exam, /start_hse_general_attempt/);
  assert.match(exam, /submitGeneralExam\(request, service, body, siteIdentity\)/);
  assert.match(exam, /submit_hse_general_attempt/);
  assert.match(exam, /getGeneralAttemptSubmissions/);
  assert.match(exam, /\.eq\("student_id", identity\.employeeId\)/);
  assert.match(exam, /examId: "general"/);
});

test("Identity and exam Edge Functions allow the Vercel launch alias even when legacy host environment values are set", () => {
  const identity = read("supabase/functions/hse-identity/index.ts");
  const exam = read("supabase/functions/hse-exam/index.ts");
  for (const source of [identity, exam]) {
    assert.match(source, /const defaultOrigins = \[/);
    assert.match(source, /const configuredOrigins = \(Deno\.env\.get\("HSE_ALLOWED_ORIGINS"\) \|\| ""\)/);
    assert.match(source, /safety-officer-guide-git-three-exam-4e9405-safety-officer-guide\.vercel\.app/);
    assert.match(source, /const defaultHostnames = \[/);
    assert.match(source, /const configuredHostnames = \(Deno\.env\.get\("HSE_TURNSTILE_HOSTNAMES"\) \|\| ""\)/);
  }
});

test("Standard publishing requires the reviewed 100-question MCQ bank, not the old Q&A-only file", () => {
  const admin = read("admin.js");
  const selectedBank = JSON.parse(read("ource-materials/SBS-NEW-QUESTION-BANK-MCQ.json"));
  const oldBank = JSON.parse(read("ource-materials/standard-basic-safety-100-questions.json"));
  assert.match(admin, /Complete and confirm the Standard Basic Safety technical review/);
  assert.match(admin, /not the older direct question-and-answer file/);
  assert.match(admin, /normalizeStandardQuestions/);
  assert.equal(selectedBank.questions.length, 100);
  assert.deepEqual(selectedBank.difficultyDistribution, {basic:40,intermediate:40,advanced:20});
  assert.ok(selectedBank.questions.every(q => Array.isArray(q.options) && q.options.length === 4));
  assert.ok(oldBank.questions.every(q => !Array.isArray(q.options)));
});

test("Standard exam security events are accepted by fresh installs and existing projects", () => {
  const hardening = read("supabase-security-hardening.sql");
  const migration = read("supabase/migrations/20270102000300_standard_security_events.sql");
  assert.match(hardening, /exam_id in \('general', 'scenario', 'standard'\)/);
  assert.match(migration, /drop constraint if exists hse_security_events_exam_id_check/i);
  assert.match(migration, /exam_id in \('general', 'scenario', 'standard'\)/);
});

test("Vercel domains are permitted by the exam Edge Function CORS and Turnstile hostname checks", () => {
  assert.match(exam, /safety-officer-guide\.vercel\.app/);
  assert.match(exam, /safety-officer-guide-git-three-exam-4e9405-safety-officer-guide\.vercel\.app/);
});;

test("administrator login shell is separate and employee portal uses Employee ID", () => {
  assert.match(adminHtml, /id="adminEmail"/);
  assert.match(adminHtml, /Administrator login/);
  assert.match(loginHtml, /id="loginEmployeeId"/);
  assert.match(loginHtml, /id="registerEmployeeId"/);
  assert.match(loginHtml, /One-time activation code/);
  assert.match(loginHtml, /Please remember your Employee ID and Password/);
  assert.match(loginHtml, /Never share your password/);
});

test("My Profile contains private record and password management interfaces", () => {
  assert.match(profileHtml, /id="recordForm"/);
  assert.match(profileHtml, /id="recordType"/);
  assert.match(profileHtml, /HSE Report/);
  assert.match(profileHtml, /Safety Observation/);
  assert.match(profileHtml, /id="passwordForm"/);
  assert.match(profileHtml, /id="passwordTurnstile"/);
});

test("question retrieval and exam submission require a verified session", () => {
  const getGate = exam.indexOf("const siteIdentity = await requireSiteIdentity");
  const submitGate = exam.indexOf("const siteIdentity = await requireSiteIdentity", getGate + 1);
  assert.ok(getGate > 0);
  assert.ok(submitGate > getGate);
  assert.match(exam, /p_employee_id: siteIdentity\.employeeId/);
  assert.match(exam, /p_candidate_name: siteIdentity\.fullName/);
  assert.match(exam, /async function requireSiteIdentity/);
});

test("browser scripts do not contain actual service-role secrets", () => {
  for (const file of ["auth.js", "profile.js", "app.js", "admin.js", "config.js", "help.js"]) {
    const source = read(file);
    assert.doesNotMatch(source, /sb_secret_[A-Za-z0-9_-]{20,}|service_role_[A-Za-z0-9_-]{20,}/i, file);
    assert.doesNotMatch(source, /SUPABASE_SERVICE_ROLE_KEY\\s*[:=]\\s*['"][^'"]{20,}['"]/i, file);
  }
});

test("client JavaScript and Pages middleware are syntactically valid", () => {
  for (const file of ["auth.js", "profile.js", "app.js", "admin.js", "help.js"]) {
    assert.doesNotThrow(() => new Function(read(file)), file);
  }
  const middlewareSource = middleware
    .replace('import { next } from "@vercel/functions";', 'const next = () => new Response(null);')
    .replace("export const config =", "const config =")
    .replace("export default async function middleware", "async function middleware");
  assert.doesNotThrow(() => new Function(middlewareSource), "middleware.js");
});


test("Help Me widget shows the approved support number and safe contact links", () => {
  const help = read("help.js");
  assert.match(help, /Help Me/);
  assert.match(help, /\+966559860900/);
  assert.match(help, /tel:\+/);
  assert.match(help, /phoneDigits = "966559860900"/);
  assert.match(help, /https:\/\/wa\.me\/\s*["']?\s*\+?\s*phoneDigits/);
  assert.match(help, /noopener noreferrer/);
  assert.match(help, /clipboard\.writeText/);
  assert.match(help, /aria-expanded/);
  assert.match(help, /Escape/);
  assert.doesNotMatch(help, /innerHTML\s*=/);
  assert.doesNotMatch(help, /eval\s*\(/);
});


test("administrator temporary password forces the next employee sign-in into password change", () => {
  assert.match(sql, /password_reset_required boolean not null default false/i);
  assert.match(sql, /add column if not exists password_reset_required boolean not null default false/i);
  assert.match(identity, /update\(\{ password_reset_required: true/i);
  assert.match(identity, /mustChangePassword: identity\.role === "employee" && identity\.mustChangePassword === true/);
  assert.match(middleware, /identity\.mustChangePassword === true/);
  assert.ok(middleware.includes('!["/profile.html", "/profile.js"'), "temporary password users must be confined to My Profile");
  assert.match(profileHtml, /id="passwordForm"/);
});

test("employees with temporary passwords cannot read records or use other identity actions", () => {
  assert.match(identity, /body\.action !== "my_profile"[\s\S]*body\.action !== "complete_password_change"/);
  assert.match(identity, /records: \[\], passwordChangeRequired: true/);
  assert.match(identity, /body\.action === "complete_password_change"/);
  assert.match(identity, /eq\("auth_user_id", identity\.userId\)/);
  assert.match(identity, /eq\("status", "active"\)/);
  assert.match(identity, /password_change_completed/);
});

test("My Profile verifies current password, CAPTCHA and completes the password reset flag", () => {
  assert.match(profile, /signInWithPassword\(\{[\s\S]*password: currentPassword,[\s\S]*options: \{ captchaToken \}/);
  assert.match(profile, /updateUser\(\{ password: newPassword \}\)/);
  assert.match(profile, /callIdentity\("complete_password_change"\)/);
  assert.match(profile, /fetch\("\/api\/session"/);
});


test("activation code database claim is single-copy, single-use and expires", () => {
  assert.equal(sql.split("create or replace function public.claim_hse_employee_access").length - 1, 1);
  assert.ok(sql.includes("activation_code_expires_at > now()"));
  assert.ok(sql.includes("activation_code_expires_at = null"));
  assert.match(sql, /status = 'registered'[\s\S]*activation_code_ciphertext = null/);
  assert.match(sql, /status in \('pending', 'approved', 'delivered', 'approved_delivery_failed'\)[\s\S]*activation_code_expires_at <= now\(\)/);
  assert.match(sql, /if not p_delivered then[\s\S]*activation_code_hash = null/);
  assert.ok(identity.includes("crypto.getRandomValues(new Uint8Array(12))"));
  assert.ok(identity.includes("activation_code_hash: activationHash"));
});

test("administrator credential panel provides WhatsApp handoff to the employee contact mobile", () => {
  assert.ok(adminHtml.includes('id="openActivationWhatsAppBtn"'));
  assert.ok(adminHtml.includes("Enter and save the employee contact mobile"));
  const admin = read("admin.js");
  assert.ok(admin.includes("https://wa.me/"));
  assert.ok(admin.includes("credentialEmployeeIdForWhatsApp"));
  assert.ok(admin.includes("encodeURIComponent(shareText)"));
});


test("administrator can save a separate employee contact mobile and WhatsApp targets that number", () => {
  assert.match(sql, /contact_phone text check/);
  assert.match(identity, /admin_update_employee_phone/);
  assert.ok(identity.includes("9665[0-9]{8}"));
  assert.ok(identity.includes("contact_phone: item.contact_phone"));
  assert.match(admin, /Save number/);
  assert.ok(admin.includes("https://wa.me/"));
  assert.match(adminHtml, /Contact mobile/);
});

test("activation requests wait for signed WhatsApp approval before delivering the code", () => {
  const start = identity.indexOf("async function requestActivation");
  const end = identity.indexOf("async function registerEmployee", start);
  assert.ok(start >= 0 && end > start);
  const fn = identity.slice(start, end);
  assert.match(fn, /consumeRegistrationLimit/);
  assert.match(fn, /verifyTurnstile/);
  assert.match(fn, /create_hse_activation_request/);
  assert.match(fn, /WHATSAPP_ACTIVATION_ENCRYPTION_KEY/);
  assert.match(fn, /buttonPayloads: \[approveToken, rejectToken\]/);
  assert.match(fn, /parameters: \[fullName, employeeId, phone\]/);
  assert.match(fn, /status: "notification_failed"[\s\S]*activation_code_ciphertext: null/);
  assert.doesNotMatch(fn, /activationCode: activationCode/);
  assert.doesNotMatch(fn, /parameters: \[fullName, employeeId, phone, activationCode/);
  assert.match(loginHtml, /id="registerPhone"/);
  assert.doesNotMatch(loginHtml, /registerWhatsAppConsent/);
  assert.doesNotMatch(auth, /whatsappConsent/);
  assert.match(auth, /action: "request_activation"/);
  assert.match(sql, /create table if not exists public\.hse_activation_requests/i);
  assert.match(sql, /create unique index if not exists hse_activation_requests_one_pending_employee_idx/i);
  assert.match(sql, /activation_request_approved/);
  assert.match(sql, /activation_request_rejected/);
  assert.match(sql, /insert into public\.hse_employee_audit_log/);
});

test("WhatsApp approval webhook validates Meta signature and exact administrator sender", () => {
  assert.match(identity, /WHATSAPP_APP_SECRET/);
  assert.match(identity, /x-hub-signature-256/);
  assert.match(identity, /verifyWhatsAppWebhookSignature/);
  assert.match(identity, /sender !== adminTo/);
  assert.match(identity, /metadata\.phone_number_id/);
  assert.match(identity, /decide_hse_activation_request/);
  assert.match(identity, /complete_hse_activation_delivery/);
  assert.match(identity, /WHATSAPP_EMPLOYEE_TEMPLATE_NAME/);
  assert.match(config, /\[functions\.hse-identity\][\s\S]*verify_jwt = false/);
  assert.match(sql, /revoke all on function public\.decide_hse_activation_request/i);
  assert.match(sql, /grant execute on function public\.decide_hse_activation_request\(text, text, text\)\s+to service_role/i);
});


test("Daily Field Readiness Check is accessible, interactive and does not authorize work", () => {
  assert.match(read("index.html"), /id="fieldReadinessTool"/);
  assert.equal((read("index.html").match(/data-field-check/g) || []).length, 8);
  assert.match(read("index.html"), /id="copyFieldReadinessBtn"/);
  assert.match(read("index.html"), /id="resetFieldReadinessBtn"/);
  assert.match(read("index.html"), /does not authorize work|not authorization to start work/i);
  assert.match(dailyFieldCheck, /aria-valuenow/);
  assert.match(dailyFieldCheck, /navigator\.clipboard\.writeText/);
  assert.match(dailyFieldCheck, /resetButton\.addEventListener/);
  assert.match(dailyFieldCheck, /All listed items are marked verified/);
  assert.doesNotMatch(dailyFieldCheck, /fetch\s*\(/);
});

test("Non-exam services are visibly Coming Soon and cannot be opened during launch", () => {
  const home = read("index.html");
  assert.match(home, /More HSE tools are coming soon/);
  assert.match(home, /class="service-card service-card-soon" aria-disabled="true"/);
  for (const title of [
    "Safety Topics &amp; Reference Guides",
    "Site Activities &amp; Field Routines",
    "My Profile &amp; Employee Workspace",
    "Daily Field Readiness Check",
    "TBT &amp; Toolbox Talk Builder",
    "JSA &amp; Risk Assessment Builder",
    "Inspection Checklists",
    "Heat Stress Monitor",
    "Reports &amp; Observations",
    "AI HSE Assistant"
  ]) assert.ok(home.includes(title), title + " should be listed as Coming Soon");
  assert.doesNotMatch(home, /id="onSiteModeBtn"|id="offSiteModeBtn"|id="onSiteServices"|id="offSiteServices"/);
  assert.doesNotMatch(home, /<script[^>]+src="service-mode\.js"/);
});

test("home page avoids duplicate quick-link strip and non-functional activity placeholder cards", () => {
  const home = read("index.html");
  assert.doesNotMatch(home, /class="guide-quick-links"/);
  assert.equal((home.match(/class="activity-card activity-card-link"/g) || []).length, 1);
  assert.match(home, /activity-roadmap-card/);
  assert.match(home, /IN DEVELOPMENT/);
  assert.doesNotMatch(home, /<article class="activity-card" data-guide-card/);
  assert.doesNotMatch(home, /<strong>My Profile<\/strong>/);
  assert.match(home, /<strong>Reports &amp; Observations<\/strong>/);
});


test("TBT tools remain disabled until the Coming Soon phase is lifted", () => {
  const home = read("index.html");
  assert.match(home, /TBT &amp; Toolbox Talk Builder/);
  assert.match(home, /service-card-status">COMING SOON/);
  assert.doesNotMatch(home, /id="tbtTool"|id="fullTbtActivity"|id="quickTbtActivity"/);
  assert.doesNotMatch(home, /href="#tbtTool"/);
  assert.doesNotMatch(home, /<script[^>]+src="tbt-builder\.js"/);
  assert.doesNotMatch(home, /<script[^>]+src="tbt-content\.js"/);
});

test("TBT source library is retained but not exposed in the three-exam launch", () => {
  const expectedActivities = [
    "excavation", "lifting", "loading", "hotwork", "blasting",
    "hydrotest", "backfilling", "maintenance", "general"
  ];
  assert.deepEqual(Object.keys(tbtLibrary.activities).sort(), expectedActivities.sort());
  for (const [key, activity] of Object.entries(tbtLibrary.activities)) {
    assert.ok(activity.label, key + " needs a label");
    assert.ok(activity.briefing, key + " needs a quick briefing");
    assert.ok(activity.hazards.length >= 3, key + " needs activity-specific hazards");
    assert.ok(activity.controls.length >= 4, key + " needs practical controls");
    assert.ok(activity.dos.length >= 2, key + " needs Do points");
    assert.ok(activity.donts.length >= 2, key + " needs Do Not points");
    assert.ok(activity.questions.length >= 2, key + " needs discussion questions");
    assert.ok(activity.scenario, key + " needs a site scenario");
    assert.ok(/[\u0600-\u06FF]/.test(activity.arabicNote), key + " needs Arabic presenter guidance");
  }
  const home = read("index.html");
  assert.match(home, /TBT &amp; Toolbox Talk Builder/);
  assert.doesNotMatch(home, /id="tbtTool"/);
  assert.doesNotMatch(home, /<script[^>]+src="tbt-content\.js"/);
});
