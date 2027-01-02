import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

function corsHeaders(request: Request) {
  const origin = request.headers.get("Origin");
  const defaultOrigins = [
    "https://naifalsubaie503.github.io",
    "https://safety-officer-guide.vercel.app",
    "https://safety-officer-guide-git-three-exam-4e9405-safety-officer-guide.vercel.app",
  ];
  const configuredOrigins = (Deno.env.get("HSE_ALLOWED_ORIGINS") || "")
    .split(",").map((value) => value.trim()).filter(Boolean);
  const allowed = [...new Set([...defaultOrigins, ...configuredOrigins])];
  const headers: Record<string, string> = {
    "Access-Control-Allow-Headers": "authorization, apikey, content-type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
  };
  if (origin && allowed.includes(origin)) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
}

const MAX_REQUEST_BYTES = 600 * 1024;
const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

const json = (request: Request, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(request), "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders(request) });
  }

  const projectUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!projectUrl || !anonKey || !serviceRoleKey) {
    return json(request, { error: "Server is not configured." }, 500);
  }

  const service = createClient(projectUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  try {
    if (request.method === "GET") {
      const url = new URL(request.url);
      if (url.searchParams.get("action") !== "questions") {
        return json(request, { error: "Unknown action." }, 400);
      }

      const siteIdentity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!siteIdentity) return json(request, { error: "Employee sign-in is required to access examinations." }, 401);

      const examId = getExamId(url.searchParams.get("examId"));
      if (!examId) return json(request, { error: "Unknown examination." }, 400);
      const rate = await consumeRateLimit(service, request, serviceRoleKey, "questions", 80, 300, 600);
      if (!rate.allowed) {
        await recordSecurityEvent(service, request, serviceRoleKey, "rate_limited", examId, 429, { scope: "questions" });
        return json(request, { error: "Too many requests. Please wait before refreshing the examination." }, 429);
      }

      if (siteIdentity.role !== "employee" || !siteIdentity.employeeId || !siteIdentity.fullName) {
        return json(request, { error: "An active employee account is required to take this examination." }, 403);
      }

      const expectedQuestionCount = examId === "general" ? 100 : 25;
      const procedure = examId === "general"
        ? "start_hse_general_attempt"
        : examId === "standard" ? "start_hse_standard_attempt" : "start_hse_scenario_attempt";
      const { data: attempt, error: attemptError } = await service.rpc(procedure, {
        p_employee_user_id: siteIdentity.userId,
        p_employee_id: siteIdentity.employeeId,
        p_candidate_name: siteIdentity.fullName,
      });
      if (attemptError) throw attemptError;

      if (isRecord(attempt) && attempt.error === "incomplete_learning_content") {
        return json(request, {
          error: "This examination is not ready yet. Arabic explanations and technical references must be completed for all 100 questions.",
          readiness: "learning_content_incomplete",
        }, 503);
      }
      if (isRecord(attempt) && attempt.error === "not_enough_questions") {
        return json(request, {
          error: "There are not enough eligible questions to start another 25-question attempt.",
          remainingEligible: Number(attempt.remainingEligible || 0),
        }, 409);
      }
      if (isRecord(attempt) && attempt.error === "invalid_bank") {
        return json(request, {
          error: "The examination bank must contain exactly 100 questions and answer keys before it can be opened.",
          questionCount: Number(attempt.questionCount || 0),
          answerKeyCount: Number(attempt.answerKeyCount || 0),
        }, 503);
      }
      if (!isRecord(attempt) || typeof attempt.attemptId !== "string" ||
          !Array.isArray(attempt.questions) || attempt.questions.length !== expectedQuestionCount) {
        throw new Error("The examination attempt service returned an invalid response.");
      }
      return json(request, {
        examId,
        attemptId: attempt.attemptId,
        remainingEligible: Number(attempt.remainingEligible || 0),
        savedAnswers: Array.isArray(attempt.savedAnswers) ? attempt.savedAnswers : [],
        questions: attempt.questions,
      });

      const bank = getExamTables(examId);
      const { data, error } = await service
        .from(bank.questions)
        .select("position, section, question, options")
        .order("position", { ascending: true });
      if (error) throw error;

      const questions = data ?? [];
      if (
        questions.length !== 100 ||
        !questions.every((item, index) =>
          item.position === index + 1 &&
          typeof item.question === "string" &&
          item.question.trim().length > 0 &&
          hasFourDistinctOptions(item.options)
        )
      ) {
        return json(request, { error: "The examination question bank is incomplete or invalid." }, 503);
      }
      return json(request, { examId, questions });
    }

    if (request.method !== "POST") return json(request, { error: "Method not allowed." }, 405);

    let body: unknown;
    try {
      const rawBody = await readLimitedBody(request, MAX_REQUEST_BYTES);
      body = JSON.parse(rawBody);
    } catch (error) {
      if (error instanceof Error && error.message === "REQUEST_TOO_LARGE") {
        return json(request, { error: "Request is too large." }, 413);
      }
      return json(request, { error: "Request body must be valid JSON." }, 400);
    }
    if (!isRecord(body) || typeof body.action !== "string") {
      return json(request, { error: "Invalid request." }, 400);
    }

    if (body.action === "save_progress") {
      const examId = getExamId(body.examId);
      if (!examId) return json(request, { error: "Unknown examination." }, 400);
      const identity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!identity || identity.role !== "employee") {
        return json(request, { error: "An active employee sign-in is required." }, 401);
      }
      const expectedAnswerCount = examId === "general" ? 100 : 25;
      if (typeof body.attemptId !== "string" || !Array.isArray(body.answers) || body.answers.length !== expectedAnswerCount) {
        return json(request, { error: "The saved attempt data is invalid." }, 400);
      }
      const procedure = examId === "general"
        ? "save_hse_general_attempt_progress"
        : examId === "standard" ? "save_hse_standard_attempt_progress" : "save_hse_scenario_attempt_progress";
      const { data, error } = await service.rpc(procedure, {
        p_employee_user_id: identity.userId,
        p_attempt_id: body.attemptId,
        p_answers: body.answers,
      });
      if (error?.code === "55000") return json(request, { error: "This attempt is no longer active." }, 409);
      if (error?.code === "22023") return json(request, { error: "The progress data did not pass validation." }, 400);
      if (error) throw error;
      return json(request, { saved: data === true });
    }

    if (body.action === "my_exam_history") {
      const identity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!identity || identity.role !== "employee") {
        return json(request, { error: "An active employee sign-in is required." }, 401);
      }
      const [legacyGeneral, general, standard, scenario] = await Promise.all([
        service.from("hse_submissions")
          .select("id,submitted_at,candidate_name,student_id,score,correct,total,unanswered,passed")
          .eq("student_id", identity.employeeId)
          .order("submitted_at", { ascending: false }).limit(100),
        service.from("hse_general_attempts")
          .select("id,submitted_at,started_at,score,correct,total,unanswered,passed,status")
          .eq("employee_user_id", identity.userId)
          .order("started_at", { ascending: false }).limit(100),
        service.from("hse_standard_attempts")
          .select("id,submitted_at,started_at,score,correct,total,unanswered,passed,status")
          .eq("employee_user_id", identity.userId)
          .order("started_at", { ascending: false }).limit(100),
        service.from("hse_scenario_attempts")
          .select("id,submitted_at,started_at,score,correct,total,unanswered,passed,status")
          .eq("employee_user_id", identity.userId)
          .order("started_at", { ascending: false }).limit(100),
      ]);
      if (legacyGeneral.error) throw legacyGeneral.error;
      if (general.error) throw general.error;
      if (standard.error) throw standard.error;
      if (scenario.error) throw scenario.error;
      const attempts = [
        ...(legacyGeneral.data || []).map(row => ({
          ...row,
          id: String(row.id),
          started_at: row.submitted_at,
          status: "submitted",
          examId: "general",
        })),
        ...(general.data || []).map(row => ({ ...row, examId: "general" })),
        ...(standard.data || []).map(row => ({ ...row, examId: "standard" })),
        ...(scenario.data || []).map(row => ({ ...row, examId: "scenario" })),
      ].sort((a,b) => Date.parse(b.started_at) - Date.parse(a.started_at));
      const completed = attempts.filter(row => row.status === "submitted");
      const averageScore = completed.length
        ? Math.round(completed.reduce((sum,row) => sum + Number(row.score || 0),0) / completed.length)
        : null;
      return json(request, {
        attempts,
        summary: {
          totalAttempts: completed.length,
          passed: completed.filter(row => row.passed === true).length,
          notPassed: completed.filter(row => row.passed === false).length,
          averageScore,
        },
      });
    }

    if (body.action === "submit") {
      const examId = getExamId(body.examId);
      if (!examId) return json(request, { error: "Unknown examination." }, 400);

      const siteIdentity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!siteIdentity) return json(request, { error: "Employee sign-in is required to submit an examination." }, 401);

      const attemptLimit = await consumeRateLimit(service, request, serviceRoleKey, "submission", 5, 900, 1800);
      if (!attemptLimit.allowed) {
        await recordSecurityEvent(service, request, serviceRoleKey, "rate_limited", examId, 429, { scope: "submission" });
        return json(request, { error: "Too many submission attempts. Please try again later." }, 429);
      }

      const turnstileSecret = Deno.env.get("CLOUDFLARE_TURNSTILE_SECRET_KEY");
      if (!turnstileSecret) {
        await recordSecurityEvent(service, request, serviceRoleKey, "security_unavailable", examId, 503, { control: "turnstile_secret_missing" });
        return json(request, { error: "Human verification is not configured on the server." }, 503);
      }
      if (typeof body.turnstileToken !== "string" || body.turnstileToken.length < 10 || body.turnstileToken.length > 2048) {
        await recordSecurityEvent(service, request, serviceRoleKey, "turnstile_rejected", examId, 403, { reason: "missing_or_invalid_token_shape" });
        return json(request, { error: "Complete the human verification before submitting." }, 403);
      }

      let verification;
      try {
        verification = await verifyTurnstile(request, turnstileSecret, body.turnstileToken);
      } catch {
        await recordSecurityEvent(service, request, serviceRoleKey, "security_unavailable", examId, 503, { control: "turnstile_verification_unavailable" });
        return json(request, { error: "Human verification is temporarily unavailable. Please try again." }, 503);
      }
      if (!verification.valid) {
        const failedChecks = await consumeRateLimit(service, request, serviceRoleKey, "turnstile_failure", 5, 600, 1800);
        await recordSecurityEvent(
          service, request, serviceRoleKey,
          failedChecks.allowed ? "turnstile_rejected" : "turnstile_blocked",
          examId, failedChecks.allowed ? 403 : 429,
          { reason: verification.reason || "verification_failed" }
        );
        return json(request, 
          { error: failedChecks.allowed
              ? "Human verification failed or expired. Please complete it again."
              : "Repeated failed verification attempts were blocked. Please try again later." },
          failedChecks.allowed ? 403 : 429
        );
      }

      if (siteIdentity.role !== "employee" || !siteIdentity.employeeId) {
        return json(request, { error: "An active employee account is required to submit this examination." }, 403);
      }
      const result = examId === "general"
        ? await submitGeneralExam(request, service, body, siteIdentity)
        : examId === "standard"
          ? await submitStandardExam(request, service, body, siteIdentity)
          : await submitScenarioExam(request, service, body, siteIdentity);
      if (result.status === 200) {
        await recordSecurityEvent(service, request, serviceRoleKey, "submission_saved", examId, 200, {});
      }
      return result;
    }

    if (body.action === "admin_results" || body.action === "admin_security_events" || body.action === "admin_exam_status" || body.action === "admin_export_scenario_template" || body.action === "publish_questions") {
      const userId = await requireAdministrator(request, projectUrl, anonKey, service);
      if (!userId) {
        await recordSecurityEvent(service, request, serviceRoleKey, "admin_denied", null, 403, { action: body.action });
        return json(request, { error: "Administrator access required." }, 403);
      }

      if (body.action === "admin_security_events") {
        const { data: events, error } = await service
          .from("hse_security_events")
          .select("id,created_at,event_type,identity_hash,exam_id,http_status")
          .order("created_at", { ascending: false })
          .limit(100);
        if (error) throw error;
        return json(request, { events: events ?? [] });
      }

      if (body.action === "admin_results") {
        const [general, generalAttempts, legacyScenario, standard, scenarioAttempts] = await Promise.all([
          getAllSubmissions(service, "hse_submissions"),
          getGeneralAttemptSubmissions(service),
          getAllSubmissions(service, "hse_scenario_submissions"),
          getStandardSubmissions(service),
          getScenarioSubmissions(service),
        ]);
        const submissions = [
          ...(general ?? []).map((row) => ({ ...row, exam_id: "general" })),
          ...(generalAttempts ?? []),
          ...(legacyScenario ?? []).map((row) => ({ ...row, exam_id: "scenario" })),
          ...(standard ?? []),
          ...(scenarioAttempts ?? []),
        ].sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at));
        return json(request, { submissions });
      }

      if (body.action === "admin_export_scenario_template") {
        const { data, error } = await service
          .from("hse_scenario_questions")
          .select("position,section,question,difficulty,arabic_explanation,references_json,option_explanations")
          .order("position", { ascending: true });
        if (error) throw error;
        if (!data || data.length !== 100) {
          return json(request, { error: "The current Scenario bank does not contain exactly 100 questions." }, 503);
        }
        return json(request, {
          bankId: "scenario-learning-content",
          questions: data.map(row => ({
            position: row.position,
            section: row.section,
            question: row.question,
            difficulty: row.difficulty || "intermediate",
            arabicExplanation: row.arabic_explanation || "",
            references: row.references_json || [],
            optionExplanations: row.option_explanations || {},
          })),
        });
      }

      if (body.action === "admin_exam_status") {
        const banks = await Promise.all([
          getGeneralBankStatus(service),
          getBankStatus(service, "standard", "hse_standard_questions", "hse_standard_answer_keys"),
          getBankStatus(service, "scenario", "hse_scenario_questions", "hse_scenario_answer_keys"),
        ]);
        return json(request, { banks });
      }

      const examId = getExamId(body.examId);
      if (!examId) return json(request, { error: "Unknown examination." }, 400);

      if (examId === "scenario") {
        if (body.technicalReviewConfirmed !== true) {
          return json(request, { error: "A designated administrator must confirm that the Scenario learning explanations and references have completed technical review." }, 409);
        }
        const scenarioQuestions = validateScenarioLearningContent(body.questions);
        if (!scenarioQuestions) {
          return json(request, { error: "Invalid Scenario learning content. Each of the 100 questions must match the existing question text and include an Arabic explanation, technical references and explanations for all four options." }, 400);
        }
        const { data: published, error } = await service.rpc(
          "publish_hse_scenario_learning_content",
          { p_questions: scenarioQuestions, p_published_by: userId },
        );
        if (error?.code === "55000") return json(request, { error: "Scenario learning data could not be updated because an attempt is already in progress." }, 409);
        if (error) throw error;
        return json(request, { examId, published });
      }

      if (examId === "standard") {
        if (body.technicalReviewConfirmed !== true) {
          return json(request, { error: "A designated administrator must confirm that the Standard bank has completed technical review before publication." }, 409);
        }
        const standardQuestions = validateStandardQuestionBank(body.questions);
        if (!standardQuestions) return json(request, { error: "Invalid Standard Basic Safety bank. Each of the 100 questions needs a unique ID, difficulty, four distinct options, one answer, Arabic explanation and references." }, 400);
        const { data: published, error } = await service.rpc(
          "publish_hse_standard_question_bank",
          { p_questions: standardQuestions, p_published_by: userId },
        );
        if (error?.code === "55000") {
          return json(request, { error: "The Standard bank or attempt history already exists; the bank was not overwritten." }, 409);
        }
        if (error) throw error;
        return json(request, { examId, published });
      }

      if (examId === "general" && body.technicalReviewConfirmed !== true) {
        return json(request, { error: "A designated administrator must confirm that the General bank has completed technical review before publication." }, 409);
      }
      const questions = validateQuestionBank(body.questions);
      if (!questions) return json(request, { error: "Invalid question bank." }, 400);

      const { data: published, error } = await service.rpc(
        "publish_hse_question_bank",
        { p_exam_id: examId, p_questions: questions },
      );
      if (error?.code === "55000") {
        return json(request, { error: "This exam already has questions; the existing bank was not changed." }, 409);
      }
      if (error) throw error;
      return json(request, { examId, published });
    }

    await recordSecurityEvent(service, request, serviceRoleKey, "invalid_request", null, 400, { reason: "unknown_action_or_invalid_request" });
    return json(request, { error: "Unknown action." }, 400);
  } catch (error) {
    console.error("HSE exam function error:", error);
    return json(request, { error: "The request could not be completed." }, 500);
  }
});

async function readLimitedBody(request: Request, maxBytes: number): Promise<string> {
  const reader = request.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("REQUEST_TOO_LARGE");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

async function hashClientIdentity(secret: string, request: Request): Promise<string> {
  // Use the managed edge-ingress client-IP header; do not trust a client-supplied
  // first X-Forwarded-For entry. The raw address is never written to the database.
  const ip = request.headers.get("cf-connecting-ip") || "unknown-ip";
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("hse-guide-ip:" + ip));
  return Array.from(new Uint8Array(signature), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function consumeRateLimit(
  service: ReturnType<typeof createClient>,
  request: Request,
  secret: string,
  scope: "questions" | "submission" | "turnstile_failure",
  maxAttempts: number,
  windowSeconds: number,
  blockSeconds: number,
) {
  const identityHash = await hashClientIdentity(secret, request);
  const { data, error } = await service.rpc("consume_hse_security_limit", {
    p_scope: scope,
    p_identity_hash: identityHash,
    p_max_attempts: maxAttempts,
    p_window_seconds: windowSeconds,
    p_block_seconds: blockSeconds,
  });
  if (error || !Array.isArray(data) || !data.length) {
    console.error("Security rate-limit service unavailable:", error?.message || "empty response");
    throw new Error("Security controls are unavailable.");
  }
  return {
    allowed: data[0].allowed === true,
    attempts: Number(data[0].attempt_count || 0),
    retryAfter: Number(data[0].retry_after_seconds || 0),
  };
}

async function recordSecurityEvent(
  service: ReturnType<typeof createClient>,
  request: Request,
  secret: string,
  eventType: string,
  examId: ExamId | null,
  httpStatus: number,
  details: Record<string, unknown>,
) {
  try {
    const identityHash = await hashClientIdentity(secret, request);
    const { error } = await service.from("hse_security_events").insert({
      event_type: eventType,
      identity_hash: identityHash,
      exam_id: examId,
      http_status: httpStatus,
      details,
    });
    if (error) console.error("Security event could not be recorded:", error.message);
  } catch (error) {
    console.error("Security event could not be prepared:", error);
  }
}

async function verifyTurnstile(request: Request, secret: string, token: string) {
  const form = new URLSearchParams();
  form.set("secret", secret);
  form.set("response", token);
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) form.set("remoteip", clientIp);

  const response = await fetch(TURNSTILE_VERIFY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form,
    signal: AbortSignal.timeout(7000),
  });
  if (!response.ok) throw new Error("Turnstile verification service returned an error.");
  const result = await response.json();

  const defaultHostnames = [
    "naifalsubaie503.github.io",
    "safety-officer-guide.vercel.app",
    "safety-officer-guide-git-three-exam-4e9405-safety-officer-guide.vercel.app",
  ];
  const configuredHostnames = (Deno.env.get("HSE_TURNSTILE_HOSTNAMES") || "")
    .split(",")
    .map(value => value.trim().toLowerCase())
    .filter(Boolean);
  const allowedHostnames = [...new Set([...defaultHostnames, ...configuredHostnames])];
  const hostname = typeof result.hostname === "string" ? result.hostname.toLowerCase() : "";
  const valid = result.success === true &&
    result.action === "hse_exam_submit" &&
    allowedHostnames.includes(hostname);

  return {
    valid,
    reason: !result.success
      ? "siteverify_rejected"
      : result.action !== "hse_exam_submit"
        ? "action_mismatch"
        : !allowedHostnames.includes(hostname)
          ? "hostname_mismatch"
          : "verification_failed",
  };
}

async function submitScenarioExam(
  request: Request,
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  identity: { userId: string; role: "employee" | "admin"; employeeId?: string; fullName?: string },
) {
  if (
    typeof body.attemptId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(body.attemptId) ||
    !Array.isArray(body.answers) ||
    body.answers.length !== 25
  ) {
    return json(request, { error: "The Scenario attempt ID or answer list is invalid." }, 400);
  }

  const candidate = isRecord(body.candidate) ? body.candidate : {};
  const department = typeof candidate.department === "string" ? candidate.department.trim() : "";
  const email = typeof candidate.email === "string" ? candidate.email.trim() : "";
  if (department.length > 100 || email.length > 150 ||
      (email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))) {
    return json(request, { error: "Candidate contact details are invalid." }, 400);
  }

  const { data, error } = await service.rpc("submit_hse_scenario_attempt", {
    p_employee_user_id: identity.userId,
    p_attempt_id: body.attemptId,
    p_answers: body.answers,
    p_department: department,
    p_email: email,
  });
  if (error?.code === "55000") {
    return json(request, { error: "This Scenario attempt is no longer active or could not be found." }, 409);
  }
  if (error?.code === "22023") {
    return json(request, { error: "The Scenario answers did not pass server validation." }, 400);
  }
  if (error) throw error;
  if (!isRecord(data) || data.submitted !== true || !Array.isArray(data.review) ||
      data.total !== 25 || !Number.isInteger(data.correct) || !Number.isInteger(data.score)) {
    throw new Error("The Scenario result service returned an invalid response.");
  }
  return json(request, data);
}

async function submitGeneralExam(
  request: Request,
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  identity: { userId: string; role: "employee" | "admin"; employeeId?: string; fullName?: string },
) {
  if (
    typeof body.attemptId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(body.attemptId) ||
    !Array.isArray(body.answers) ||
    body.answers.length !== 100
  ) {
    return json(request, { error: "The General attempt ID or answer list is invalid." }, 400);
  }

  const candidate = isRecord(body.candidate) ? body.candidate : {};
  const department = typeof candidate.department === "string" ? candidate.department.trim() : "";
  const email = typeof candidate.email === "string" ? candidate.email.trim() : "";
  if (department.length > 100 || email.length > 150 ||
      (email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))) {
    return json(request, { error: "Candidate contact details are invalid." }, 400);
  }

  const { data, error } = await service.rpc("submit_hse_general_attempt", {
    p_employee_user_id: identity.userId,
    p_attempt_id: body.attemptId,
    p_answers: body.answers,
    p_department: department,
    p_email: email,
  });
  if (error?.code === "55000") {
    return json(request, { error: "This General attempt is no longer active or could not be found." }, 409);
  }
  if (error?.code === "22023") {
    return json(request, { error: "The General answers did not pass server validation." }, 400);
  }
  if (error) throw error;
  if (!isRecord(data) || data.submitted !== true || data.total !== 100 ||
      !Number.isInteger(data.correct) || !Number.isInteger(data.score) ||
      typeof data.passed !== "boolean") {
    throw new Error("The General result service returned an invalid response.");
  }
  return json(request, data);
}

async function submitStandardExam(
  request: Request,
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  identity: { userId: string; role: "employee" | "admin"; employeeId?: string; fullName?: string },
) {
  if (
    typeof body.attemptId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(body.attemptId) ||
    !Array.isArray(body.answers) ||
    body.answers.length !== 25
  ) {
    return json(request, { error: "The Standard attempt ID or answer list is invalid." }, 400);
  }

  const candidate = isRecord(body.candidate) ? body.candidate : {};
  const department = typeof candidate.department === "string" ? candidate.department.trim() : "";
  const email = typeof candidate.email === "string" ? candidate.email.trim() : "";
  if (department.length > 100 || email.length > 150 ||
      (email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))) {
    return json(request, { error: "Candidate contact details are invalid." }, 400);
  }

  const { data, error } = await service.rpc("submit_hse_standard_attempt", {
    p_employee_user_id: identity.userId,
    p_attempt_id: body.attemptId,
    p_answers: body.answers,
    p_department: department,
    p_email: email,
  });
  if (error?.code === "55000") {
    return json(request, { error: "This Standard attempt is no longer active or could not be found." }, 409);
  }
  if (error?.code === "22023") {
    return json(request, { error: "The Standard answers did not pass server validation." }, 400);
  }
  if (error) throw error;
  if (!isRecord(data) || data.submitted !== true || !Array.isArray(data.review) ||
      data.total !== 25 || !Number.isInteger(data.correct) || !Number.isInteger(data.score)) {
    throw new Error("The Standard result service returned an invalid response.");
  }
  return json(request, data);
}

async function getGeneralAttemptSubmissions(service: ReturnType<typeof createClient>) {
  const { data, error } = await service
    .from("hse_general_attempts")
    .select("id,submitted_at,candidate_name,employee_id,department,email,score,correct,total,unanswered,passed")
    .eq("status", "submitted")
    .order("submitted_at", { ascending: false })
    .limit(5000);
  if (error) throw error;
  return (data ?? []).map(row => ({
    ...row,
    student_id: row.employee_id,
    exam_id: "general",
  }));
}

async function getStandardSubmissions(service: ReturnType<typeof createClient>) {
  const { data, error } = await service
    .from("hse_standard_attempts")
    .select("id,submitted_at,candidate_name,employee_id,department,email,score,correct,total,unanswered,passed")
    .eq("status", "submitted")
    .order("submitted_at", { ascending: false })
    .limit(5000);
  if (error) throw error;
  return (data ?? []).map((row) => ({
    ...row,
    student_id: row.employee_id,
    exam_id: "standard",
  }));
}

async function getScenarioSubmissions(service: ReturnType<typeof createClient>) {
  const { data, error } = await service
    .from("hse_scenario_attempts")
    .select("id,submitted_at,candidate_name,employee_id,department,email,score,correct,total,unanswered,passed")
    .eq("status", "submitted")
    .order("submitted_at", { ascending: false })
    .limit(5000);
  if (error) throw error;
  return (data ?? []).map(row => ({
    ...row,
    student_id: row.employee_id,
    exam_id: "scenario",
  }));
}

async function getGeneralBankStatus(service: ReturnType<typeof createClient>) {
  const [questionCountResult, keysResult, questionsResult] = await Promise.all([
    service.from("hse_exam_questions").select("position", { count: "exact", head: true }),
    service.from("hse_exam_answer_keys").select("position,answer").order("position", { ascending: true }),
    service.from("hse_exam_questions").select("position,options").order("position", { ascending: true }),
  ]);
  const errors = [
    questionCountResult.error?.message,
    keysResult.error?.message,
    questionsResult.error?.message,
  ].filter(Boolean);
  const questionCount = Number(questionCountResult.count || 0);
  const keys = keysResult.data || [];
  const questions = questionsResult.data || [];
  const questionsValid = questions.length === 100 && questions.every((item,index) =>
    item.position === index + 1 && hasFourDistinctOptions(item.options)
  );
  const keysValid = keys.length === 100 && keys.every((item,index) =>
    item.position === index + 1 && Number.isInteger(item.answer) && item.answer >= 0 && item.answer <= 3
  );
  return {
    examId: "general",
    questionCount,
    answerKeyCount: keys.length,
    expectedQuestionCount: 100,
    ready: questionCount === 100 && questionsValid && keysValid && errors.length === 0,
    errors,
  };
}

async function getBankStatus(
  service: ReturnType<typeof createClient>,
  examId: "standard" | "scenario",
  questionsTable: string,
  keysTable: string,
) {
  const [questions, keys, content] = await Promise.all([
    service.from(questionsTable).select("*", { count: "exact", head: true }),
    service.from(keysTable).select("*", { count: "exact", head: true }),
    service.from(questionsTable)
      .select("arabic_explanation,references_json,option_explanations"),
  ]);
  const errors = [questions.error?.message, keys.error?.message, content.error?.message].filter(Boolean);
  const questionCount = Number(questions.count || 0);
  const keyCount = Number(keys.count || 0);
  const explanationCount = (content.data || []).filter(row =>
    typeof row.arabic_explanation === "string" && row.arabic_explanation.trim().length > 0
  ).length;
  const referenceCount = (content.data || []).filter(row =>
    Array.isArray(row.references_json) && row.references_json.length > 0
  ).length;
  const allOptionsExplainedCount = (content.data || []).filter(row =>
    row.option_explanations && ["0","1","2","3"].every(key =>
      typeof row.option_explanations[key] === "string" && row.option_explanations[key].trim().length > 0
    )
  ).length;
  return {
    examId,
    questionCount,
    answerKeyCount: keyCount,
    explanationCount,
    referenceCount,
    allOptionsExplainedCount,
    expectedQuestionCount: 100,
    ready: questionCount === 100 && keyCount === 100 && explanationCount === 100 && referenceCount === 100 && errors.length === 0,
    errors,
  };
}

function validateScenarioLearningContent(value: unknown) {
  if (!Array.isArray(value) || value.length !== 100) return null;
  const positions = new Set<number>();
  const output: {
    position: number;
    question: string;
    difficulty: string;
    arabicExplanation: string;
    references: unknown[];
    optionExplanations: Record<string,string>;
  }[] = [];

  for (const item of value) {
    if (!isRecord(item) || !Array.isArray(item.references) || !isRecord(item.optionExplanations)) return null;
    const position = Number(item.position);
    const question = typeof item.question === "string" ? item.question.trim() : "";
    const difficulty = typeof item.difficulty === "string" ? item.difficulty : "";
    const arabicExplanation = typeof item.arabicExplanation === "string" ? item.arabicExplanation.trim() : "";
    const references = item.references;
    const optionExplanations: Record<string,string> = {};
    for (const key of ["0","1","2","3"]) {
      const value = item.optionExplanations[key];
      if (typeof value !== "string" || !value.trim()) return null;
      optionExplanations[key] = value.trim();
    }
    if (!Number.isInteger(position) || position < 1 || position > 100 || positions.has(position) ||
        !question || question.length > 1000 ||
        !["basic","intermediate","advanced"].includes(difficulty) ||
        !arabicExplanation || arabicExplanation.length > 5000 ||
        references.length === 0 || references.length > 12) return null;
    positions.add(position);
    output.push({position,question,difficulty,arabicExplanation,references,optionExplanations});
  }
  return positions.size === 100 ? output : null;
}

function validateStandardQuestionBank(value: unknown) {
  if (!Array.isArray(value) || value.length !== 100) return null;
  const ids = new Set<string>();
  const questions = new Set<string>();
  const output: {
    id: string;
    section: string;
    difficulty: string;
    question: string;
    options: string[];
    answer: number;
    arabicExplanation: string;
    references: unknown[];
  }[] = [];

  for (const item of value) {
    if (!isRecord(item) || !Array.isArray(item.options) || !Array.isArray(item.references)) return null;
    const id = typeof item.id === "string" ? item.id.trim() : "";
    const section = typeof item.section === "string" ? item.section.trim() : "";
    const difficulty = typeof item.difficulty === "string" ? item.difficulty : "";
    const question = typeof item.question === "string" ? item.question.trim() : "";
    const options = item.options.filter((option): option is string => typeof option === "string").map(option => option.trim());
    const answer = Number(item.answer);
    const arabicExplanation = typeof item.arabicExplanation === "string" ? item.arabicExplanation.trim() : "";
    const normalizedQuestion = question.toLowerCase();
    if (
      !id || id.length > 100 || ids.has(id) ||
      !section || section.length > 150 ||
      !["basic", "intermediate", "advanced"].includes(difficulty) ||
      !question || question.length > 1000 || questions.has(normalizedQuestion) ||
      options.length !== 4 || options.some(option => !option || option.length > 1000) ||
      new Set(options.map(option => option.toLowerCase())).size !== 4 ||
      !Number.isInteger(answer) || answer < 0 || answer > 3 ||
      !arabicExplanation || arabicExplanation.length > 5000 ||
      item.references.length === 0 || item.references.length > 12
    ) return null;
    ids.add(id);
    questions.add(normalizedQuestion);
    output.push({ id, section, difficulty, question, options, answer, arabicExplanation, references: item.references });
  }
  return output;
}

async function submitExam(
  request: Request,
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  examId: "general" | "scenario",
) {
  const candidate = body.candidate;
  const answers = body.answers;
  if (!isValidCandidate(candidate) || !Array.isArray(answers)) {
    return json(request, { error: "Candidate details or answers are invalid." }, 400);
  }

  const bank = getExamTables(examId);
  const [
    { data: keys, error: keysError },
    { data: questions, error: questionsError },
  ] = await Promise.all([
    service.from(bank.answerKeys).select("position, answer").order("position", { ascending: true }),
    service.from(bank.questions).select("position, options").order("position", { ascending: true }),
  ]);
  if (keysError) throw keysError;
  if (questionsError) throw questionsError;
  if (
    !keys ||
    keys.length !== 100 ||
    keys.some((key, index) => key.position !== index + 1 || !Number.isInteger(key.answer) || key.answer < 0 || key.answer > 3) ||
    !questions ||
    questions.length !== 100 ||
    questions.some((question, index) =>
      question.position !== index + 1 ||
      !hasFourDistinctOptions(question.options)
    ) ||
    answers.length !== keys.length
  ) {
    return json(request, { error: "The submitted attempt does not match the current examination." }, 400);
  }

  let correct = 0;
  let unanswered = 0;
  const normalizedAnswers: (number | null)[] = [];
  for (let index = 0; index < answers.length; index++) {
    const value: unknown = answers[index];
    if (value === null) {
      unanswered++;
      normalizedAnswers.push(null);
    } else if (Number.isInteger(value) && Number(value) >= 0 && Number(value) <= 3) {
      if (Number(value) === keys[index].answer) correct++;
      normalizedAnswers.push(Number(value));
    } else {
      return json(request, { error: `Invalid answer at position ${index + 1}.` }, 400);
    }
  }

  const total = keys.length;
  const score = Math.round((correct / total) * 100);
  const { error: saveError } = await service.from(bank.submissions).insert({
    candidate_name: candidate.name.trim(),
    student_id: candidate.studentId.trim(),
    department: candidate.department?.trim() ?? "",
    email: candidate.email?.trim() ?? "",
    score,
    correct,
    total,
    unanswered,
    passed: score >= 60,
    answers: normalizedAnswers,
  });
  if (saveError) throw saveError;

  return json(request, { submitted: true, score, correct, total, passed: score >= 60 });
}

async function getAllSubmissions(
  service: ReturnType<typeof createClient>,
  table: "hse_submissions" | "hse_scenario_submissions",
) {
  const pageSize = 1000;
  const rows = [];
  for (let offset = 0;; offset += pageSize) {
    const { data, error } = await service
      .from(table)
      .select("id,submitted_at,candidate_name,student_id,department,email,score,correct,total,unanswered,passed")
      .order("id", { ascending: true })
      .range(offset, offset + pageSize - 1);
    if (error) throw error;
    rows.push(...(data ?? []));
    if (!data || data.length < pageSize) return rows;
  }
}

function hasFourDistinctOptions(value: unknown): value is string[] {
  return Array.isArray(value) &&
    value.length === 4 &&
    value.every((option) => typeof option === "string" && option.trim().length > 0) &&
    new Set(value.map((option) => option.trim().toLowerCase())).size === 4;
}

function isValidCandidate(value: unknown): value is {
  name: string;
  studentId: string;
  department?: string;
  email?: string;
} {
  if (!isRecord(value)) return false;
  return typeof value.name === "string" &&
    value.name.trim().length > 0 &&
    value.name.length <= 100 &&
    typeof value.studentId === "string" &&
    value.studentId.trim().length > 0 &&
    value.studentId.length <= 100 &&
    (value.department === undefined || typeof value.department === "string") &&
    (typeof value.department !== "string" || value.department.length <= 100) &&
    (value.email === undefined || typeof value.email === "string") &&
    (typeof value.email !== "string" || (
      value.email.length <= 150 &&
      (value.email.length === 0 || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.email))
    ));
}



async function requireSiteIdentity(
  request: Request,
  projectUrl: string,
  anonKey: string,
  service: ReturnType<typeof createClient>,
): Promise<{
  userId: string;
  role: "employee" | "admin";
  employeeId?: string;
  fullName?: string;
} | null> {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;

  const authClient = createClient(projectUrl, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data, error } = await authClient.auth.getUser(match[1]);
  if (error || !data.user) return null;

  const { data: admin, error: adminError } = await service
    .from("hse_admins")
    .select("user_id")
    .eq("user_id", data.user.id)
    .maybeSingle();
  if (adminError) throw adminError;
  if (admin) return { userId: data.user.id, role: "admin" };

  const { data: employee, error: employeeError } = await service
    .from("hse_employee_allowlist")
    .select("employee_id,status,password_reset_required")
    .eq("auth_user_id", data.user.id)
    .maybeSingle();
  if (employeeError) throw employeeError;
  if (!employee || employee.status !== "active" || employee.password_reset_required === true) return null;

  const { data: profile, error: profileError } = await service
    .from("hse_employee_profiles")
    .select("full_name,employee_id")
    .eq("user_id", data.user.id)
    .maybeSingle();
  if (profileError) throw profileError;
  if (!profile || profile.employee_id !== employee.employee_id) return null;

  return {
    userId: data.user.id,
    role: "employee",
    employeeId: employee.employee_id,
    fullName: profile.full_name,
  };
}

async function requireAdministrator(
  request: Request,
  projectUrl: string,
  anonKey: string,
  service: ReturnType<typeof createClient>,
) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;

  const authClient = createClient(projectUrl, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data, error } = await authClient.auth.getUser(match[1]);
  if (error || !data.user) return null;

  const { data: admin, error: adminError } = await service
    .from("hse_admins")
    .select("user_id")
    .eq("user_id", data.user.id)
    .maybeSingle();
  if (adminError || !admin) return null;
  return data.user.id;
}

type ExamId = "general" | "scenario" | "standard";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getExamId(value: unknown): ExamId | null {
  return value === "general" || value === "scenario" || value === "standard" ? value : null;
}

function getExamTables(examId: "general" | "scenario") {
  if (examId === "general") {
    return {
      questions: "hse_exam_questions",
      answerKeys: "hse_exam_answer_keys",
      submissions: "hse_submissions",
    } as const;
  }
  return {
    questions: "hse_scenario_questions",
    answerKeys: "hse_scenario_answer_keys",
    submissions: "hse_scenario_submissions",
  } as const;
}

function validateQuestionBank(value: unknown) {
  if (!Array.isArray(value) || value.length !== 100) return null;
  const items: unknown[] = value;
  const questions: {
    section: string;
    question: string;
    options: string[];
    answer: number;
  }[] = [];

  for (const item of items) {
    if (!isRecord(item) || !Array.isArray(item.options)) return null;
    const options: unknown[] = item.options;
    const textOptions = options.filter((option): option is string => typeof option === "string");
    if (
      typeof item.question !== "string" ||
      !item.question.trim() ||
      item.question.length > 1000 ||
      typeof item.section !== "string" ||
      item.section.length > 150 ||
      textOptions.length !== 4 ||
      textOptions.some((option) => !option.trim() || option.length > 1000) ||
      new Set(textOptions.map((option) => option.trim().toLowerCase())).size !== 4 ||
      !Number.isInteger(item.answer) ||
      Number(item.answer) < 0 ||
      Number(item.answer) >= 4
    ) return null;

    questions.push({
      section: item.section.trim() || "General",
      question: item.question.trim(),
      options: textOptions.map((option) => option.trim()),
      answer: Number(item.answer),
    });
  }
  return questions;
}
