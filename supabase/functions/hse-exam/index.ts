import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

function corsHeaders(request: Request) {
  const origin = request.headers.get("Origin");
  const allowed = (Deno.env.get("HSE_ALLOWED_ORIGINS") || "https://naifalsubaie503.github.io")
    .split(",").map((value) => value.trim()).filter(Boolean);
  const headers: Record<string, string> = {
    "Access-Control-Allow-Headers": "authorization, apikey, content-type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
  };
  const approvedVercelOrigin = origin !== null && /^https:\/\/safety-officer-guide(?:-[a-z0-9-]+-safety-officer-guide)?\.vercel\.app$/i.test(origin);
  if (origin && (allowed.includes(origin) || approvedVercelOrigin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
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
      const action = url.searchParams.get("action");
      if (!["questions", "resume", "history", "bookmarks", "wrong_attempt"].includes(action || "")) {
        return json(request, { error: "Unknown action." }, 400);
      }

      const siteIdentity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!siteIdentity) return json(request, { error: "Employee sign-in is required to access examinations." }, 401);

      const examId = getExamId(url.searchParams.get("examId"));
      if (action !== "history" && !examId) return json(request, { error: "Unknown examination." }, 400);

      if (action === "history") {
        const [general, scenario, standard] = await Promise.all([
          service.from("hse_submissions").select("id,submitted_at,score,correct,total,passed,section_summary").eq("user_id", siteIdentity.userId).order("submitted_at", { ascending: false }).limit(50),
          service.from("hse_scenario_submissions").select("id,submitted_at,score,correct,total,passed,section_summary").eq("user_id", siteIdentity.userId).order("submitted_at", { ascending: false }).limit(50),
          service.from("hse_standard_submissions").select("id,submitted_at,score,correct,total,passed,section_summary").eq("user_id", siteIdentity.userId).order("submitted_at", { ascending: false }).limit(50),
        ]);
        if (general.error) throw general.error;
        if (scenario.error) throw scenario.error;
        if (standard.error) throw standard.error;
        const history = [
          ...(general.data ?? []).map((row) => ({ ...row, exam_id: "general" })),
          ...(scenario.data ?? []).map((row) => ({ ...row, exam_id: "scenario" })),
          ...(standard.data ?? []).map((row) => ({ ...row, exam_id: "standard" })),
        ].sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at)).slice(0, 100);
        return json(request, { history });
      }

      if (action === "bookmarks") {
        const { data: rows, error } = await service.from("hse_exam_bookmarks")
          .select("question_position,created_at")
          .eq("user_id", siteIdentity.userId)
          .eq("exam_id", examId)
          .order("created_at", { ascending: false });
        if (error) throw error;
        return json(request, { examId, bookmarks: rows ?? [] });
      }

      const attemptId = url.searchParams.get("attemptId") || "";
      let savedAttempt: Record<string, unknown> | null = null;
      let selected: Record<string, unknown>[] = [];
      let optionOrders: number[][] = [];

      if (action === "resume") {
        if (!isUuid(attemptId)) return json(request, { error: "The saved examination attempt is invalid." }, 400);
        const { data: attempt, error: attemptError } = await service
          .from("hse_exam_attempts")
          .select("id,user_id,exam_id,question_positions,option_orders,saved_answers,current_index,submitted_at")
          .eq("id", attemptId)
          .eq("user_id", siteIdentity.userId)
          .eq("exam_id", examId)
          .maybeSingle();
        if (attemptError) throw attemptError;
        if (!attempt || attempt.submitted_at) return json(request, { error: "No resumable examination attempt was found." }, 404);
        savedAttempt = attempt;
        const positions = Array.isArray(attempt.question_positions) ? attempt.question_positions : [];
        optionOrders = Array.isArray(attempt.option_orders) ? attempt.option_orders as number[][] : [];
        if (positions.length !== 25 || optionOrders.length !== 25) {
          return json(request, { error: "The saved examination attempt is incomplete." }, 409);
        }
        const bank = getExamTables(examId);
        const fields = examId === "standard"
          ? "position,section,question,options,difficulty,arabic_explanation,option_explanations,source_references,visual_url,is_critical"
          : "position,section,question,options,explanation,option_explanations,reference_links,visual_url,is_critical";
        const { data, error } = await service.from(bank.questions).select(fields).in("position", positions);
        if (error) throw error;
        const byPosition = new Map((data ?? []).map((item) => [item.position, item]));
        selected = positions.map((position) => byPosition.get(position)).filter(Boolean) as Record<string, unknown>[];
        if (selected.length !== 25) return json(request, { error: "Some saved questions are no longer available." }, 409);
      } else if (action === "wrong_attempt") {
        const bank = getExamTables(examId);
        const { data: previous, error: previousError } = await service.from(bank.submissions)
          .select("question_review,submitted_at")
          .eq("user_id", siteIdentity.userId)
          .order("submitted_at", { ascending: false })
          .limit(20);
        if (previousError) throw previousError;

        const wrongPositions: number[] = [];
        const wrongSet = new Set<number>();
        for (const submission of previous ?? []) {
          const review = Array.isArray(submission.question_review) ? submission.question_review : [];
          for (const item of review) {
            if (item && item.isCorrect === false &&
                Number.isInteger(item.sourcePosition) &&
                item.sourcePosition >= 1 && item.sourcePosition <= 100 &&
                !wrongSet.has(item.sourcePosition)) {
              wrongSet.add(item.sourcePosition);
              wrongPositions.push(item.sourcePosition);
            }
          }
        }

        const fields = examId === "standard"
          ? "position,section,question,options,difficulty,arabic_explanation,option_explanations,source_references,visual_url,is_critical"
          : "position,section,question,options,explanation,option_explanations,reference_links,visual_url,is_critical";
        const { data: allQuestions, error: bankError } = await service.from(bank.questions)
          .select(fields).order("position", { ascending: true });
        if (bankError) throw bankError;
        if (!allQuestions || allQuestions.length !== 100) {
          return json(request, { error: "The examination question bank is incomplete." }, 503);
        }
        const byPosition = new Map(allQuestions.map((item) => [item.position, item]));
        const preferred = wrongPositions.map((position) => byPosition.get(position)).filter(Boolean);
        const selected = secureRandomSample(preferred, Math.min(25, preferred.length));
        if (selected.length < 25) {
          const used = new Set(selected.map((item) => item.position));
          const remaining = allQuestions.filter((item) => !used.has(item.position));
          selected.push(...secureRandomSample(remaining, 25 - selected.length));
        }
        const randomSelection = secureRandomSample(selected, 25);
        const optionOrders = randomSelection.map(() => secureRandomSample([0, 1, 2, 3], 4));
        const { data: attempt, error: attemptError } = await service.from("hse_exam_attempts")
          .insert({
            user_id: siteIdentity.userId,
            exam_id: examId,
            question_positions: randomSelection.map((item) => item.position),
            option_orders: optionOrders,
          })
          .select("id")
          .single();
        if (attemptError) throw attemptError;
        const questionsForClient = randomSelection.map((item, index) => ({
          position: index + 1,
          sourcePosition: item.position,
          section: item.section,
          question: item.question,
          options: optionOrders[index].map((originalIndex) => item.options[originalIndex]),
          ...(typeof item.difficulty === "string" ? { difficulty: item.difficulty } : {}),
          ...(typeof item.visual_url === "string" ? { visualUrl: item.visual_url } : {}),
          ...(item.is_critical === true ? { isCritical: true } : {}),
          ...(Array.isArray(item.option_explanations) ? { optionExplanations: item.option_explanations } : {}),
          ...(typeof item.explanation === "string" ? { explanation: item.explanation } : {}),
          ...(Array.isArray(item.reference_links) ? { references: item.reference_links } : {}),
          ...(Array.isArray(item.source_references) ? { references: item.source_references } : {}),
        }));
        return json(request, { examId, attemptId: attempt.id, questions: questionsForClient, answers: new Array(25).fill(null), currentIndex: 0, wrongAnswersMode: true });
      } else {
        const rate = await consumeRateLimit(service, request, serviceRoleKey, "questions", 20, 900, 1800);
        if (!rate.allowed) {
          await recordSecurityEvent(service, request, serviceRoleKey, "rate_limited", examId, 429, { scope: "questions" });
          return json(request, { error: "Too many requests. Please wait before refreshing the examination." }, 429);
        }

        const bank = getExamTables(examId);
        const fields = examId === "standard"
          ? "position,section,question,options,difficulty,arabic_explanation,option_explanations,source_references,visual_url,is_critical"
          : "position,section,question,options,explanation,option_explanations,reference_links,visual_url,is_critical";
        const { data, error } = await service.from(bank.questions).select(fields).order("position", { ascending: true });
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

        selected = secureRandomSample(questions, 25) as unknown as Record<string, unknown>[];
        optionOrders = selected.map(() => secureRandomSample([0, 1, 2, 3], 4));
        const { data: attempt, error: attemptError } = await service
          .from("hse_exam_attempts")
          .insert({
            user_id: siteIdentity.userId,
            exam_id: examId,
            question_positions: selected.map((item) => item.position),
            option_orders: optionOrders,
          })
          .select("id")
          .single();
        if (attemptError) throw attemptError;
        savedAttempt = { id: attempt.id, saved_answers: null, current_index: 0 };
      }

      const questionsForClient = selected.map((item, index) => {
        const rawOptions = item.options as string[];
        const order = optionOrders[index];
        return {
          position: index + 1,
          sourcePosition: item.position,
          section: item.section,
          question: item.question,
          options: order.map((originalIndex) => rawOptions[originalIndex]),
          ...(typeof item.difficulty === "string" ? { difficulty: item.difficulty } : {}),
          ...(typeof item.arabic_explanation === "string" ? { explanation: item.arabic_explanation } : {}),
          ...(Array.isArray(item.source_references) ? { references: item.source_references } : {}),
          ...(typeof item.visual_url === "string" ? { visualUrl: item.visual_url } : {}),
          ...(item.is_critical === true ? { isCritical: true } : {}),
          ...(Array.isArray(item.option_explanations) ? { optionExplanations: item.option_explanations } : {}),
        };
      });
      return json(request, {
        examId,
        attemptId: savedAttempt.id,
        questions: questionsForClient,
        answers: Array.isArray(savedAttempt.saved_answers) ? savedAttempt.saved_answers : new Array(25).fill(null),
        currentIndex: Number(savedAttempt.current_index || 0),
        resumed: action === "resume",
      });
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

    if (body.action === "save_progress" || body.action === "toggle_bookmark") {
      const siteIdentity = await requireSiteIdentity(request, projectUrl, anonKey, service);
      if (!siteIdentity) return json(request, { error: "Employee sign-in is required." }, 401);
      const examId = getExamId(body.examId);
      if (!examId) return json(request, { error: "Unknown examination." }, 400);

      if (body.action === "toggle_bookmark") {
        const position = Number(body.questionPosition);
        if (!Number.isInteger(position) || position < 1 || position > 100 || typeof body.bookmarked !== "boolean") {
          return json(request, { error: "Invalid bookmark request." }, 400);
        }
        if (body.bookmarked) {
          const { error } = await service.from("hse_exam_bookmarks").upsert({
            user_id: siteIdentity.userId,
            exam_id: examId,
            question_position: position,
          }, { onConflict: "user_id,exam_id,question_position", ignoreDuplicates: true });
          if (error) throw error;
        } else {
          const { error } = await service.from("hse_exam_bookmarks")
            .delete()
            .eq("user_id", siteIdentity.userId)
            .eq("exam_id", examId)
            .eq("question_position", position);
          if (error) throw error;
        }
        return json(request, { saved: true, bookmarked: body.bookmarked });
      }

      const attemptId = typeof body.attemptId === "string" ? body.attemptId : "";
      const answers = body.answers;
      const currentIndex = Number(body.currentIndex);
      if (!isUuid(attemptId) || !Array.isArray(answers) || answers.length !== 25 ||
          !Number.isInteger(currentIndex) || currentIndex < 0 || currentIndex > 24 ||
          answers.some((value) => value !== null && (!Number.isInteger(value) || Number(value) < 0 || Number(value) > 3))) {
        return json(request, { error: "Invalid examination progress." }, 400);
      }
      const { data: saved, error } = await service.from("hse_exam_attempts")
        .update({
          saved_answers: answers,
          current_index: currentIndex,
          last_saved_at: new Date().toISOString(),
        })
        .eq("id", attemptId)
        .eq("user_id", siteIdentity.userId)
        .eq("exam_id", examId)
        .is("submitted_at", null)
        .select("id")
        .maybeSingle();
      if (error) throw error;
      if (!saved) return json(request, { error: "The examination attempt is no longer active." }, 409);
      return json(request, { saved: true });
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

      const submissionBody = siteIdentity.role === "employee"
        ? {
            ...body,
            candidate: {
              ...(isRecord(body.candidate) ? body.candidate : {}),
              name: siteIdentity.fullName,
              studentId: siteIdentity.employeeId,
            },
          }
        : body;
      const result = await submitExam(request, service, submissionBody, examId, siteIdentity);
      if (result.status === 200) {
        await recordSecurityEvent(service, request, serviceRoleKey, "submission_saved", examId, 200, {});
      }
      return result;
    }

    if (body.action === "admin_results" || body.action === "admin_security_events" || body.action === "publish_questions") {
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
        const [general, scenario, standard] = await Promise.all([
          getAllSubmissions(service, "hse_submissions"),
          getAllSubmissions(service, "hse_scenario_submissions"),
          getAllSubmissions(service, "hse_standard_submissions"),
        ]);
        const submissions = [
          ...(general ?? []).map((row) => ({ ...row, exam_id: "general" })),
          ...(scenario ?? []).map((row) => ({ ...row, exam_id: "scenario" })),
          ...(standard ?? []).map((row) => ({ ...row, exam_id: "standard" })),
        ].sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at));
        return json(request, { submissions });
      }

      const examId = getExamId(body.examId);
      if (!examId) return json(request, { error: "Unknown examination." }, 400);
      const questions = validateQuestionBank(body.questions);
      if (!questions) return json(request, { error: "Invalid question bank." }, 400);

      const { data: published, error } = examId === "standard"
        ? await service.rpc("publish_hse_standard_question_bank", { p_questions: questions })
        : await service.rpc("publish_hse_question_bank", { p_exam_id: examId, p_questions: questions });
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

  const allowedHostnames = (Deno.env.get("HSE_TURNSTILE_HOSTNAMES") || "naifalsubaie503.github.io")
    .split(",")
    .map(value => value.trim().toLowerCase())
    .filter(Boolean);
  const hostname = typeof result.hostname === "string" ? result.hostname.toLowerCase() : "";
  const approvedVercelHost = hostname === "safety-officer-guide.vercel.app" ||
    /^safety-officer-guide-[a-z0-9-]+-safety-officer-guide\.vercel\.app$/.test(hostname);
  const valid = result.success === true &&
    result.action === "hse_exam_submit" &&
    (allowedHostnames.includes(hostname) || approvedVercelHost);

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

function secureRandomSample<T>(items: T[], count: number): T[] {
  const shuffled = [...items];
  for (let index = shuffled.length - 1; index > 0; index--) {
    const limit = Math.floor(0x100000000 / (index + 1)) * (index + 1);
    let value = 0;
    do {
      const random = crypto.getRandomValues(new Uint32Array(1));
      value = random[0];
    } while (value >= limit);
    const target = value % (index + 1);
    [shuffled[index], shuffled[target]] = [shuffled[target], shuffled[index]];
  }
  return shuffled.slice(0, count);
}

async function submitExam(
  request: Request,
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  examId: ExamId,
  siteIdentity: { userId: string },
) {
  const candidate = body.candidate;
  const answers = body.answers;
  const attemptId = typeof body.attemptId === "string" ? body.attemptId : "";
  if (!isValidCandidate(candidate) || !Array.isArray(answers) || !isUuid(attemptId)) {
    return json(request, { error: "Candidate details, answers or attempt ID are invalid." }, 400);
  }

  const { data: attempt, error: attemptError } = await service
    .from("hse_exam_attempts")
    .select("id,user_id,exam_id,question_positions,option_orders,expires_at,submitted_at")
    .eq("id", attemptId)
    .eq("user_id", siteIdentity.userId)
    .eq("exam_id", examId)
    .maybeSingle();
  if (attemptError) throw attemptError;
  if (!attempt) return json(request, { error: "The examination attempt was not found." }, 404);
  if (attempt.submitted_at) return json(request, { error: "This examination attempt has already been submitted." }, 409);
  if (attempt.expires_at && Date.parse(attempt.expires_at) <= Date.now()) {
    return json(request, { error: "This examination attempt has expired. Start a new attempt." }, 410);
  }

  const positions: unknown = attempt.question_positions;
  const optionOrders: unknown = attempt.option_orders;
  if (!Array.isArray(positions) || positions.length !== 25 ||
      new Set(positions).size !== 25 ||
      positions.some((value) => !Number.isInteger(value) || Number(value) < 1 || Number(value) > 100) ||
      !Array.isArray(optionOrders) || optionOrders.length !== 25 ||
      !optionOrders.every((order) => Array.isArray(order) && order.length === 4 &&
        new Set(order).size === 4 && order.every((value) => Number.isInteger(value) && value >= 0 && value <= 3)) ||
      answers.length !== 25) {
    return json(request, { error: "The submitted attempt does not match this 25-question examination." }, 400);
  }

  const bank = getExamTables(examId);
  const questionFields = examId === "standard"
    ? "position,section,question,options,difficulty,arabic_explanation,option_explanations,source_references,visual_url,is_critical"
    : "position,section,question,options,explanation,option_explanations,reference_links,visual_url,is_critical";
  const [
    { data: keys, error: keysError },
    { data: questionRows, error: questionsError },
  ] = await Promise.all([
    service.from(bank.answerKeys).select("position,answer").in("position", positions),
    service.from(bank.questions).select(questionFields).in("position", positions),
  ]);
  if (keysError) throw keysError;
  if (questionsError) throw questionsError;
  if (!keys || keys.length !== 25 ||
      keys.some((key) => !Number.isInteger(key.answer) || key.answer < 0 || key.answer > 3) ||
      !questionRows || questionRows.length !== 25 ||
      questionRows.some((question) => !hasFourDistinctOptions(question.options))) {
    return json(request, { error: "The examination bank or private answer key is incomplete." }, 503);
  }

  const answerMap = new Map(keys.map((key) => [key.position, key.answer]));
  const questionMap = new Map(questionRows.map((question) => [question.position, question]));
  let correct = 0;
  let unanswered = 0;
  const normalizedAnswers: (number | null)[] = [];
  const questionReview: Record<string, unknown>[] = [];
  const sections = new Map<string, { total: number; correct: number }>();

  for (let index = 0; index < answers.length; index++) {
    const selectedIndex: unknown = answers[index];
    if (selectedIndex !== null &&
        (!Number.isInteger(selectedIndex) || Number(selectedIndex) < 0 || Number(selectedIndex) > 3)) {
      return json(request, { error: `Invalid answer at position ${index + 1}.` }, 400);
    }

    const sourcePosition = Number(positions[index]);
    const order = optionOrders[index] as number[];
    const question = questionMap.get(sourcePosition);
    const correctOriginalIndex = answerMap.get(sourcePosition);
    if (!question || correctOriginalIndex === undefined) {
      return json(request, { error: "A question or its answer key is missing from this attempt." }, 503);
    }

    const options = question.options as string[];
    const correctIndex = order.indexOf(correctOriginalIndex);
    const selectedValue = selectedIndex === null ? null : Number(selectedIndex);
    const isCorrect = selectedValue !== null && order[selectedValue] === correctOriginalIndex;
    if (selectedValue === null) {
      unanswered++;
    } else if (isCorrect) {
      correct++;
    }
    normalizedAnswers.push(selectedValue);

    const section = typeof question.section === "string" && question.section.trim()
      ? question.section.trim()
      : "General";
    const sectionStats = sections.get(section) || { total: 0, correct: 0 };
    sectionStats.total++;
    if (isCorrect) sectionStats.correct++;
    sections.set(section, sectionStats);

    const references = examId === "standard"
      ? question.source_references
      : question.reference_links;
    const explanation = examId === "standard"
      ? question.arabic_explanation
      : question.explanation;
    const optionExplanations = question.option_explanations;
    questionReview.push({
      position: index + 1,
      sourcePosition,
      section,
      question: question.question,
      options: order.map((originalIndex) => options[originalIndex]),
      selectedIndex: selectedValue,
      correctIndex,
      selectedAnswer: selectedValue === null ? null : options[order[selectedValue]],
      correctAnswer: options[correctOriginalIndex],
      isCorrect,
      explanation: typeof explanation === "string" ? explanation : "",
      optionExplanations: Array.isArray(optionExplanations) ? optionExplanations : [],
      references: Array.isArray(references) ? references : [],
      visualUrl: typeof question.visual_url === "string" ? question.visual_url : "",
      isCritical: question.is_critical === true,
    });
  }

  const total = 25;
  const score = Math.round((correct / total) * 100);
  const sectionSummary = Array.from(sections.entries()).map(([section, stats]) => ({
    section,
    total: stats.total,
    correct: stats.correct,
    score: Math.round((stats.correct / stats.total) * 100),
  }));

  const { error: saveError } = await service.from(bank.submissions).insert({
    user_id: siteIdentity.userId,
    attempt_id: attemptId,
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
    question_review: questionReview,
    section_summary: sectionSummary,
  });
  if (saveError?.code === "23505") {
    return json(request, { error: "This examination attempt has already been submitted." }, 409);
  }
  if (saveError) throw saveError;

  const { error: updateError } = await service
    .from("hse_exam_attempts")
    .update({ submitted_at: new Date().toISOString() })
    .eq("id", attemptId)
    .eq("user_id", siteIdentity.userId)
    .eq("exam_id", examId)
    .is("submitted_at", null);
  if (updateError) throw updateError;

  return json(request, {
    submitted: true,
    score,
    correct,
    total,
    passed: score >= 60,
    unanswered,
    review: questionReview,
    sectionSummary,
  });
}

async function getAllSubmissions(
  service: ReturnType<typeof createClient>,
  table: "hse_submissions" | "hse_scenario_submissions" | "hse_standard_submissions",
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

function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getExamId(value: unknown): ExamId | null {
  return value === "general" || value === "scenario" || value === "standard" ? value : null;
}

function getExamTables(examId: ExamId) {
  if (examId === "general") {
    return {
      questions: "hse_exam_questions",
      answerKeys: "hse_exam_answer_keys",
      submissions: "hse_submissions",
    } as const;
  }
  if (examId === "scenario") {
    return {
      questions: "hse_scenario_questions",
      answerKeys: "hse_scenario_answer_keys",
      submissions: "hse_scenario_submissions",
    } as const;
  }
  return {
    questions: "hse_standard_questions",
    answerKeys: "hse_standard_answer_keys",
    submissions: "hse_standard_submissions",
  } as const;
}

function validateQuestionBank(value: unknown) {
  if (!Array.isArray(value) || value.length !== 100) return null;
  const items: unknown[] = value;
  const questions: {
    id?: string;
    section: string;
    difficulty?: string;
    question: string;
    options: string[];
    answer: number;
    arabicExplanation?: string;
    references?: unknown[];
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
      ...(typeof item.id === "string" ? { id: item.id } : {}),
      section: item.section.trim() || "General",
      ...(typeof item.difficulty === "string" ? { difficulty: item.difficulty } : {}),
      question: item.question.trim(),
      options: textOptions.map((option) => option.trim()),
      answer: Number(item.answer),
      ...(typeof item.arabicExplanation === "string" ? { arabicExplanation: item.arabicExplanation } : {}),
      ...(Array.isArray(item.references) ? { references: item.references } : {}),
    });
  }
  return questions;
}
