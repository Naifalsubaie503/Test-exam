import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const projectUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!projectUrl || !anonKey || !serviceRoleKey) {
    return json({ error: "Server is not configured." }, 500);
  }

  const service = createClient(projectUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  try {
    if (request.method === "GET") {
      const url = new URL(request.url);
      if (url.searchParams.get("action") !== "questions") {
        return json({ error: "Unknown action." }, 400);
      }

      const examId = getExamId(url.searchParams.get("examId"));
      if (!examId) return json({ error: "Unknown examination." }, 400);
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
        return json({ error: "The examination question bank is incomplete or invalid." }, 503);
      }
      return json({ examId, questions });
    }

    if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Request body must be valid JSON." }, 400);
    }
    if (!isRecord(body) || typeof body.action !== "string") {
      return json({ error: "Invalid request." }, 400);
    }

    if (body.action === "submit") {
      const examId = getExamId(body.examId);
      if (!examId) return json({ error: "Unknown examination." }, 400);
      return await submitExam(service, body, examId);
    }

    if (body.action === "admin_results" || body.action === "publish_questions") {
      const userId = await requireAdministrator(request, projectUrl, anonKey, service);
      if (!userId) return json({ error: "Administrator access required." }, 403);

      if (body.action === "admin_results") {
        const [general, scenario] = await Promise.all([
          getAllSubmissions(service, "hse_submissions"),
          getAllSubmissions(service, "hse_scenario_submissions"),
        ]);
        const submissions = [
          ...(general ?? []).map((row) => ({ ...row, exam_id: "general" })),
          ...(scenario ?? []).map((row) => ({ ...row, exam_id: "scenario" })),
        ].sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at));
        return json({ submissions });
      }

      const examId = getExamId(body.examId);
      if (!examId) return json({ error: "Unknown examination." }, 400);
      const questions = validateQuestionBank(body.questions);
      if (!questions) return json({ error: "Invalid question bank." }, 400);

      const { data: published, error } = await service.rpc(
        "publish_hse_question_bank",
        { p_exam_id: examId, p_questions: questions },
      );
      if (error?.code === "55000") {
        return json({ error: "This exam already has questions; the existing bank was not changed." }, 409);
      }
      if (error) throw error;
      return json({ examId, published });
    }

    return json({ error: "Unknown action." }, 400);
  } catch (error) {
    console.error("HSE exam function error:", error);
    return json({ error: "The request could not be completed." }, 500);
  }
});

async function submitExam(
  service: ReturnType<typeof createClient>,
  body: Record<string, unknown>,
  examId: ExamId,
) {
  const candidate = body.candidate;
  const answers = body.answers;
  if (!isValidCandidate(candidate) || !Array.isArray(answers)) {
    return json({ error: "Candidate details or answers are invalid." }, 400);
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
    return json({ error: "The submitted attempt does not match the current examination." }, 400);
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
      return json({ error: `Invalid answer at position ${index + 1}.` }, 400);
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

  return json({ submitted: true, score, correct, total, passed: score >= 60 });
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

type ExamId = "general" | "scenario";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getExamId(value: unknown): ExamId | null {
  return value === "general" || value === "scenario" ? value : null;
}

function getExamTables(examId: ExamId) {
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
