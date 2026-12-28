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
    if (request.method === "GET" && new URL(request.url).searchParams.get("action") === "questions") {
      const { data, error } = await service
        .from("hse_exam_questions")
        .select("position, section, question, options")
        .order("position", { ascending: true });
      if (error) throw error;
      return json({ questions: data ?? [] });
    }

    if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
    const body = await request.json();

    if (body.action === "submit") {
      return await submitExam(service, body);
    }

    if (body.action === "admin_results" || body.action === "publish_questions") {
      const userId = await requireAdministrator(request, projectUrl, anonKey, service);
      if (!userId) return json({ error: "Administrator access required." }, 403);

      if (body.action === "admin_results") {
        const { data, error } = await service
          .from("hse_submissions")
          .select("*")
          .order("submitted_at", { ascending: false });
        if (error) throw error;
        return json({ submissions: data ?? [] });
      }

      const questions = validateQuestionBank(body.questions);
      if (!questions) return json({ error: "Invalid question bank." }, 400);
      const { error: keysDeleteError } = await service.from("hse_exam_answer_keys").delete().gte("position", 0);
      if (keysDeleteError) throw keysDeleteError;
      const { error: questionsDeleteError } = await service.from("hse_exam_questions").delete().gte("position", 0);
      if (questionsDeleteError) throw questionsDeleteError;

      const publicRows = questions.map((item, index) => ({
        position: index + 1,
        section: item.section,
        question: item.question,
        options: item.options,
      }));
      const keyRows = questions.map((item, index) => ({
        position: index + 1,
        answer: item.answer,
      }));
      const { error: publishError } = await service.from("hse_exam_questions").insert(publicRows);
      if (publishError) throw publishError;
      const { error: keysError } = await service.from("hse_exam_answer_keys").insert(keyRows);
      if (keysError) throw keysError;
      return json({ published: questions.length });
    }

    return json({ error: "Unknown action." }, 400);
  } catch (error) {
    console.error("HSE exam function error:", error);
    return json({ error: "The request could not be completed." }, 500);
  }
});

async function submitExam(service: ReturnType<typeof createClient>, body: Record<string, unknown>) {
  const candidate = body.candidate as Record<string, unknown> | undefined;
  const answers = body.answers;
  if (
    !candidate ||
    typeof candidate.name !== "string" ||
    !candidate.name.trim() ||
    candidate.name.length > 100 ||
    typeof candidate.studentId !== "string" ||
    !candidate.studentId.trim() ||
    candidate.studentId.length > 100 ||
    !Array.isArray(answers)
  ) {
    return json({ error: "Candidate details or answers are invalid." }, 400);
  }

  const { data: keys, error: keysError } = await service
    .from("hse_exam_answer_keys")
    .select("position, answer")
    .order("position", { ascending: true });
  if (keysError) throw keysError;
  if (!keys?.length || answers.length !== keys.length) {
    return json({ error: "The submitted attempt does not match the current examination." }, 400);
  }

  let correct = 0;
  let unanswered = 0;
  const normalizedAnswers = answers.map((value: unknown, index: number) => {
    if (value === null) {
      unanswered++;
      return null;
    }
    if (!Number.isInteger(value) || Number(value) < 0 || Number(value) > 3) {
      throw new Error(`Invalid answer at position ${index + 1}.`);
    }
    if (Number(value) === keys[index].answer) correct++;
    return Number(value);
  });
  const total = keys.length;
  const score = Math.round((correct / total) * 100);
  const { error: saveError } = await service.from("hse_submissions").insert({
    candidate_name: candidate.name.trim(),
    student_id: candidate.studentId.trim(),
    department: typeof candidate.department === "string" ? candidate.department.slice(0, 100) : "",
    email: typeof candidate.email === "string" ? candidate.email.slice(0, 150) : "",
    score,
    correct,
    total,
    unanswered,
    passed: score >= 60,
    answers: normalizedAnswers,
  });
  if (saveError) throw saveError;

  // Return receipt only; the result and answer key are visible to admins only.
  return json({ submitted: true });
}

async function requireAdministrator(
  request: Request,
  projectUrl: string,
  anonKey: string,
  service: ReturnType<typeof createClient>,
) {
  const authorization = request.headers.get("Authorization") || "";
  const token = authorization.replace(/^Bearer\s+/i, "");
  if (!token || token === authorization) return null;

  const authClient = createClient(projectUrl, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data, error } = await authClient.auth.getUser(token);
  if (error || !data.user) return null;

  const { data: admin, error: adminError } = await service
    .from("hse_admins")
    .select("user_id")
    .eq("user_id", data.user.id)
    .maybeSingle();
  if (adminError || !admin) return null;
  return data.user.id;
}

function validateQuestionBank(value: unknown) {
  if (!Array.isArray(value) || value.length === 0 || value.length > 500) return null;
  const valid = value.every((item) =>
    item &&
    typeof item.question === "string" &&
    item.question.trim().length > 0 &&
    item.question.length <= 1000 &&
    typeof item.section === "string" &&
    Array.isArray(item.options) &&
    item.options.length === 4 &&
    new Set(item.options.map((option: string) => option.trim().toLowerCase())).size === 4 &&
    item.options.every((option: unknown) => typeof option === "string" && option.length <= 1000) &&
    Number.isInteger(item.answer) &&
    item.answer >= 0 &&
    item.answer < 4
  );
  if (!valid) return null;
  return value.map((item) => ({
    section: item.section.trim().slice(0, 150) || "General",
    question: item.question.trim(),
    options: item.options.map((option: string) => option.trim()),
    answer: item.answer,
  }));
}
