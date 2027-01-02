import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const MAX_BODY_BYTES = 40 * 1024;
const AUTH_EMAIL_DOMAIN = "employees.safetyofficerguide.invalid";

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

function json(request: Request, body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(request), "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

Deno.serve(async (request: Request) => {
  const cors = corsHeaders(request);
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: cors });
  }

  // Meta verifies the public webhook URL with this challenge request.
  if (request.method === "GET") {
    const url = new URL(request.url);
    if (url.searchParams.has("hub.mode")) {
      const expectedToken = Deno.env.get("WHATSAPP_WEBHOOK_VERIFY_TOKEN") || "";
      const isValid = url.searchParams.get("hub.mode") === "subscribe" &&
        expectedToken.length >= 20 &&
        url.searchParams.get("hub.verify_token") === expectedToken;
      if (!isValid) return new Response("Forbidden", { status: 403 });
      return new Response(url.searchParams.get("hub.challenge") || "", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
  }

  const projectUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!projectUrl || !anonKey || !serviceRoleKey) {
    return json(request, { error: "Identity service is not configured." }, 503);
  }

  const service = createClient(projectUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  try {
    if (request.method === "GET") {
      const url = new URL(request.url);
      if (url.searchParams.get("action") !== "authorize") {
        return json(request, { error: "Unknown action." }, 400);
      }
      const identity = await getIdentity(request, projectUrl, anonKey, service);
      if (!identity) return json(request, { authorized: false }, 401);
      return json(request, {
        authorized: true,
        role: identity.role,
        employeeId: identity.role === "employee" ? identity.employeeId : null,
        mustChangePassword: identity.role === "employee" && identity.mustChangePassword === true,
      });
    }

    if (request.method !== "POST") return json(request, { error: "Method not allowed." }, 405);

    let body: unknown;
    let rawBody = "";
    try {
      rawBody = await readLimitedBody(request);
      body = JSON.parse(rawBody);
    } catch {
      return json(request, { error: "Request body must be valid JSON." }, 400);
    }

    // Meta webhook callbacks are authenticated with X-Hub-Signature-256.
    if (isRecord(body) && body.object === "whatsapp_business_account") {
      const appSecret = Deno.env.get("WHATSAPP_APP_SECRET") || "";
      const signature = request.headers.get("x-hub-signature-256") || "";
      if (!appSecret || !(await verifyWhatsAppWebhookSignature(rawBody, signature, appSecret))) {
        return json(request, { error: "Invalid WhatsApp webhook signature." }, 401);
      }
      return await processWhatsAppWebhook(request, body, service);
    }

    if (!isRecord(body) || typeof body.action !== "string") {
      return json(request, { error: "Invalid request." }, 400);
    }

    if (body.action === "request_activation") {
      return await requestActivation(request, body, service, serviceRoleKey);
    }

    if (body.action === "register_employee") {
      return await registerEmployee(request, body, service, serviceRoleKey);
    }

    const identity = await getIdentity(request, projectUrl, anonKey, service);
    if (!identity) return json(request, { error: "Sign in is required." }, 401);
    if (
      identity.role === "employee" &&
      identity.mustChangePassword === true &&
      body.action !== "my_profile" &&
      body.action !== "complete_password_change"
    ) {
      return json(request, { error: "Change your temporary password in My Profile before continuing." }, 403);
    }

    if (body.action === "my_profile") {
      const { data: profile, error: profileError } = await service
        .from("hse_employee_profiles")
        .select("user_id,employee_id,full_name,created_at,updated_at")
        .eq("user_id", identity.userId)
        .maybeSingle();
      if (profileError) throw profileError;
      if (!profile) return json(request, { error: "Employee profile was not found." }, 404);
      if (identity.role === "employee" && identity.mustChangePassword) {
        return json(request, { profile, records: [], passwordChangeRequired: true });
      }

      const { data: records, error: recordsError } = await service
        .from("hse_employee_records")
        .select("id,record_type,title,details,location,status,created_at,updated_at")
        .eq("employee_user_id", identity.userId)
        .order("created_at", { ascending: false })
        .limit(200);
      if (recordsError) throw recordsError;
      return json(request, { profile, records: records ?? [] });
    }

    if (body.action === "create_record") {
      if (identity.role !== "employee") {
        return json(request, { error: "Employee account required for this action." }, 403);
      }
      const recordLimit = await consumeEmployeeRecordLimit(service, serviceRoleKey, identity.userId);
      if (!recordLimit) {
        return json(request, { error: "You have reached the hourly report limit. Please try again later." }, 429);
      }
      const recordType = body.recordType;
      const title = cleanText(body.title, 160);
      const details = cleanText(body.details, 12000);
      const location = cleanText(body.location ?? "", 240);
      if (
        (recordType !== "report" && recordType !== "observation") ||
        title.length < 3 || details.length < 5
      ) {
        return json(request, { error: "Enter a valid title, details and record type." }, 400);
      }

      const { data: record, error } = await service
        .from("hse_employee_records")
        .insert({
          employee_user_id: identity.userId,
          record_type: recordType,
          title,
          details,
          location,
          status: "submitted",
        })
        .select("id,record_type,title,details,location,status,created_at,updated_at")
        .single();
      if (error) throw error;

      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        record_id: record.id,
        employee_user_id: identity.userId,
        actor_user_id: identity.userId,
        action: "record_created",
        new_values: {
          record_type: record.record_type,
          title: record.title,
          location: record.location,
          status: record.status,
        },
      });
      if (auditError) throw auditError;
      return json(request, { record });
    }

    if (body.action === "complete_password_change") {
      if (identity.role !== "employee") {
        return json(request, { error: "Employee account required for this action." }, 403);
      }
      const { data: updated, error: updateError } = await service
        .from("hse_employee_allowlist")
        .update({ password_reset_required: false, updated_at: new Date().toISOString() })
        .eq("auth_user_id", identity.userId)
        .eq("status", "active")
        .select("employee_id")
        .maybeSingle();
      if (updateError) throw updateError;
      if (!updated) return json(request, { error: "Employee access is not active." }, 403);
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        employee_user_id: identity.userId,
        actor_user_id: identity.userId,
        action: "password_change_completed",
        new_values: { employee_id: updated.employee_id },
      });
      if (auditError) throw auditError;
      return json(request, { passwordChangeRequired: false });
    }

    if (!identity.isAdmin) {
      return json(request, { error: "Administrator access required." }, 403);
    }

    if (body.action === "admin_list_employees") {
      const [{ data: employees, error: employeesError }, { data: profiles, error: profilesError }] = await Promise.all([
        service.from("hse_employee_allowlist")
          .select("employee_id,status,activated_at,created_at,auth_user_id,password_reset_required,contact_phone")
          .order("employee_id", { ascending: true }),
        service.from("hse_employee_profiles").select("user_id,employee_id,full_name"),
      ]);
      if (employeesError) throw employeesError;
      if (profilesError) throw profilesError;
      const names = new Map<string, string>(
        (profiles ?? []).map((item) => [item.employee_id, item.full_name] as const),
      );
      return json(request, {
        employees: (employees ?? []).map((item) => ({
          employee_id: item.employee_id,
          status: item.status,
          activated_at: item.activated_at,
          full_name: names.get(item.employee_id) ?? "",
          registered: Boolean(item.auth_user_id),
          must_change_password: item.password_reset_required === true,
          user_id: item.auth_user_id ?? null,
          contact_phone: item.contact_phone ?? "",
        })),
      });
    }

    if (body.action === "admin_update_employee_phone") {
      const employeeId = cleanText(body.employeeId, 6);
      const rawPhone = cleanText(body.phone, 24).replace(/[\s()-]/g, "");
      let phone = rawPhone.replace(/^\+/, "");
      if (/^05[0-9]{8}$/.test(phone)) phone = "966" + phone.slice(1);
      if (!/^9665[0-9]{8}$/.test(phone)) {
        return json(request, { error: "Enter a valid Saudi mobile number, for example 05XXXXXXXX or +9665XXXXXXXX." }, 400);
      }
      if (!/^\d{6}$/.test(employeeId)) return json(request, { error: "Invalid employee ID." }, 400);
      const { data: updated, error } = await service
        .from("hse_employee_allowlist")
        .update({ contact_phone: phone, updated_at: new Date().toISOString() })
        .eq("employee_id", employeeId)
        .select("employee_id,contact_phone")
        .maybeSingle();
      if (error) throw error;
      if (!updated) return json(request, { error: "Employee ID not found." }, 404);
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        actor_user_id: identity.userId,
        action: "profile_updated",
        new_values: { employee_id: employeeId, contact_phone_updated: true }
      });
      if (auditError) throw auditError;
      return json(request, { employeeId, contactPhone: updated.contact_phone });
    }

    if (body.action === "admin_issue_activation") {
      const employeeId = cleanText(body.employeeId, 6);
      if (!/^\d{6}$/.test(employeeId)) return json(request, { error: "Invalid employee ID." }, 400);
      const { data: employee, error: findError } = await service
        .from("hse_employee_allowlist")
        .select("employee_id,status,auth_user_id")
        .eq("employee_id", employeeId)
        .maybeSingle();
      if (findError) throw findError;
      if (!employee || employee.status !== "available" || employee.auth_user_id) {
        return json(request, { error: "This employee ID is not available for first-time activation." }, 409);
      }

      const activationCode = createActivationCode();
      const activationHash = await sha256(normalizeActivationCode(activationCode));
      const { data: updated, error: updateError } = await service
        .from("hse_employee_allowlist")
        .update({
          activation_code_hash: activationHash,
          activation_code_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
          updated_at: new Date().toISOString()
        })
        .eq("employee_id", employeeId)
        .eq("status", "available")
        .is("auth_user_id", null)
        .select("employee_id")
        .maybeSingle();
      if (updateError) throw updateError;
      if (!updated) return json(request, { error: "Activation could not be issued. Refresh and try again." }, 409);
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        actor_user_id: identity.userId,
        action: "activation_code_issued",
        new_values: { employee_id: employeeId, expires_at: expiresAt }
      });
      if (auditError) throw auditError;
      return json(request, {
        employeeId,
        activationCode,
        expiresAt,
        message: "Show this code to the employee once. It will not be displayed again."
      });
    }

    if (body.action === "admin_set_employee_status") {
      const employeeId = cleanText(body.employeeId, 6);
      const requestedStatus = body.status;
      if (!/^\d{6}$/.test(employeeId) || !["active", "disabled"].includes(String(requestedStatus))) {
        return json(request, { error: "Invalid employee status request." }, 400);
      }
      const { data: employee, error: findError } = await service
        .from("hse_employee_allowlist")
        .select("employee_id,status,auth_user_id")
        .eq("employee_id", employeeId)
        .maybeSingle();
      if (findError) throw findError;
      if (!employee) return json(request, { error: "Employee ID not found." }, 404);
      const nextStatus = requestedStatus === "disabled"
        ? "disabled"
        : employee.auth_user_id ? "active" : "available";
      const { error: updateError } = await service
        .from("hse_employee_allowlist")
        .update({ status: nextStatus, updated_at: new Date().toISOString() })
        .eq("employee_id", employeeId);
      if (updateError) throw updateError;
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        employee_user_id: employee.auth_user_id,
        actor_user_id: identity.userId,
        action: requestedStatus === "disabled" ? "employee_disabled" : "employee_enabled",
        old_values: { status: employee.status },
        new_values: { status: nextStatus, employee_id: employeeId },
      });
      if (auditError) throw auditError;
      return json(request, { employeeId, status: nextStatus });
    }

    if (body.action === "admin_reset_password") {
      const employeeId = cleanText(body.employeeId, 6);
      if (!/^\d{6}$/.test(employeeId)) return json(request, { error: "Invalid employee ID." }, 400);
      const { data: employee, error: employeeError } = await service
        .from("hse_employee_allowlist")
        .select("employee_id,auth_user_id")
        .eq("employee_id", employeeId)
        .maybeSingle();
      if (employeeError) throw employeeError;
      if (!employee?.auth_user_id) {
        return json(request, { error: "This employee does not have a registered account." }, 404);
      }

      const temporaryPassword = createTemporaryPassword();
      const { error: passwordError } = await service.auth.admin.updateUserById(
        employee.auth_user_id,
        { password: temporaryPassword },
      );
      if (passwordError) throw passwordError;
      const { error: flagError } = await service
        .from("hse_employee_allowlist")
        .update({ password_reset_required: true, updated_at: new Date().toISOString() })
        .eq("employee_id", employeeId);
      if (flagError) throw flagError;

      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        employee_user_id: employee.auth_user_id,
        actor_user_id: identity.userId,
        action: "password_reset",
        new_values: { employee_id: employeeId, method: "administrator_temporary_password" },
      });
      if (auditError) throw auditError;

      return json(request, {
        employeeId,
        temporaryPassword,
        message: "This temporary password is displayed once. Give it to the employee privately."
      });
    }

    if (body.action === "admin_list_records") {
      const { data: records, error: recordsError } = await service
        .from("hse_employee_records")
        .select("id,employee_user_id,record_type,title,details,location,status,created_at,updated_at")
        .order("created_at", { ascending: false })
        .limit(500);
      if (recordsError) throw recordsError;
      const userIds = [...new Set((records ?? []).map((item) => item.employee_user_id))];
      let profileMap = new Map<string, { employee_id: string; full_name: string }>();
      if (userIds.length) {
        const { data: profiles, error: profilesError } = await service
          .from("hse_employee_profiles")
          .select("user_id,employee_id,full_name")
          .in("user_id", userIds);
        if (profilesError) throw profilesError;
        profileMap = new Map<string, { employee_id: string; full_name: string }>(
          (profiles ?? []).map((item) => [item.user_id, {
            employee_id: item.employee_id,
            full_name: item.full_name,
          }] as const),
        );
      }
      return json(request, {
        records: (records ?? []).map((item) => ({
          ...item,
          employee: profileMap.get(item.employee_user_id) ?? null,
        })),
      });
    }

    if (body.action === "admin_update_record") {
      const recordId = cleanText(body.recordId, 36);
      if (!isUuid(recordId)) return json(request, { error: "Invalid record ID." }, 400);
      const title = cleanText(body.title, 160);
      const details = cleanText(body.details, 12000);
      const location = cleanText(body.location ?? "", 240);
      const status = body.status;
      if (title.length < 3 || details.length < 5 || !["submitted", "under_review", "closed"].includes(String(status))) {
        return json(request, { error: "Record details or status are invalid." }, 400);
      }

      const { data: oldRecord, error: oldError } = await service
        .from("hse_employee_records")
        .select("id,employee_user_id,record_type,title,details,location,status")
        .eq("id", recordId)
        .maybeSingle();
      if (oldError) throw oldError;
      if (!oldRecord) return json(request, { error: "Record not found." }, 404);

      const { data: updated, error: updateError } = await service
        .from("hse_employee_records")
        .update({
          title,
          details,
          location,
          status,
          updated_at: new Date().toISOString(),
          updated_by: identity.userId,
        })
        .eq("id", recordId)
        .select("id,employee_user_id,record_type,title,details,location,status,created_at,updated_at")
        .single();
      if (updateError) throw updateError;
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        record_id: recordId,
        employee_user_id: oldRecord.employee_user_id,
        actor_user_id: identity.userId,
        action: "record_updated",
        old_values: oldRecord,
        new_values: updated,
      });
      if (auditError) throw auditError;
      return json(request, { record: updated });
    }

    if (body.action === "admin_update_profile") {
      const profileUserId = cleanText(body.userId, 36);
      const fullName = cleanText(body.fullName, 100);
      if (!isUuid(profileUserId) || fullName.length < 2) {
        return json(request, { error: "Invalid profile update." }, 400);
      }
      const { data: oldProfile, error: oldError } = await service
        .from("hse_employee_profiles")
        .select("user_id,employee_id,full_name")
        .eq("user_id", profileUserId)
        .maybeSingle();
      if (oldError) throw oldError;
      if (!oldProfile) return json(request, { error: "Profile not found." }, 404);
      const { data: updated, error: updateError } = await service
        .from("hse_employee_profiles")
        .update({ full_name: fullName, updated_at: new Date().toISOString() })
        .eq("user_id", profileUserId)
        .select("user_id,employee_id,full_name,updated_at")
        .single();
      if (updateError) throw updateError;
      const { error: auditError } = await service.from("hse_employee_audit_log").insert({
        employee_user_id: profileUserId,
        actor_user_id: identity.userId,
        action: "profile_updated",
        old_values: oldProfile,
        new_values: updated,
      });
      if (auditError) throw auditError;
      return json(request, { profile: updated });
    }

    if (body.action === "admin_audit_log") {
      const { data, error } = await service
        .from("hse_employee_audit_log")
        .select("id,record_id,employee_user_id,actor_user_id,action,old_values,new_values,created_at")
        .order("created_at", { ascending: false })
        .limit(200);
      if (error) throw error;
      return json(request, { events: data ?? [] });
    }

    return json(request, { error: "Unknown action." }, 400);
  } catch (error) {
    console.error("HSE identity function error:", error);
    return json(request, { error: "The identity request could not be completed." }, 500);
  }
});

async function requestActivation(
  request: Request,
  body: Record<string, unknown>,
  service: ReturnType<typeof createClient>,
  serviceRoleKey: string,
) {
  const employeeId = cleanText(body.employeeId, 6);
  const fullName = cleanText(body.fullName, 100);
  const phone = normalizeSaudiMobile(cleanText(body.phone, 24));
  const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken : "";

  if (!/^\d{6}$/.test(employeeId) || fullName.length < 2 || !phone) {
    return json(request, { error: "Enter your full name, valid Employee ID and Saudi contact mobile." }, 400);
  }

  const limited = await consumeRegistrationLimit(service, request, serviceRoleKey, employeeId);
  if (!limited) return json(request, { error: "Too many activation requests. Please try again later." }, 429);

  const turnstileSecret = Deno.env.get("CLOUDFLARE_TURNSTILE_SECRET_KEY");
  if (!turnstileSecret || turnstileToken.length < 10 || turnstileToken.length > 2048) {
    return json(request, { error: "Security verification is not configured or was not completed." }, 503);
  }
  const verification = await verifyTurnstile(request, turnstileSecret, turnstileToken);
  if (!verification.valid) {
    return json(request, { error: "Security verification failed. Complete the check and try again." }, 403);
  }

  const { data: employee, error: employeeError } = await service
    .from("hse_employee_allowlist")
    .select("employee_id,status,auth_user_id,activation_code_hash,activation_code_expires_at")
    .eq("employee_id", employeeId)
    .maybeSingle();
  if (employeeError) throw employeeError;

  // The employee supplies their own mobile. The administrator decides manually.
  if (!employee || employee.status !== "available" || employee.auth_user_id) {
    return json(request, {
      error: "The details could not be verified. Contact the administrator."
    }, 403);
  }

  if (employee.activation_code_hash && employee.activation_code_expires_at &&
      Date.parse(employee.activation_code_expires_at) > Date.now()) {
    return json(request, {
      requested: true,
      message: "An activation request or valid activation code is already being processed. Please contact the administrator."
    });
  }

  const accessToken = Deno.env.get("WHATSAPP_ACCESS_TOKEN");
  const phoneNumberId = Deno.env.get("WHATSAPP_PHONE_NUMBER_ID");
  const encryptionKey = Deno.env.get("WHATSAPP_ACTIVATION_ENCRYPTION_KEY") || "";
  const adminTo = (Deno.env.get("WHATSAPP_ADMIN_TO") || "966559860900").replace(/\D/g, "");
  const adminTemplateName = Deno.env.get("WHATSAPP_ADMIN_TEMPLATE_NAME") || "hse_activation_approval";
  const templateLanguage = Deno.env.get("WHATSAPP_TEMPLATE_LANGUAGE") || "en_US";
  const graphVersion = Deno.env.get("WHATSAPP_API_VERSION") || "v27.0";
  if (!accessToken || !phoneNumberId || !/^9665[0-9]{8}$/.test(adminTo) || !encryptionKey) {
    return json(request, { error: "WhatsApp approval security is not configured yet. Please contact the administrator." }, 503);
  }

  const activationCode = createActivationCode();
  const activationHash = await sha256(normalizeActivationCode(activationCode));
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const encryptedCode = await encryptActivationCode(activationCode, encryptionKey);
  const approveToken = createOpaqueToken();
  const rejectToken = createOpaqueToken();

  const { data: requestId, error: createRequestError } = await service.rpc("create_hse_activation_request", {
    p_employee_id: employeeId,
    p_full_name: fullName,
    p_contact_phone: phone,
    p_activation_code_hash: activationHash,
    p_activation_code_ciphertext: encryptedCode,
    p_activation_code_expires_at: expiresAt,
    p_approve_token_hash: await sha256(approveToken),
    p_reject_token_hash: await sha256(rejectToken),
  });
  if (createRequestError) throw createRequestError;
  if (typeof requestId !== "string" || !isUuid(requestId)) {
    return json(request, {
      error: "An activation request is already pending or this employee ID is unavailable. Contact the administrator."
    }, 409);
  }

  const notification = await sendWhatsAppTemplate({
    accessToken,
    phoneNumberId,
    to: adminTo,
    graphVersion,
    templateName: adminTemplateName,
    templateLanguage,
    parameters: [fullName, employeeId, phone],
    buttonPayloads: [approveToken, rejectToken],
  });
  if (!notification.ok) {
    await service.from("hse_activation_requests")
      .update({ status: "notification_failed", activation_code_ciphertext: null, approve_token_hash: null, reject_token_hash: null })
      .eq("id", requestId)
      .eq("status", "pending");
    await service.from("hse_employee_allowlist")
      .update({ activation_code_hash: null, activation_code_expires_at: null, updated_at: new Date().toISOString() })
      .eq("employee_id", employeeId)
      .eq("activation_code_hash", activationHash);
    return json(request, { error: "The administrator approval message could not be sent. No activation code was delivered." }, 503);
  }

  await service.from("hse_activation_requests")
    .update({ admin_message_id: notification.messageId })
    .eq("id", requestId);

  const { error: auditError } = await service.from("hse_employee_audit_log").insert({
    action: "activation_request_received",
    new_values: {
      request_id: requestId,
      employee_id: employeeId,
      full_name: fullName,
      contact_phone: phone,
      expires_at: expiresAt,
      notification: "administrator_whatsapp_approval_requested",
    },
  });
  if (auditError) console.error("Activation request audit could not be saved.");

  return json(request, {
    requested: true,
    message: "Your activation request has been sent. The administrator must approve it before an activation code is sent to your mobile."
  });
}

async function sendWhatsAppTemplate(args: {
  accessToken: string;
  phoneNumberId: string;
  to: string;
  graphVersion: string;
  templateName: string;
  templateLanguage: string;
  parameters: string[];
  buttonPayloads?: string[];
}) {
  try {
    const components: Record<string, unknown>[] = [{
      type: "body",
      parameters: args.parameters.map((value) => ({ type: "text", text: value })),
    }];
    for (const [index, payload] of (args.buttonPayloads || []).entries()) {
      components.push({
        type: "button",
        sub_type: "quick_reply",
        index: String(index),
        parameters: [{ type: "payload", payload }],
      });
    }

    const response = await fetch(
      "https://graph.facebook.com/" + args.graphVersion + "/" + args.phoneNumberId + "/messages",
      {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + args.accessToken,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          messaging_product: "whatsapp",
          to: args.to,
          type: "template",
          template: {
            name: args.templateName,
            language: { code: args.templateLanguage },
            components,
          },
        }),
        signal: AbortSignal.timeout(8000),
      },
    );
    const result: unknown = await response.json().catch(() => null);
    const messageId = isRecord(result) && Array.isArray(result.messages) &&
      isRecord(result.messages[0]) && typeof result.messages[0].id === "string"
      ? result.messages[0].id
      : "";
    return { ok: response.ok && Boolean(messageId), messageId };
  } catch {
    return { ok: false, messageId: "" };
  }
}

async function processWhatsAppWebhook(
  request: Request,
  body: Record<string, unknown>,
  service: ReturnType<typeof createClient>,
) {
  const adminTo = (Deno.env.get("WHATSAPP_ADMIN_TO") || "966559860900").replace(/\D/g, "");
  const accessToken = Deno.env.get("WHATSAPP_ACCESS_TOKEN") || "";
  const phoneNumberId = Deno.env.get("WHATSAPP_PHONE_NUMBER_ID") || "";
  const encryptionKey = Deno.env.get("WHATSAPP_ACTIVATION_ENCRYPTION_KEY") || "";
  const employeeTemplateName = Deno.env.get("WHATSAPP_EMPLOYEE_TEMPLATE_NAME") || "hse_activation_code";
  const templateLanguage = Deno.env.get("WHATSAPP_TEMPLATE_LANGUAGE") || "en_US";
  const graphVersion = Deno.env.get("WHATSAPP_API_VERSION") || "v27.0";

  const entries = Array.isArray(body.entry) ? body.entry : [];
  for (const entry of entries) {
    if (!isRecord(entry) || !Array.isArray(entry.changes)) continue;
    for (const change of entry.changes) {
      if (!isRecord(change) || !isRecord(change.value) || !Array.isArray(change.value.messages)) continue;
      const metadata = isRecord(change.value.metadata) ? change.value.metadata : null;
      if (!metadata || cleanText(metadata.phone_number_id, 80) !== phoneNumberId) continue;
      for (const message of change.value.messages) {
        if (!isRecord(message) || message.type !== "button" || !isRecord(message.button)) continue;
        const sender = cleanText(message.from, 24).replace(/\D/g, "");
        const payload = cleanText(message.button.payload, 160);
        const messageId = cleanText(message.id, 160);
        if (sender !== adminTo || !payload || !messageId) continue;

        const { data: decisionRows, error: decisionError } = await service.rpc("decide_hse_activation_request", {
          p_token_hash: await sha256(payload),
          p_admin_wa_id: sender,
          p_message_id: messageId,
        });
        if (decisionError) throw decisionError;
        const decision = Array.isArray(decisionRows) ? decisionRows[0] : decisionRows;
        if (!isRecord(decision) || decision.decision !== "approved") continue;

        const expiresAt = typeof decision.activation_code_expires_at === "string"
          ? Date.parse(decision.activation_code_expires_at)
          : NaN;
        if (!Number.isFinite(expiresAt) || expiresAt <= Date.now() ||
            !accessToken || !phoneNumberId || !encryptionKey) {
          await service.rpc("complete_hse_activation_delivery", {
            p_request_id: decision.request_id,
            p_message_id: "",
            p_delivered: false,
          });
          continue;
        }

        const activationCode = await decryptActivationCode(
          String(decision.activation_code_ciphertext || ""),
          encryptionKey,
        );
        const delivery = await sendWhatsAppTemplate({
          accessToken,
          phoneNumberId,
          to: String(decision.contact_phone || ""),
          graphVersion,
          templateName: employeeTemplateName,
          templateLanguage,
          parameters: [activationCode, "24 hours"],
        });
        const { error: completeError } = await service.rpc("complete_hse_activation_delivery", {
          p_request_id: decision.request_id,
          p_message_id: delivery.messageId,
          p_delivered: delivery.ok,
        });
        if (completeError) throw completeError;
      }
    }
  }
  return json(request, { received: true });
}

async function verifyWhatsAppWebhookSignature(rawBody: string, signature: string, appSecret: string) {
  if (!/^sha256=[a-f0-9]{64}$/i.test(signature)) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(appSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expected = new Uint8Array(await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(rawBody),
  ));
  const suppliedHex = signature.slice(7);
  const supplied = new Uint8Array(suppliedHex.match(/.{2}/g)!.map((part) => parseInt(part, 16)));
  if (expected.length !== supplied.length) return false;
  let mismatch = 0;
  for (let index = 0; index < expected.length; index++) mismatch |= expected[index] ^ supplied[index];
  return mismatch === 0;
}

function createOpaqueToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return encodeBase64Url(bytes);
}

function encodeBase64Url(bytes: Uint8Array) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(value: string) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function encryptActivationCode(code: string, encodedKey: string) {
  const rawKey = decodeBase64Url(encodedKey);
  if (rawKey.length !== 32) throw new Error("WHATSAPP_ACTIVATION_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(code));
  return encodeBase64Url(iv) + "." + encodeBase64Url(new Uint8Array(encrypted));
}

async function decryptActivationCode(ciphertext: string, encodedKey: string) {
  const [ivPart, dataPart] = ciphertext.split(".");
  if (!ivPart || !dataPart) throw new Error("Invalid activation code ciphertext.");
  const rawKey = decodeBase64Url(encodedKey);
  if (rawKey.length !== 32) throw new Error("WHATSAPP_ACTIVATION_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: decodeBase64Url(ivPart) },
    key,
    decodeBase64Url(dataPart),
  );
  return new TextDecoder().decode(plaintext);
}

async function registerEmployee(
  request: Request,
  body: Record<string, unknown>,
  service: ReturnType<typeof createClient>,
  serviceRoleKey: string,
) {
  const employeeId = cleanText(body.employeeId, 6);
  const fullName = cleanText(body.fullName, 100);
  const activationCode = normalizeActivationCode(cleanText(body.activationCode, 32));
  const password = typeof body.password === "string" ? body.password : "";
  const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken : "";

  if (
    !/^\d{6}$/.test(employeeId) ||
    fullName.length < 2 ||
    !/^[A-Z2-9]{12}$/.test(activationCode) ||
    password.length < 12 || password.length > 72
  ) {
    return json(request, { error: "Check the employee ID, full name, activation code and password requirements." }, 400);
  }

  const limited = await consumeRegistrationLimit(service, request, serviceRoleKey, employeeId);
  if (!limited) return json(request, { error: "Too many registration attempts. Please try again later." }, 429);

  const secret = Deno.env.get("CLOUDFLARE_TURNSTILE_SECRET_KEY");
  if (!secret || turnstileToken.length < 10 || turnstileToken.length > 2048) {
    return json(request, { error: "Security verification is not configured or was not completed." }, 503);
  }
  const verification = await verifyTurnstile(request, secret, turnstileToken);
  if (!verification.valid) {
    return json(request, { error: "Security verification failed. Complete the check and try again." }, 403);
  }

  const activationHash = await sha256(activationCode);
  const { data: employee, error: employeeError } = await service
    .from("hse_employee_allowlist")
    .select("employee_id,status,activation_code_hash,activation_code_expires_at,auth_user_id")
    .eq("employee_id", employeeId)
    .maybeSingle();
  if (employeeError) throw employeeError;

  // Use one generic failure to avoid revealing which IDs are in the allowlist.
  if (
    !employee ||
    employee.status !== "available" ||
    employee.auth_user_id ||
    !employee.activation_code_hash ||
    employee.activation_code_hash !== activationHash ||
    !employee.activation_code_expires_at ||
    Date.parse(employee.activation_code_expires_at) <= Date.now()
  ) {
    return json(request, { error: "The employee ID or activation code is invalid, already used, or not enabled. Contact the administrator." }, 403);
  }

  const email = employeeAuthEmail(employeeId);
  const { data: created, error: createError } = await service.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: { employee_id: employeeId, full_name: fullName },
    app_metadata: { hse_role: "employee" },
  });
  if (createError || !created.user) {
    // Do not reveal whether an internal login identity already exists.
    console.error("Employee auth account creation failed:", createError?.message || "missing user");
    return json(request, { error: "The account could not be created. Contact the administrator." }, 409);
  }

  const { data: claimed, error: claimError } = await service.rpc("claim_hse_employee_access", {
    p_employee_id: employeeId,
    p_activation_hash: activationHash,
    p_user_id: created.user.id,
    p_full_name: fullName,
  });

  if (claimError || claimed !== true) {
    await service.auth.admin.deleteUser(created.user.id);
    if (claimError) console.error("Employee allowlist claim failed:", claimError.message);
    return json(request, { error: "This employee ID has already been activated or its activation code has expired." }, 409);
  }

  return json(request, { registered: true, message: "Account created. Sign in using your Employee ID and password." });
}

async function getIdentity(
  request: Request,
  projectUrl: string,
  anonKey: string,
  service: ReturnType<typeof createClient>,
) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const token = match[1];
  const authClient = createClient(projectUrl, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data, error } = await authClient.auth.getUser(token);
  if (error || !data.user) return null;

  const { data: admin, error: adminError } = await service
    .from("hse_admins").select("user_id").eq("user_id", data.user.id).maybeSingle();
  if (adminError) throw adminError;
  if (admin) return { userId: data.user.id, role: "admin" as const, isAdmin: true };

  const { data: employee, error: employeeError } = await service
    .from("hse_employee_allowlist")
    .select("employee_id,status,password_reset_required")
    .eq("auth_user_id", data.user.id)
    .maybeSingle();
  if (employeeError) throw employeeError;
  if (!employee || employee.status !== "active") return null;
  return {
    userId: data.user.id,
    role: "employee" as const,
    isAdmin: false,
    employeeId: employee.employee_id,
    mustChangePassword: employee.password_reset_required === true,
  };
}

async function verifyTurnstile(request: Request, secret: string, token: string) {
  const form = new URLSearchParams();
  form.set("secret", secret);
  form.set("response", token);
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) form.set("remoteip", ip);

  const response = await fetch(TURNSTILE_VERIFY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form,
    signal: AbortSignal.timeout(7000),
  });
  if (!response.ok) return { valid: false };
  const result = await response.json();
  const defaultHostnames = [
    "naifalsubaie503.github.io",
    "safety-officer-guide.vercel.app",
    "safety-officer-guide-git-three-exam-4e9405-safety-officer-guide.vercel.app",
  ];
  const configuredHostnames = (Deno.env.get("HSE_TURNSTILE_HOSTNAMES") || "")
    .split(",").map((value) => value.trim().toLowerCase()).filter(Boolean);
  const allowedHostnames = [...new Set([...defaultHostnames, ...configuredHostnames])];
  const hostname = typeof result.hostname === "string" ? result.hostname.toLowerCase() : "";
  return {
    valid: result.success === true &&
      result.action === "hse_employee_register" &&
      allowedHostnames.includes(hostname),
  };
}



async function consumeEmployeeRecordLimit(
  service: ReturnType<typeof createClient>,
  secret: string,
  userId: string,
) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode("hse-employee-record:" + userId),
  );
  const fingerprint = Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, "0")).join("");
  const { data, error } = await service.rpc("consume_hse_identity_limit", {
    p_identity_hash: fingerprint,
    p_max_attempts: 20,
    p_window_seconds: 3600,
    p_block_seconds: 3600,
  });
  if (error || !Array.isArray(data) || !data.length) {
    throw new Error("Employee record rate limit unavailable.");
  }
  return data[0].allowed === true;
}

async function consumeRegistrationLimit(
  service: ReturnType<typeof createClient>,
  request: Request,
  secret: string,
  employeeId: string,
) {
  async function fingerprint(value: string) {
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
    );
    const signature = await crypto.subtle.sign(
      "HMAC", key, new TextEncoder().encode("hse-employee-registration:" + value),
    );
    return Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  // Limit attempts per employee ID, even when the source IP is unavailable.
  const employeeHash = await fingerprint("employee:" + employeeId);
  const employeeLimit = await service.rpc("consume_hse_identity_limit", {
    p_identity_hash: employeeHash,
    p_max_attempts: 5,
    p_window_seconds: 1800,
    p_block_seconds: 1800,
  });
  if (employeeLimit.error || !Array.isArray(employeeLimit.data) || !employeeLimit.data.length) {
    throw new Error("Registration rate limit unavailable.");
  }
  if (employeeLimit.data[0].allowed !== true) return false;

  // Office networks can share one public IP; allow a reasonable batch for a worksite.
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) {
    const ipHash = await fingerprint("ip:" + ip);
    const ipLimit = await service.rpc("consume_hse_identity_limit", {
      p_identity_hash: ipHash,
      p_max_attempts: 30,
      p_window_seconds: 1800,
      p_block_seconds: 3600,
    });
    if (ipLimit.error || !Array.isArray(ipLimit.data) || !ipLimit.data.length) {
      throw new Error("Registration rate limit unavailable.");
    }
    if (ipLimit.data[0].allowed !== true) return false;
  }

  return true;
}

function employeeAuthEmail(employeeId: string) {
  return "employee-" + employeeId + "@" + AUTH_EMAIL_DOMAIN;
}



function createTemporaryPassword() {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%*-_";
  const all = upper + lower + digits + symbols;
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const chars = [
    upper[bytes[0] % upper.length],
    lower[bytes[1] % lower.length],
    digits[bytes[2] % digits.length],
    symbols[bytes[3] % symbols.length],
    ...Array.from(bytes.slice(4), (byte) => all[byte % all.length]),
  ];
  for (let i = chars.length - 1; i > 0; i--) {
    const j = bytes[i % bytes.length] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function createActivationCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  const chars = Array.from(bytes, (byte) => alphabet[byte % alphabet.length]);
  const raw = chars.join("");
  return raw.slice(0, 4) + "-" + raw.slice(4, 8) + "-" + raw.slice(8);
}

function normalizeActivationCode(value: string) {
  return value.replace(/-/g, "").trim().toUpperCase();
}

async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function normalizeSaudiMobile(value: string) {
  let phone = value.replace(/[\s()-]/g, "").replace(/^\+/, "");
  if (/^05[0-9]{8}$/.test(phone)) phone = "966" + phone.slice(1);
  return /^9665[0-9]{8}$/.test(phone) ? phone : "";
}

function cleanText(value: unknown, maxLength: number) {
  return typeof value === "string" ? value.trim().slice(0, maxLength) : "";
}

function isUuid(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

async function readLimitedBody(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Error("Request is too large.");
    }
    chunks.push(value);
  }
  const joined = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(joined);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
