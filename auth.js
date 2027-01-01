(() => {
  "use strict";

  const config = window.HSE_CONFIG || {};
  const projectUrl = String(config.supabaseUrl || "").replace(/\/$/, "");
  const anonKey = config.supabaseAnonKey || "";
  const siteKey = config.turnstileSiteKey || "";
  const message = document.getElementById("accessMessage");
  const loginForm = document.getElementById("loginForm");
  const registerForm = document.getElementById("registerForm");
  const loginTab = document.getElementById("loginTab");
  const registerTab = document.getElementById("registerTab");
  let loginToken = "";
  let registerToken = "";
  let loginWidget = null;
  let registerWidget = null;

  function showMessage(value, isError = true) {
    message.textContent = value;
    message.style.color = isError ? "#b33a35" : "#2e7654";
  }

  function setTab(mode) {
    const login = mode === "login";
    loginForm.hidden = !login;
    registerForm.hidden = login;
    loginTab.setAttribute("aria-selected", String(login));
    registerTab.setAttribute("aria-selected", String(!login));
    showMessage("");
    ensureTurnstile(login ? "login" : "register");
  }

  loginTab.addEventListener("click", () => setTab("login"));
  registerTab.addEventListener("click", () => setTab("register"));

  if (!projectUrl || !anonKey || !window.supabase) {
    showMessage("The secure sign-in service is not configured. Please contact the administrator.");
    return;
  }

  const client = window.supabase.createClient(projectUrl, anonKey, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storage: window.sessionStorage }
  });

  function employeeEmail(employeeId) {
    return "employee-" + employeeId + "@employees.safetyofficerguide.invalid";
  }

  async function syncSession(accessToken) {
    const response = await fetch("/api/session", {
      method: "POST",
      headers: { Authorization: "Bearer " + accessToken },
      credentials: "same-origin"
    });
    if (!response.ok) throw new Error("Your account is not authorized to access this site.");
    return response.json();
  }

  function safeNext(value) {
    try {
      const target = new URL(value || "/", location.origin);
      if (target.origin !== location.origin) return "/";
      return target.pathname + target.search + target.hash;
    } catch {
      return "/";
    }
  }

  client.auth.onAuthStateChange((event, session) => {
    if (event === "TOKEN_REFRESHED" && session?.access_token) {
      setTimeout(() => syncSession(session.access_token).catch(() => {
        fetch("/api/logout", { method: "POST", credentials: "same-origin" });
      }), 0);
    }
  });

  async function resumeSession() {
    const { data } = await client.auth.getSession();
    if (!data.session?.access_token) return;
    try {
      const identity = await syncSession(data.session.access_token);
      location.replace(identity.role === "admin" ? "/admin.html" : safeNext(new URLSearchParams(location.search).get("next")));
    } catch {
      await client.auth.signOut();
      await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
    }
  }

  function ensureTurnstile(kind) {
    if (!siteKey || !window.turnstile) {
      showMessage("Security verification is not ready. Please contact the administrator.");
      return;
    }
    if (kind === "login" && loginWidget === null) {
      loginWidget = window.turnstile.render("#loginTurnstile", {
        sitekey: siteKey,
        action: "hse_employee_login",
        callback: token => { loginToken = token; },
        "expired-callback": () => { loginToken = ""; },
        "error-callback": () => { loginToken = ""; showMessage("Security check failed. Refresh the page and try again."); }
      });
    }
    if (kind === "register" && registerWidget === null) {
      registerWidget = window.turnstile.render("#registerTurnstile", {
        sitekey: siteKey,
        action: "hse_employee_register",
        callback: token => { registerToken = token; },
        "expired-callback": () => { registerToken = ""; },
        "error-callback": () => { registerToken = ""; showMessage("Security check failed. Refresh the page and try again."); }
      });
    }
  }

  function resetWidget(kind) {
    if (window.turnstile) {
      const widget = kind === "login" ? loginWidget : registerWidget;
      if (widget !== null) window.turnstile.reset(widget);
    }
    if (kind === "login") loginToken = "";
    else registerToken = "";
  }

  loginForm.addEventListener("submit", async event => {
    event.preventDefault();
    const employeeId = document.getElementById("loginEmployeeId").value.trim();
    const password = document.getElementById("loginPassword").value;
    if (!/^\d{6}$/.test(employeeId)) return showMessage("Enter a valid 6-digit Employee ID.");
    if (!loginToken) return showMessage("Complete the security check before signing in.");
    const captchaToken = loginToken;
    loginToken = "";
    const submit = loginForm.querySelector("button[type=submit]");
    submit.disabled = true;
    showMessage("Verifying your account...", false);
    try {
      const { data, error } = await client.auth.signInWithPassword({
        email: employeeEmail(employeeId),
        password,
        options: { captchaToken }
      });
      if (error || !data.session?.access_token) throw new Error("Employee ID or password is incorrect.");
      const identity = await syncSession(data.session.access_token);
      document.getElementById("loginPassword").value = "";
      showMessage("Access verified. Opening your workspace...", false);
      location.replace(identity.role === "admin" ? "/admin.html" : safeNext(new URLSearchParams(location.search).get("next")));
    } catch (error) {
      await client.auth.signOut();
      await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
      showMessage(error instanceof Error ? error.message : "Sign-in failed.");
      resetWidget("login");
    } finally {
      submit.disabled = false;
    }
  });

  document.getElementById("requestActivationBtn")?.addEventListener("click", async () => {
    const fullName = document.getElementById("registerName").value.trim();
    const employeeId = document.getElementById("registerEmployeeId").value.trim();
    let phone = document.getElementById("registerPhone").value.trim().replace(/[\s()-]/g, "");
    phone = phone.replace(/^\+/, "");
    if (/^05[0-9]{8}$/.test(phone)) phone = "966" + phone.slice(1);
    if (!fullName || !/^\d{6}$/.test(employeeId) || !/^9665[0-9]{8}$/.test(phone)) {
      return showMessage("Enter your full name, valid 6-digit Employee ID and Saudi mobile number (05XXXXXXXX).");
    }
    if (!document.getElementById("registerWhatsAppConsent").checked) {
      return showMessage("Please agree to receive your activation message on WhatsApp.");
    }
    if (!registerToken) return showMessage("Complete the security check before requesting an activation code.");
    const button = document.getElementById("requestActivationBtn");
    const captchaToken = registerToken;
    registerToken = "";
    button.disabled = true;
    showMessage("Verifying your details and requesting an activation code...", false);
    try {
      const response = await fetch(projectUrl + "/functions/v1/hse-identity", {
        method: "POST",
        headers: { apikey: anonKey, "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "request_activation",
          fullName,
          employeeId,
          phone,
          whatsappConsent: true,
          turnstileToken: captchaToken
        })
      });
      const result = await response.json();
      if (!response.ok || result.requested !== true) {
        throw new Error(result.error || "The activation request could not be completed.");
      }
      showMessage(result.message || "Request sent. The administrator will contact you.", false);
      resetWidget("register");
    } catch (error) {
      showMessage(error instanceof Error ? error.message : "Activation request failed.");
      resetWidget("register");
    } finally {
      button.disabled = false;
    }
  });

  registerForm.addEventListener("submit", async event => {
    event.preventDefault();
    const fullName = document.getElementById("registerName").value.trim();
    const employeeId = document.getElementById("registerEmployeeId").value.trim();
    const activationCode = document.getElementById("activationCode").value.trim().toUpperCase();
    const password = document.getElementById("registerPassword").value;
    const confirmation = document.getElementById("confirmPassword").value;
    if (!fullName || !/^\d{6}$/.test(employeeId)) return showMessage("Enter your full name and valid 6-digit Employee ID.");
    if (password.length < 12 || password.length > 72) return showMessage("Your password must contain 12 to 72 characters.");
    if (password !== confirmation) return showMessage("The passwords do not match.");
    if (!registerToken) return showMessage("Complete the security check before registration.");

    const submit = registerForm.querySelector("button[type=submit]");
    submit.disabled = true;
    showMessage("Verifying your employee ID...", false);
    try {
      const response = await fetch(projectUrl + "/functions/v1/hse-identity", {
        method: "POST",
        headers: { apikey: anonKey, "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register_employee",
          fullName,
          employeeId,
          activationCode,
          password,
          turnstileToken: registerToken
        })
      });
      const result = await response.json();
      if (!response.ok || result.registered !== true) {
        throw new Error(result.error || "Registration could not be completed.");
      }
      registerForm.reset();
      resetWidget("register");
      document.getElementById("loginEmployeeId").value = employeeId;
      setTab("login");
      showMessage("Your account has been created. Sign in using your Employee ID and new password.", false);
    } catch (error) {
      showMessage(error instanceof Error ? error.message : "Registration failed.");
      resetWidget("register");
    } finally {
      submit.disabled = false;
    }
  });

  ensureTurnstile("login");
  resumeSession();
})();
