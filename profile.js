(() => {
  "use strict";

  const config = window.HSE_CONFIG || {};
  const projectUrl = String(config.supabaseUrl || "").replace(/\/$/, "");
  const anonKey = config.supabaseAnonKey || "";
  const turnstileSiteKey = config.turnstileSiteKey || "";
  let passwordCaptchaToken = "";
  let passwordWidgetId = null;
  const client = window.supabase?.createClient(projectUrl, anonKey, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storage: window.sessionStorage }
  });
  const message = document.getElementById("profileMessage");
  const list = document.getElementById("recordList");
  let accessToken = "";
  let authStateListenerInitialized = false;

  function setMessage(value, isError = true) {
    message.textContent = value;
    message.style.color = isError ? "#b33a35" : "#2e7654";
  }

  function safeText(value) {
    return value == null ? "" : String(value);
  }

  function formatDate(value) {
    if (!value) return "Date unavailable";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "Date unavailable" : date.toLocaleString();
  }

  async function callIdentity(action, payload = {}) {
    const response = await fetch(projectUrl + "/functions/v1/hse-identity", {
      method: "POST",
      headers: {
        apikey: anonKey,
        Authorization: "Bearer " + accessToken,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ action, ...payload })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "The request could not be completed.");
    return result;
  }

  function addText(parent, tag, className, value) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = safeText(value);
    parent.appendChild(node);
    return node;
  }

  function renderRecords(records) {
    list.replaceChildren();
    if (!records.length) {
      addText(list, "div", "record-empty", "You have not submitted any reports or safety observations yet.");
      return;
    }
    records.forEach(record => {
      const card = document.createElement("article");
      card.className = "record-item";
      const head = document.createElement("div");
      head.className = "record-item-head";
      const titleWrap = document.createElement("div");
      addText(titleWrap, "div", "record-type", record.record_type === "observation" ? "Safety Observation" : "HSE Report");
      addText(titleWrap, "h3", "", record.title);
      head.appendChild(titleWrap);
      const statusLabels = {
        submitted: "Submitted",
        under_review: "Under review",
        closed: "Closed"
      };
      addText(head, "span", "record-status", statusLabels[record.status] || record.status);
      card.appendChild(head);
      addText(card, "p", "record-details", record.details);
      const meta = document.createElement("div");
      meta.className = "record-meta";
      addText(meta, "span", "", "Location: " + (record.location || "Not specified"));
      addText(meta, "span", "", formatDate(record.created_at));
      card.appendChild(meta);
      list.appendChild(card);
    });
  }

  async function loadProfile() {
    if (!client || !projectUrl || !anonKey) {
      setMessage("The profile service is not configured.");
      return;
    }
    const { data, error } = await client.auth.getSession();
    if (error || !data.session?.access_token) {
      location.replace("/login.html?next=%2Fprofile.html");
      return;
    }
    accessToken = data.session.access_token;
    if (!authStateListenerInitialized) {
      authStateListenerInitialized = true;
      client.auth.onAuthStateChange((event, session) => {
        if (event === "TOKEN_REFRESHED" && session?.access_token) {
          accessToken = session.access_token;
          setTimeout(() => fetch("/api/session", {
            method: "POST",
            headers: { Authorization: "Bearer " + accessToken },
            credentials: "same-origin"
          }), 0);
        }
      });
    }
    const sessionResponse = await fetch("/api/session", {
      method: "POST",
      headers: { Authorization: "Bearer " + accessToken },
      credentials: "same-origin"
    });
    if (!sessionResponse.ok) {
      await client.auth.signOut();
      location.replace("/login.html");
      return;
    }

    const result = await callIdentity("my_profile");
    const profile = result.profile;
    const records = Array.isArray(result.records) ? result.records : [];
    if (result.passwordChangeRequired) {
      setMessage("Your temporary password must be changed before you can use the rest of the platform.", false);
    } else {
      setMessage("", false);
    }
    document.getElementById("employeeName").textContent = profile.full_name;
    document.getElementById("employeeId").textContent = profile.employee_id;
    document.getElementById("totalRecords").textContent = records.length;
    document.getElementById("reportCount").textContent = records.filter(item => item.record_type === "report").length;
    document.getElementById("observationCount").textContent = records.filter(item => item.record_type === "observation").length;
    renderRecords(records);
  }

  function initializePasswordChallenge() {
    if (!turnstileSiteKey || !window.turnstile) {
      const box = document.getElementById("passwordMessage");
      box.textContent = "Password security verification is not configured. Contact the administrator.";
      box.style.color = "#b33a35";
      return;
    }
    passwordWidgetId = window.turnstile.render("#passwordTurnstile", {
      sitekey: turnstileSiteKey,
      action: "hse_employee_password_change",
      callback: token => { passwordCaptchaToken = token; },
      "expired-callback": () => { passwordCaptchaToken = ""; },
      "error-callback": () => {
        passwordCaptchaToken = "";
        const box = document.getElementById("passwordMessage");
        box.textContent = "Password security check failed. Refresh the page and try again.";
        box.style.color = "#b33a35";
      }
    });
  }

  document.getElementById("passwordForm").addEventListener("submit", async event => {
    event.preventDefault();
    const currentPassword = document.getElementById("currentPassword").value;
    const newPassword = document.getElementById("newPassword").value;
    const confirmation = document.getElementById("confirmNewPassword").value;
    const messageBox = document.getElementById("passwordMessage");
    const button = document.getElementById("changePasswordButton");
    if (!passwordCaptchaToken) {
      messageBox.textContent = "Complete the security check before changing your password.";
      messageBox.style.color = "#b33a35";
      return;
    }
    if (newPassword.length < 12 || newPassword.length > 72) {
      messageBox.textContent = "Your new password must contain 12 to 72 characters.";
      messageBox.style.color = "#b33a35";
      return;
    }
    if (newPassword !== confirmation) {
      messageBox.textContent = "The new passwords do not match.";
      messageBox.style.color = "#b33a35";
      return;
    }
    button.disabled = true;
    try {
      const { data, error } = await client.auth.getUser();
      if (error || !data.user?.email) throw new Error("Your account could not be verified. Please sign in again.");
      const captchaToken = passwordCaptchaToken;
      passwordCaptchaToken = "";
      const check = await client.auth.signInWithPassword({
        email: data.user.email,
        password: currentPassword,
        options: { captchaToken }
      });
      if (check.error) throw new Error("The current password is incorrect.");
      const { error: updateError } = await client.auth.updateUser({ password: newPassword });
      if (updateError) throw updateError;
      const { data: updatedSession } = await client.auth.getSession();
      if (!updatedSession.session?.access_token) throw new Error("Password changed, but the secure session needs a new sign-in.");
      accessToken = updatedSession.session.access_token;
      await callIdentity("complete_password_change");
      const cookieResponse = await fetch("/api/session", {
        method: "POST",
        headers: { Authorization: "Bearer " + accessToken },
        credentials: "same-origin"
      });
      if (!cookieResponse.ok) throw new Error("Password changed, but the secure site session could not be refreshed. Sign in again.");
      document.getElementById("passwordForm").reset();
      messageBox.textContent = "Your password has been updated successfully. Your account is now fully active.";
      messageBox.style.color = "#2e7654";
      if (window.turnstile && passwordWidgetId !== null) window.turnstile.reset(passwordWidgetId);
      passwordCaptchaToken = "";
      await loadProfile();
    } catch (error) {
      messageBox.textContent = error instanceof Error ? error.message : "Password update failed.";
      messageBox.style.color = "#b33a35";
      if (window.turnstile && passwordWidgetId !== null) window.turnstile.reset(passwordWidgetId);
      passwordCaptchaToken = "";
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("recordForm").addEventListener("submit", async event => {
    event.preventDefault();
    const button = document.getElementById("submitRecord");
    button.disabled = true;
    const payload = {
      recordType: document.getElementById("recordType").value,
      title: document.getElementById("recordTitle").value.trim(),
      location: document.getElementById("recordLocation").value.trim(),
      details: document.getElementById("recordDetails").value.trim()
    };
    try {
      await callIdentity("create_record", payload);
      document.getElementById("recordForm").reset();
      document.getElementById("recordMessage").textContent = "Your record has been submitted and saved to your profile.";
      document.getElementById("recordMessage").style.color = "#2e7654";
      await loadProfile();
    } catch (error) {
      document.getElementById("recordMessage").textContent = error instanceof Error ? error.message : "Record submission failed.";
      document.getElementById("recordMessage").style.color = "#b33a35";
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("signOutButton").addEventListener("click", async () => {
    await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
    if (client) await client.auth.signOut();
    location.replace("/login.html");
  });

  initializePasswordChallenge();
  loadProfile().catch(error => setMessage(error instanceof Error ? error.message : "Unable to load your profile."));
})();
