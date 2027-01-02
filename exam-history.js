(() => {
  "use strict";
  const status = document.getElementById("examHistoryStatus");
  const container = document.getElementById("examHistoryRows");
  const config = window.HSE_CONFIG || {};
  const projectUrl = String(config.supabaseUrl || "").replace(/\/$/, "");
  const anonKey = config.supabaseAnonKey || "";
  if (!status || !container || !projectUrl || !anonKey || !window.supabase) return;

  const client = window.supabase.createClient(projectUrl, anonKey, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storage: window.sessionStorage }
  });

  function add(parent, tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = text;
    parent.appendChild(node);
    return node;
  }

  async function loadHistory() {
    try {
      const { data, error } = await client.auth.getSession();
      if (error || !data.session?.access_token) {
        status.textContent = "Sign in to view your previous attempts.";
        return;
      }
      const response = await fetch(projectUrl + "/functions/v1/hse-exam?action=history", {
        headers: { apikey: anonKey, Authorization: "Bearer " + data.session.access_token }
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "History is not available.");
      const history = Array.isArray(payload.history) ? payload.history : [];
      container.replaceChildren();
      if (!history.length) {
        status.textContent = "No completed examination attempts yet.";
        return;
      }
      status.textContent = "Your latest completed attempts.";
      history.forEach(item => {
        const card = document.createElement("article");
        card.className = "exam-history-item";
        const examNames = {
          general: "General Construction HSE",
          standard: "Standard Basic Safety",
          scenario: "Scenario-Based HSE"
        };
        add(card, "strong", "exam-history-name", examNames[item.exam_id] || "HSE Examination");
        add(card, "span", item.passed ? "history-result pass" : "history-result fail", item.passed ? "PASS" : "NOT PASS");
        add(card, "span", "history-score", String(item.score) + "% · " + String(item.correct) + "/" + String(item.total));
        const date = item.submitted_at ? new Date(item.submitted_at) : null;
        add(card, "small", "history-date", date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : "Date unavailable");
        container.appendChild(card);
      });
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : "Could not load your examination history.";
    }
  }

  loadHistory();
})();
