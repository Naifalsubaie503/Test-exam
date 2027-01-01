(() => {
  "use strict";

  const root = document.getElementById("fieldReadinessTool");
  if (!root) return;

  const checks = Array.from(root.querySelectorAll("[data-field-check]"));
  const count = document.getElementById("fieldReadinessCount");
  const progress = document.getElementById("fieldReadinessProgress");
  const progressBar = document.getElementById("fieldReadinessProgressBar");
  const status = document.getElementById("fieldReadinessStatus");
  const summary = document.getElementById("fieldReadinessSummary");
  const copyButton = document.getElementById("copyFieldReadinessBtn");
  const resetButton = document.getElementById("resetFieldReadinessBtn");

  if (!checks.length || !count || !progress || !progressBar || !status || !summary || !copyButton || !resetButton) return;

  function makeSummary(verified) {
    const lines = checks.map((check) => {
      const state = check.checked ? "VERIFIED" : "PENDING";
      return "[" + state + "] " + check.dataset.label;
    });
    return [
      "SAFETY OFFICER GUIDE — DAILY FIELD READINESS CHECK",
      "Date and time: " + new Date().toLocaleString(),
      "Verified: " + verified + " of " + checks.length,
      "",
      ...lines,
      "",
      "Reminder: This checklist is not authorization to start work. Follow the approved JSA, Permit to Work, project procedures and supervisor approval."
    ].join("\n");
  }

  function updateChecklist() {
    const verified = checks.filter((check) => check.checked).length;
    const remaining = checks.length - verified;
    const percent = Math.round((verified / checks.length) * 100);

    count.textContent = verified + " / " + checks.length + " verified";
    progress.setAttribute("aria-valuenow", String(verified));
    progressBar.style.width = percent + "%";
    summary.value = makeSummary(verified);

    if (remaining === 0) {
      status.textContent = "All listed items are marked verified. Complete the site-specific review and obtain the required authorization before work starts.";
      status.classList.add("is-complete");
    } else {
      status.textContent = "Verify each applicable item. " + remaining + " item" + (remaining === 1 ? "" : "s") + " remain" + (remaining === 1 ? "s" : "") + " unchecked.";
      status.classList.remove("is-complete");
    }
  }

  checks.forEach((check) => check.addEventListener("change", updateChecklist));

  copyButton.addEventListener("click", async () => {
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(summary.value);
      status.textContent = "Field check summary copied. Review and retain it according to your site procedure.";
    } catch {
      summary.focus();
      summary.select();
      status.textContent = "Automatic copy is unavailable here. The summary is selected; copy it manually.";
    }
  });

  resetButton.addEventListener("click", () => {
    checks.forEach((check) => { check.checked = false; });
    updateChecklist();
    status.textContent = "Checklist reset. Start a new field verification.";
  });

  updateChecklist();
})();
