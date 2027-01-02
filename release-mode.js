(() => {
  "use strict";

  const examHome = document.getElementById("examSelectView");
  if (!examHome) return;

  const activeExamTargets = new Set(["?exam=general", "?exam=scenario"]);
  const safeNavigationTargets = new Set(["./", "#top", "#exam-centre"]);

  function disableControl(node) {
    if (node.matches('a[href="#exam-centre"]')) return;
    if (node.tagName === "A") {
      node.removeAttribute("href");
      node.setAttribute("aria-disabled", "true");
      node.classList.add("release-disabled-link");
    } else {
      node.disabled = true;
      node.setAttribute("aria-disabled", "true");
    }
  }

  function addComingSoonBanner(section, detail) {
    if (!section || section.querySelector(":scope > .release-coming-soon-banner")) return;
    section.classList.add("release-coming-soon");
    const banner = document.createElement("div");
    banner.className = "release-coming-soon-banner";
    banner.setAttribute("role", "status");
    const strong = document.createElement("strong");
    strong.textContent = "COMING SOON";
    const note = document.createElement("span");
    note.textContent = detail || "This section is temporarily unavailable while the examination launch is being completed.";
    banner.append(strong, note);
    section.prepend(banner);
    section.querySelectorAll("a[href], button, input, select, textarea").forEach(disableControl);
  }

  document.querySelectorAll(".guide-nav a").forEach((link) => {
    const target = link.getAttribute("href") || "";
    if (target === "#exam-centre") return;
    disableControl(link);
    if (!link.textContent.toLowerCase().includes("coming soon")) {
      link.textContent = link.textContent.trim() + " · Coming Soon";
    }
  });

  examHome.querySelectorAll("a[href]").forEach((link) => {
    const target = link.getAttribute("href") || "";
    if (activeExamTargets.has(target) || safeNavigationTargets.has(target)) return;
    if (link.closest("#exam-centre")) return;
    disableControl(link);
  });

  [
    ["#serviceMode", "Field tools and learning services will be enabled after the three examinations are running reliably."],
    ["#safety-topics", "Safety reference content will be enabled in a later release."],
    ["#site-activities", "Activity guides will be enabled in a later release."],
    ["#field-routines", "Daily field tools and routines will be enabled in a later release."]
  ].forEach(([selector, detail]) => addComingSoonBanner(document.querySelector(selector), detail));

  document.querySelectorAll("#serviceMode .service-card-status").forEach((status) => {
    const card = status.closest("a");
    const isExamShortcut = card && card.getAttribute("href") === "#exam-centre";
    status.textContent = isExamShortcut ? "EXAMS AVAILABLE" : "COMING SOON";
  });

  document.querySelectorAll("#examSelectView button, #examSelectView input, #examSelectView select, #examSelectView textarea").forEach((node) => {
    if (node.closest("#exam-centre")) return;
    disableControl(node);
  });
})();
