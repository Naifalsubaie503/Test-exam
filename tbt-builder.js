/* COMMENT: Build separate activity-based Full TBT and Quick TBT outputs, with safe text rendering, copy and print actions. */
(() => {
  "use strict";

  const library = window.TBT_CONTENT;
  if (!library || !library.activities || !library.focuses) return;

  const byId = (id) => document.getElementById(id);
  const fullActivity = byId("fullTbtActivity");
  const fullFocus = byId("fullTbtFocus");
  const fullObservation = byId("fullTbtObservation");
  const quickActivity = byId("quickTbtActivity");
  const fullOutput = byId("fullTbtOutput");
  const quickOutput = byId("quickTbtOutput");
  const fullContent = byId("fullTbtOutputContent");
  const quickContent = byId("quickTbtOutputContent");
  const fullFeedback = byId("fullTbtFeedback");
  const quickFeedback = byId("quickTbtFeedback");

  if (!fullActivity || !fullFocus || !fullObservation || !quickActivity ||
      !fullOutput || !quickOutput || !fullContent || !quickContent) return;

  function makeElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = String(text);
    return element;
  }

  function appendParagraph(parent, text, className) {
    parent.appendChild(makeElement("p", className || "", text));
  }

  function appendList(parent, title, items) {
    if (!Array.isArray(items) || !items.length) return;
    const section = makeElement("section", "tbt-result-section");
    section.appendChild(makeElement("h5", "", title));
    const list = makeElement("ul", "");
    items.forEach((item) => list.appendChild(makeElement("li", "", item)));
    section.appendChild(list);
    parent.appendChild(section);
  }

  function appendParagraphSection(parent, title, text, className) {
    const section = makeElement("section", "tbt-result-section");
    section.appendChild(makeElement("h5", "", title));
    appendParagraph(section, text, className || "");
    parent.appendChild(section);
  }

  function unique(items) {
    return [...new Set(items.filter(Boolean))];
  }

  function createDocument(parent, title, activityLabel, subtitle) {
    parent.replaceChildren();
    const header = makeElement("header", "tbt-document-heading");
    header.appendChild(makeElement("p", "tbt-document-kicker", subtitle));
    header.appendChild(makeElement("h4", "", title));
    header.appendChild(makeElement("p", "tbt-document-activity", activityLabel));
    parent.appendChild(header);
    return parent;
  }

  function resetOutput(output, feedback) {
    output.hidden = true;
    if (feedback) feedback.textContent = "";
  }

  function generateFullTbt() {
    const activity = library.activities[fullActivity.value];
    const focus = library.focuses[fullFocus.value];
    if (!activity || !focus) {
      fullFeedback.textContent = "Please select a valid activity and TBT focus.";
      return;
    }

    const hazards = unique([...activity.hazards, ...focus.hazards]);
    const controls = unique([...activity.controls, ...focus.controls]);
    const title = focus.label === "Main activity hazards"
      ? activity.label + " — Full Toolbox Talk"
      : activity.label + " — " + focus.label;

    createDocument(fullContent, title, "Activity: " + activity.label, "FULL TOOLBOX TALK");
    appendParagraphSection(fullContent, "TBT Objective", "Help the work team understand the main hazards, confirm the required controls and agree when work must stop.");
    appendList(fullContent, "Key Hazards", hazards);
    appendList(fullContent, "Required Safety Precautions", controls);
    appendList(fullContent, "Do", activity.dos);
    appendList(fullContent, "Do Not", activity.donts);
    appendParagraphSection(fullContent, "Real Site Scenario", activity.scenario, "tbt-scenario-text");
    appendList(fullContent, "Questions for the Work Team", activity.questions);

    const siteObservation = fullObservation.value.trim();
    if (siteObservation) {
      appendParagraphSection(fullContent, "Site-Specific Observation — Confirm in the Field", siteObservation, "tbt-site-observation");
    }

    const presenter = makeElement("section", "tbt-result-section tbt-arabic-note");
    presenter.setAttribute("lang", "ar");
    presenter.setAttribute("dir", "rtl");
    presenter.appendChild(makeElement("h5", "", "ملاحظات لمسؤول السلامة"));
    appendParagraph(presenter, activity.arabicNote);
    fullContent.appendChild(presenter);

    appendParagraph(fullContent, "Review the approved JSA, Permit to Work, project/client procedures and actual site conditions before delivering or relying on this briefing.", "tbt-result-footnote");
    fullOutput.hidden = false;
    fullFeedback.textContent = "Full TBT prepared. Review the content against the actual worksite before delivery.";
  }

  function generateQuickTbt() {
    const activity = library.activities[quickActivity.value];
    if (!activity) {
      quickFeedback.textContent = "Please select a valid activity.";
      return;
    }

    createDocument(quickContent, "Quick TBT — " + activity.label, "Selected activity: " + activity.label, "QUICK TOOLBOX TALK");
    appendParagraphSection(quickContent, "Briefing", activity.briefing, "tbt-quick-briefing");
    appendList(quickContent, "Main Hazards", activity.hazards.slice(0, 3));
    appendList(quickContent, "Essential Controls", activity.controls.slice(0, 4));
    appendParagraphSection(quickContent, "Ask the Team", activity.questions[0], "tbt-quick-question");

    const presenter = makeElement("section", "tbt-result-section tbt-arabic-note");
    presenter.setAttribute("lang", "ar");
    presenter.setAttribute("dir", "rtl");
    presenter.appendChild(makeElement("h5", "", "تذكير سريع لمسؤول السلامة"));
    appendParagraph(presenter, activity.arabicNote);
    quickContent.appendChild(presenter);

    appendParagraph(quickContent, "Brief the team, invite questions and verify the controls at the worksite. This quick talk does not replace the approved JSA or Permit to Work.", "tbt-result-footnote");
    quickOutput.hidden = false;
    quickFeedback.textContent = "Quick TBT prepared for " + activity.label + ".";
  }

  async function copyOutput(contentElement, feedback) {
    const text = contentElement.innerText.trim();
    if (!text) {
      feedback.textContent = "Generate the TBT before copying.";
      return;
    }
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const temporary = makeElement("textarea", "");
        temporary.value = text;
        temporary.setAttribute("readonly", "");
        temporary.style.position = "fixed";
        temporary.style.opacity = "0";
        document.body.appendChild(temporary);
        temporary.select();
        const copied = document.execCommand("copy");
        temporary.remove();
        if (!copied) throw new Error("Clipboard copy was not available.");
      }
      feedback.textContent = "TBT copied successfully.";
    } catch (error) {
      feedback.textContent = "Copy was unavailable in this browser. Select the TBT text and copy it manually.";
    }
  }

  function printOutput(mode) {
    const className = mode === "full" ? "tbt-print-full" : "tbt-print-quick";
    const cleanup = () => document.body.classList.remove(className);
    document.body.classList.add(className);
    window.addEventListener("afterprint", cleanup, { once: true });
    window.print();
    window.setTimeout(cleanup, 1500);
  }

  byId("generateFullTbtBtn").addEventListener("click", generateFullTbt);
  byId("generateQuickTbtBtn").addEventListener("click", generateQuickTbt);
  byId("copyFullTbtBtn").addEventListener("click", () => copyOutput(fullContent, fullFeedback));
  byId("copyQuickTbtBtn").addEventListener("click", () => copyOutput(quickContent, quickFeedback));
  byId("printFullTbtBtn").addEventListener("click", () => printOutput("full"));
  byId("printQuickTbtBtn").addEventListener("click", () => printOutput("quick"));

  fullActivity.addEventListener("change", () => resetOutput(fullOutput, fullFeedback));
  fullFocus.addEventListener("change", () => resetOutput(fullOutput, fullFeedback));
  fullObservation.addEventListener("input", () => resetOutput(fullOutput, fullFeedback));
  quickActivity.addEventListener("change", () => resetOutput(quickOutput, quickFeedback));
})();
