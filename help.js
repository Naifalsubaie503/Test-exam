(() => {
  "use strict";
  if (document.getElementById("hseHelpWidget")) return;

  const phoneDisplay = "+966 55 986 0900";
  const phoneDigits = "966559860900";
  const style = document.createElement("style");
  style.textContent = "#hseHelpWidget{position:fixed;right:20px;bottom:20px;z-index:9998;font-family:inherit;color:#183747}" +
    "#hseHelpButton{display:flex;align-items:center;gap:9px;border:0;border-radius:999px;padding:12px 17px;background:#173b4d;color:#fff;font-weight:700;font-size:13px;box-shadow:0 8px 24px #132f3d35;cursor:pointer}" +
    "#hseHelpButton:hover{background:#20566a}" +
    "#hseHelpButton:focus-visible,#hseHelpPanel button:focus-visible,#hseHelpPanel a:focus-visible{outline:3px solid #e8a13c;outline-offset:3px}" +
    "#hseHelpButton .hse-help-icon{display:grid;place-items:center;width:22px;height:22px;border:1px solid #ffffff80;border-radius:50%;font-weight:800}" +
    "#hseHelpPanel{position:absolute;right:0;bottom:60px;width:min(330px,calc(100vw - 28px));padding:19px;border:1px solid #d8e2e6;border-radius:15px;background:#fff;box-shadow:0 16px 48px #18374730}" +
    "#hseHelpPanel[hidden]{display:none}" +
    "#hseHelpPanel h2{margin:0 30px 7px 0;font-size:17px;color:#173b4d}" +
    "#hseHelpPanel p{margin:0 0 13px;color:#637780;font-size:12px;line-height:1.6}" +
    "#hseHelpClose{position:absolute;top:12px;right:12px;width:30px;height:30px;border:0;border-radius:8px;background:#edf2f4;color:#345563;font-size:18px;cursor:pointer}" +
    "#hseHelpNumber{display:block;margin:0 0 13px;padding:12px;border:1px solid #dce5e8;border-radius:9px;background:#f5f8f9;color:#173b4d;text-align:center;text-decoration:none;font-weight:800;font-size:19px;letter-spacing:.03em}" +
    ".hse-help-actions{display:grid;grid-template-columns:1fr 1fr;gap:8px}" +
    ".hse-help-actions a,.hse-help-actions button{display:flex;justify-content:center;align-items:center;min-height:40px;padding:9px 10px;border:0;border-radius:8px;text-decoration:none;font-weight:700;font-size:11px;cursor:pointer}" +
    "#hseHelpWhatsApp{background:#e8f5ef;color:#176b49}#hseHelpCopy{background:#edf2f4;color:#345563}" +
    "#hseHelpStatus{min-height:15px;margin:10px 0 0;color:#47715d;font-size:10px;text-align:center}" +
    "@media(max-width:480px){#hseHelpWidget{right:12px;bottom:14px}#hseHelpButton{padding:11px 14px}}";
  document.head.appendChild(style);

  const root = document.createElement("div");
  root.id = "hseHelpWidget";
  const button = document.createElement("button");
  button.id = "hseHelpButton";
  button.type = "button";
  button.setAttribute("aria-expanded", "false");
  button.setAttribute("aria-controls", "hseHelpPanel");

  const icon = document.createElement("span");
  icon.className = "hse-help-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = "?";
  const buttonText = document.createElement("span");
  buttonText.textContent = "Help Me";
  button.append(icon, buttonText);

  const panel = document.createElement("section");
  panel.id = "hseHelpPanel";
  panel.hidden = true;
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "false");
  panel.setAttribute("aria-labelledby", "hseHelpTitle");

  const heading = document.createElement("h2");
  heading.id = "hseHelpTitle";
  heading.textContent = "Need Help?";
  const description = document.createElement("p");
  description.textContent = "For account access, reports or technical assistance, contact us using the number below.";

  const close = document.createElement("button");
  close.id = "hseHelpClose";
  close.type = "button";
  close.setAttribute("aria-label", "Close help panel");
  close.textContent = "×";

  const number = document.createElement("a");
  number.id = "hseHelpNumber";
  number.href = "tel:+" + phoneDigits;
  number.textContent = phoneDisplay;

  const actions = document.createElement("div");
  actions.className = "hse-help-actions";
  const whatsApp = document.createElement("a");
  whatsApp.id = "hseHelpWhatsApp";
  whatsApp.href = "https://wa.me/" + phoneDigits;
  whatsApp.target = "_blank";
  whatsApp.rel = "noopener noreferrer";
  whatsApp.textContent = "Chat on WhatsApp";

  const copy = document.createElement("button");
  copy.id = "hseHelpCopy";
  copy.type = "button";
  copy.textContent = "Copy number";

  const status = document.createElement("p");
  status.id = "hseHelpStatus";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");

  actions.append(whatsApp, copy);
  panel.append(close, heading, description, number, actions, status);
  root.append(button, panel);
  document.body.appendChild(root);

  function setOpen(open) {
    panel.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (open) close.focus();
    else button.focus();
  }
  button.addEventListener("click", () => setOpen(panel.hidden));
  close.addEventListener("click", () => setOpen(false));
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(phoneDisplay);
      status.textContent = "Phone number copied.";
    } catch {
      status.textContent = "Please copy the number shown above.";
    }
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !panel.hidden) setOpen(false);
  });
  document.addEventListener("click", event => {
    if (!panel.hidden && !root.contains(event.target)) {
      panel.hidden = true;
      button.setAttribute("aria-expanded", "false");
    }
  });
})();
