(() => {
  "use strict";
  const onSiteButton = document.getElementById("onSiteModeBtn");
  const offSiteButton = document.getElementById("offSiteModeBtn");
  const onSitePanel = document.getElementById("onSiteServices");
  const offSitePanel = document.getElementById("offSiteServices");
  if (!onSiteButton || !offSiteButton || !onSitePanel || !offSitePanel) return;

  function chooseMode(mode) {
    const onSite = mode === "on-site";
    onSitePanel.hidden = !onSite;
    offSitePanel.hidden = onSite;
    onSiteButton.setAttribute("aria-pressed", String(onSite));
    offSiteButton.setAttribute("aria-pressed", String(!onSite));
    const activeButton = onSite ? onSiteButton : offSiteButton;
    activeButton.focus({ preventScroll: true });
  }

  onSiteButton.addEventListener("click", () => chooseMode("on-site"));
  offSiteButton.addEventListener("click", () => chooseMode("off-site"));
})();
