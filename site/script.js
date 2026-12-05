const root = document.documentElement;
const themeToggle = document.querySelector("#theme-toggle");
const themeMeta = document.querySelector('meta[name="theme-color"]');

function syncThemeControl() {
  const isLight = root.dataset.theme === "light";
  const next = isLight ? "dark" : "light";
  themeToggle?.setAttribute("aria-pressed", String(isLight));
  themeToggle?.setAttribute("aria-label", `Switch to ${next} mode`);
  const label = themeToggle?.querySelector(".theme-toggle-label");
  if (label) label.textContent = isLight ? "Dark" : "Light";
  if (themeMeta) themeMeta.content = isLight ? "#f4f3ed" : "#111413";
}

try {
  const savedTheme = localStorage.getItem("vigil-fuse-theme");
  if (savedTheme === "light" || savedTheme === "dark") root.dataset.theme = savedTheme;
} catch {
  // Theme selection remains available for this page view.
}
syncThemeControl();

themeToggle?.addEventListener("click", () => {
  root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
  try {
    localStorage.setItem("vigil-fuse-theme", root.dataset.theme);
  } catch {
    // Theme selection remains available for this page view.
  }
  syncThemeControl();
});

const navLinks = [...document.querySelectorAll('.main-nav a[href^="#"]')];
const navTargets = navLinks
  .map((link) => ({ link, target: document.querySelector(link.getAttribute("href")) }))
  .filter((item) => item.target);

if (navTargets.length) {
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries) => {
      const current = entries
        .filter((entry) => entry.isIntersecting)
        .sort((left, right) => right.intersectionRatio - left.intersectionRatio)[0];
      if (!current) return;
      const match = navTargets.find(({ target }) => target === current.target);
      for (const { link } of navTargets) link.removeAttribute("aria-current");
      match?.link.setAttribute("aria-current", "location");
    }, { rootMargin: "-23% 0px -62% 0px", threshold: [0, 0.2, 0.5] });
    navTargets.forEach(({ target }) => observer.observe(target));
  }
  navLinks.forEach((link) => link.addEventListener("click", () => {
    for (const item of navLinks) item.removeAttribute("aria-current");
    link.setAttribute("aria-current", "location");
  }));
}

const examples = {
  tls: {
    rule: "FUSE003", category: "transport security",
    title: "TLS peer verification appears disabled",
    location: "tests/fixtures/rules/FUSE003-vulnerable.fixture:1",
    evidence: "verify=False", severity: "High", confidence: "High", applicability: "Unknown",
    explanation: "An explicit TLS verification bypass appears in the source. FUSE cannot establish whether this code path runs.",
    remediation: "Enable certificate-chain and hostname verification; keep any test override out of release builds."
  },
  secret: {
    rule: "FUSE001", category: "secrets",
    title: "Credential-like literal assigned in source",
    location: "tests/fixtures/rules/FUSE001-vulnerable.fixture:2",
    evidence: 'mqtt_password: "[REDACTED]"', severity: "Medium", confidence: "High", applicability: "Unknown",
    explanation: "A credential-related name is assigned a literal value. FUSE cannot determine whether it is valid or used.",
    remediation: "Remove and rotate an exposed value; provision secrets through a protected device workflow."
  },
  boot: {
    rule: "FUSE006", category: "boot integrity",
    title: "ESP-IDF bootloader image validation is disabled",
    location: "tests/fixtures/rules/FUSE006-vulnerable.fixture:1",
    evidence: "CONFIG_BOOTLOADER_SKIP_VALIDATE_ALWAYS=y", severity: "Medium", confidence: "High", applicability: "Candidate",
    explanation: "The scanned Kconfig-style input skips app-image validation. This does not prove the file is active in the release build.",
    remediation: "Unset the setting unless a reviewed requirement justifies it; verify the effective release configuration."
  }
};

const findingFields = {
  rule: document.querySelector("#finding-rule"),
  title: document.querySelector("#finding-example-title"),
  location: document.querySelector("#finding-location"),
  evidence: document.querySelector("#finding-evidence"),
  severity: document.querySelector("#finding-severity"),
  confidence: document.querySelector("#finding-confidence"),
  applicability: document.querySelector("#finding-applicability"),
  explanation: document.querySelector("#finding-explanation"),
  remediation: document.querySelector("#finding-remediation")
};
const exampleButtons = [...document.querySelectorAll(".example-switch")];

function selectExample(key, selectedButton) {
  const example = examples[key];
  if (!example || !findingFields.rule) return;
  findingFields.rule.replaceChildren();
  const rule = document.createElement("code");
  rule.textContent = example.rule;
  const category = document.createElement("span");
  category.textContent = example.category;
  findingFields.rule.append(rule, category);
  findingFields.title.textContent = example.title;
  findingFields.location.textContent = example.location;
  findingFields.evidence.textContent = example.evidence;
  findingFields.severity.textContent = example.severity;
  findingFields.confidence.textContent = example.confidence;
  findingFields.applicability.textContent = example.applicability;
  findingFields.explanation.textContent = example.explanation;
  findingFields.remediation.textContent = example.remediation;
  for (const button of exampleButtons) {
    const selected = button === selectedButton;
    button.classList.toggle("is-selected", selected);
    button.setAttribute("aria-pressed", String(selected));
  }
}

for (const button of exampleButtons) {
  button.addEventListener("click", () => selectExample(button.dataset.example, button));
}

const copyStatus = document.querySelector("#copy-status");
for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const command = button.closest(".command-row")?.querySelector("code")?.textContent?.trim();
    if (!command) return;
    try {
      await navigator.clipboard.writeText(command);
      if (copyStatus) copyStatus.textContent = "Command copied.";
      button.textContent = "Copied";
      window.setTimeout(() => { button.textContent = "Copy"; }, 1600);
    } catch {
      if (copyStatus) copyStatus.textContent = "Clipboard access is unavailable. Select the command text to copy it.";
    }
  });
}

const capabilityList = document.querySelector("#capability-list");
const capabilityFilter = document.querySelector("#matrix-filter");
const capabilitySummary = document.querySelector("#capability-summary");
let capabilities = [];

function renderCapabilities(query = "") {
  if (!capabilityList) return;
  const term = query.trim().toLocaleLowerCase();
  const visible = capabilities.filter((item) => {
    const text = `${item.id} ${item.label} ${item.scope}`.toLocaleLowerCase();
    return !term || text.includes(term);
  });
  capabilityList.replaceChildren();
  if (visible.length === 0) {
    const empty = document.createElement("p");
    empty.className = "matrix-fallback";
    empty.textContent = "No capability matches that filter.";
    capabilityList.append(empty);
  }
  for (const item of visible) {
    const row = document.createElement("article");
    row.className = "capability-item";
    const title = document.createElement("h4");
    title.textContent = item.input;
    const id = document.createElement("code");
    id.textContent = item.id;
    const label = document.createElement("span");
    label.className = "capability-status";
    label.textContent = item.label;
    const scope = document.createElement("p");
    scope.textContent = item.scope;
    row.append(title, id, label, scope);
    capabilityList.append(row);
  }
  if (capabilitySummary) {
    capabilitySummary.textContent = term
      ? `${visible.length} of ${capabilities.length} capabilities`
      : `${capabilities.length} current capabilities`;
  }
  const count = document.createElement("p");
  count.className = "capability-count";
  count.textContent = "Labels describe capability scope. Per-scan coverage describes what actually ran.";
  capabilityList.append(count);
  capabilityList.setAttribute("aria-busy", "false");
}

async function loadCapabilities() {
  if (!capabilityList) return;
  try {
    const response = await fetch("./data/support-matrix.json", { credentials: "same-origin" });
    if (!response.ok) throw new Error(`Support matrix returned ${response.status}`);
    const matrix = await response.json();
    if (matrix.schema_version !== "1.0" || !Array.isArray(matrix.capabilities)) {
      throw new Error("Support matrix has an unsupported structure");
    }
    capabilities = matrix.capabilities;
    renderCapabilities(capabilityFilter?.value ?? "");
  } catch {
    capabilityList.setAttribute("aria-busy", "false");
    if (capabilitySummary) capabilitySummary.textContent = "Current capabilities";
  }
}

capabilityFilter?.addEventListener("input", () => renderCapabilities(capabilityFilter.value));
loadCapabilities();

function loadHeroScene() {
  const hero = document.querySelector("[data-hero-scene]");
  const canvas = hero?.querySelector("[data-scene-canvas]");
  if (!hero || !canvas) return;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  if (reduceMotion.matches) return;

  let disposed = false;
  let sceneInstance;
  const start = async () => {
    if (disposed || sceneInstance) return;
    try {
      const module = await import("./hero-scene.js");
      if (disposed || reduceMotion.matches) return;
      sceneInstance = module.startHeroScene({ hero, canvas });
    } catch {
      hero.classList.remove("is-live");
    }
  };

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        observer.disconnect();
        start();
      }
    }, { rootMargin: "160px" });
    observer.observe(hero);
  } else {
    start();
  }

  const stopForMotion = (event) => {
    if (event.matches) {
      sceneInstance?.dispose();
      sceneInstance = undefined;
      hero.classList.remove("is-live");
    }
  };
  reduceMotion.addEventListener?.("change", stopForMotion);
  window.addEventListener("pagehide", () => {
    disposed = true;
    reduceMotion.removeEventListener?.("change", stopForMotion);
    sceneInstance?.dispose();
  }, { once: true });
}

loadHeroScene();
