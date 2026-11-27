/* GprzSS front end: one scan at a time, polled while it runs. */

const SECTIONS = {
  overview: { title: "Overview" },
  suspicious: { title: "Suspicious Entries" },
  fileactivity: { title: "File Activity" },
  system: { title: "System" },
  accounts: { title: "All Accounts" },
  minecraft: { title: "Minecraft" },
  log: { title: "Full Log" }
};

const CATEGORY_TO_VIEW = {
  suspicious: "suspicious",
  file_activity: "fileactivity",
  system: "system",
  accounts: "accounts",
  tools: "minecraft",
  overview: "overview",
  general: "log"
};

const state = {
  scan: null,
  findings: [],
  view: "overview",
  polling: null,
  filters: { suspicious: "", files: "", log: "" }
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function toast(message) {
  const node = $("toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => node.classList.remove("show"), 2200);
}

/* ---------- navigation ---------- */

function setView(name) {
  state.view = name;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === name);
  });
  document.querySelectorAll(".view").forEach((view) => {
    view.classList.toggle("active", view.id === "view-" + name);
  });
  $("pageTitle").textContent = SECTIONS[name] ? SECTIONS[name].title : name;
  render();
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => setView(btn.dataset.view));
});

/* ---------- rows ---------- */

function severityLabel(sev) {
  return { detected: "DETECTED", warning: "WARNING", clean: "CLEAN", info: "INFO" }[sev] || "INFO";
}

function makeRow(finding) {
  const row = el("div", "row sev-" + (finding.severity || "info"));

  const bar = el("span", "row-sev");
  row.appendChild(bar);

  const body = el("div", "row-body");
  body.appendChild(el("div", "row-title", finding.title));
  if (finding.detail) body.appendChild(el("div", "row-detail", finding.detail));
  row.appendChild(body);

  const tools = el("div", "row-tools");
  const tag = el("span", "tag " + (finding.severity || "info"), severityLabel(finding.severity));
  tools.appendChild(tag);
  const btn = el("button", "detail-btn", "View Detail");
  btn.addEventListener("click", (event) => {
    event.stopPropagation();
    openDrawer(finding);
  });
  tools.appendChild(btn);
  row.appendChild(tools);

  row.addEventListener("click", () => openDrawer(finding));
  return row;
}

function fillRows(container, findings, emptyMessage) {
  container.innerHTML = "";
  if (!findings.length) {
    const empty = el("div", "empty");
    const glyph = el("div", "glyph", "i");
    empty.appendChild(glyph);
    empty.appendChild(el("div", "", emptyMessage));
    container.appendChild(empty);
    return;
  }
  const fragment = document.createDocumentFragment();
  findings.forEach((finding) => fragment.appendChild(makeRow(finding)));
  container.appendChild(fragment);
}

function matchesFilter(finding, needle) {
  if (!needle) return true;
  const haystack = [
    finding.title, finding.detail, finding.module, finding.signature,
    (finding.tags || []).join(" "), JSON.stringify(finding.evidence || {})
  ].join(" ").toLowerCase();
  return haystack.includes(needle.toLowerCase());
}

/* ---------- drawer ---------- */

function openDrawer(finding) {
  $("drawerTitle").textContent = finding.title;
  const body = $("drawerBody");
  body.innerHTML = "";

  const kv = el("dl", "kv");
  const rows = [
    ["severity", (finding.severity || "info").toUpperCase()],
    ["module", finding.module],
    ["category", finding.category],
    ["signature", finding.signature || "none"],
    ["tags", (finding.tags || []).join(", ") || "none"],
    ["when", new Date((finding.timestamp || 0) * 1000).toLocaleString()]
  ];
  rows.forEach(([key, value]) => {
    kv.appendChild(el("dt", "", key));
    kv.appendChild(el("dd", "", String(value)));
  });
  body.appendChild(kv);

  if (finding.detail) {
    body.appendChild(el("p", "section-label", "Evidence"));
    const pre = el("pre", "raw", finding.detail);
    body.appendChild(pre);
  }

  body.appendChild(el("p", "section-label", "Raw record"));
  body.appendChild(el("pre", "raw", JSON.stringify(finding.evidence || {}, null, 2)));

  $("drawer").classList.add("open");
  $("scrim").classList.add("open");
}

function closeDrawer() {
  $("drawer").classList.remove("open");
  $("scrim").classList.remove("open");
}

$("drawerClose").addEventListener("click", closeDrawer);
$("scrim").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeDrawer();
});

/* ---------- rendering ---------- */

function render() {
  const findings = state.findings;
  const counts = { detected: 0, warning: 0, clean: 0, info: 0 };
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

  $("chipDetN").textContent = counts.detected;
  $("chipWarnN").textContent = counts.warning;
  $("chipDet").className = "chip" + (counts.detected ? " bad" : counts.detected === 0 && findings.length ? " good" : "");
  $("chipWarn").className = "chip" + (counts.warning ? " warn" : "");

  $("statDetected").textContent = counts.detected;
  $("statWarnings").textContent = counts.warning;
  $("statClean").textContent = counts.clean;
  $("statElapsed").textContent = (state.scan && state.scan.elapsed ? state.scan.elapsed : 0).toFixed(1) + "s";

  const byCategory = (category) => findings.filter((f) => f.category === category);

  const suspicious = findings.filter((f) => ["detected", "warning"].includes(f.severity) && f.category !== "overview");
  $("navSuspicious").textContent = suspicious.length;
  $("navSuspicious").className = "nav-count" + (counts.detected ? " hot" : suspicious.length ? " warm" : "");
  const fileFindings = byCategory("file_activity");
  $("navFiles").textContent = fileFindings.length;
  $("navFiles").className = "nav-count" + (fileFindings.some((f) => f.severity === "detected") ? " hot" : "");

  // overview
  const machine = byCategory("overview");
  fillRows($("overviewMachine"), machine, "No machine data yet");
  const top = findings
    .filter((f) => ["detected", "warning"].includes(f.severity))
    .slice(0, 12);
  $("topCount").textContent = top.length;
  fillRows($("overviewTop"), top, "Nothing flagged yet");

  // suspicious
  const suspiciousFiltered = suspicious.filter((f) => matchesFilter(f, state.filters.suspicious));
  $("suspiciousCount").textContent = suspiciousFiltered.length;
  fillRows($("rowsSuspicious"), suspiciousFiltered, suspicious.length ? "No entries match this filter" : "Run a scan to populate suspicious entries");

  // files
  const filesFiltered = fileFindings.filter((f) => matchesFilter(f, state.filters.files));
  $("fileCount").textContent = filesFiltered.length;
  fillRows($("rowsFiles"), filesFiltered, "No file artefacts yet");

  // other sections
  fillRows($("rowsSystem"), byCategory("system"), "No system findings");
  fillRows($("rowsAccounts"), byCategory("accounts"), "No account data");
  fillRows($("rowsMinecraft"), byCategory("tools"), "No Minecraft data");

  const logFiltered = findings.filter((f) => matchesFilter(f, state.filters.log));
  $("logCount").textContent = logFiltered.length;
  fillRows($("rowsLog"), logFiltered, "The log is empty");
}

function renderVerdict() {
  const container = $("verdict");
  const badge = $("verdictBadge");
  const title = $("verdictTitle");
  const sub = $("verdictSub");
  const scan = state.scan;

  container.className = "verdict";
  if (!scan || scan.state === "idle" || !scan.id) {
    badge.textContent = "NO DATA";
    title.textContent = "No scan yet";
    sub.textContent = "Press Run Scan to check this machine";
    return;
  }
  if (scan.state === "running") {
    badge.textContent = "SCANNING";
    title.textContent = "Scan in progress";
    sub.textContent = scan.moduleLabel ? scan.moduleLabel + ": " + scan.message : "starting";
    return;
  }
  const counts = scan.counts || {};
  if (counts.detected) {
    container.classList.add("detected");
    badge.textContent = "DETECTED";
    title.textContent = counts.detected + " detection" + (counts.detected === 1 ? "" : "s") + " found";
    sub.textContent = "Review the entries below before clearing this player";
  } else if (counts.warning) {
    container.classList.add("warning");
    badge.textContent = "REVIEW";
    title.textContent = counts.warning + " warning" + (counts.warning === 1 ? "" : "s") + ", nothing conclusive";
    sub.textContent = "Open each entry and read the evidence before deciding";
  } else {
    container.classList.add("clean");
    badge.textContent = "CLEAN";
    title.textContent = "No detections and no warnings";
    sub.textContent = "Nothing in the signature set matched on this machine";
  }
}

/* ---------- scanning ---------- */

async function startScan() {
  if (state.polling) return;
  $("btnScan").disabled = true;
  $("btnScanLabel").textContent = "Scanning";
  $("scanModule").innerHTML = "<b>STARTING</b> preparing modules";
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}"
    });
    const data = await response.json();
    if (!data.id) throw new Error(data.error || "scan did not start");
    state.scan = { id: data.id, state: "running" };
    poll(data.id);
  } catch (error) {
    toast("Could not start the scan: " + error.message);
    $("btnScan").disabled = false;
    $("btnScanLabel").textContent = "Run Scan";
  }
}

function poll(scanId) {
  state.polling = setInterval(async () => {
    try {
      const response = await fetch("/api/scan/" + scanId);
      const data = await response.json();
      if (data.error) throw new Error(data.error);
      state.scan = data;
      state.findings = data.findings || [];
      updateScanBar(data);
      renderVerdict();
      render();

      if (data.state === "done" || data.state === "failed") {
        clearInterval(state.polling);
        state.polling = null;
        $("btnScan").disabled = false;
        $("btnScanLabel").textContent = "Rescan";
        $("pageSub").textContent = "scanned " + new Date(data.started_at * 1000).toLocaleTimeString();
        toast(data.state === "done" ? "Scan complete" : "Scan failed: " + data.error);
      }
    } catch (error) {
      clearInterval(state.polling);
      state.polling = null;
      $("btnScan").disabled = false;
      $("btnScanLabel").textContent = "Run Scan";
      toast("Scan polling stopped: " + error.message);
    }
  }, 400);
}

function updateScanBar(scan) {
  const module = $("scanModule");
  const label = scan.state === "running" ? "SCANNING" : (scan.state === "done" ? "COMPLETE" : scan.state.toUpperCase());
  module.innerHTML = "<b>" + label + "</b> " + (scan.message || "");
  const pct = Math.round(scan.progress || 0);
  $("progressBar").style.width = pct + "%";
  $("progressPct").textContent = pct + "%";
  $("footSession").textContent = scan.state === "running" ? "live" : (scan.id || "idle");
}

/* ---------- export ---------- */

async function exportReport() {
  if (!state.scan || !state.scan.id) {
    toast("Run a scan first");
    return;
  }
  window.location.href = "/api/report/" + state.scan.id + ".md";
}

/* ---------- wire up ---------- */

$("btnScan").addEventListener("click", startScan);
$("btnExport").addEventListener("click", exportReport);

$("filterSuspicious").addEventListener("input", (event) => {
  state.filters.suspicious = event.target.value;
  render();
});
$("filterFiles").addEventListener("input", (event) => {
  state.filters.files = event.target.value;
  render();
});

async function boot() {
  try {
    const version = await (await fetch("/api/version")).json();
    $("verLabel").textContent = "v" + version.version;
  } catch (error) { /* offline is fine */ }
  try {
    const sigs = await (await fetch("/api/signatures")).json();
    const total = (sigs.processes || []).length + (sigs.memory_strings || []).length +
      (sigs.mods || []).length + (sigs.services || []).length;
    $("footSigs").textContent = total;
  } catch (error) { /* ignore */ }
  try {
    const latest = await (await fetch("/api/latest")).json();
    if (latest && latest.id) {
      state.scan = latest;
      state.findings = latest.findings || [];
      updateScanBar(latest);
      if (latest.state === "running") poll(latest.id);
    }
  } catch (error) { /* ignore */ }
  render();
  renderVerdict();
}

boot();
