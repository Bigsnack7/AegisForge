"use strict";

const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
const colors = {
  CRITICAL: "#ff777d",
  HIGH: "#ffb267",
  MEDIUM: "#f3d16b",
  LOW: "#78b9ff",
  INFORMATIONAL: "#baa3ff"
};
const app = document.getElementById("app");
const liveScanEnabled = app.dataset.liveScanEnabled === "true";

app.innerHTML = `
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">A</div>
        <div><strong>AegisForge</strong><span>Security posture</span></div>
      </div>
      <div class="nav-label">Workspace</div>
      <nav class="nav-links" aria-label="Dashboard sections">
        <a href="#overview">Overview</a>
        <a href="#findings-section">Findings</a>
        <a href="#threat-section">Threats</a>
        <a href="#coverage-section">Coverage</a>
        <a href="#history-section">History</a>
      </nav>
      <div class="sidebar-note"><b>LOCAL DASHBOARD</b><br>Live scans are read-only and optional. This dashboard never performs remediation.</div>
    </aside>
    <div class="content">
      <header class="topbar">
        <div>
          <div class="eyebrow">Security operations</div>
          <h1>Security overview</h1>
          <p>Posture, detections, and evidence from imported reports.</p>
        </div>
        <div class="top-actions">
          <span class="connection"><i aria-hidden="true"></i>Local dashboard</span>
          <button id="run-scan" type="button" hidden>Run AWS scan</button>
          <button id="refresh" type="button">Refresh data</button>
        </div>
      </header>
      <div class="notice"><b>Privacy &amp; scope</b><span>Reports are stored in local SQLite and account IDs are masked. When enabled, a manual scan uses your local AWS credential chain for read-only API calls. Keep the dashboard bound to loopback; it never performs remediation.</span></div>
      <p id="message" class="muted" aria-live="polite">Loading dashboard...</p>
      <section id="no-data" class="empty-state" hidden aria-live="polite">
        <div><strong>No local reports loaded</strong><p>The dashboard displays reports supplied when its backend starts. This page does not upload files, scan AWS, or show demo data.</p></div>
      </section>
      <section id="overview">
        <div class="summary-grid">
          <article class="summary-card score-card"><div class="summary-label">Finding-priority score</div><div id="kpi-score" class="summary-value">—</div><div class="summary-hint">Internal score, not a compliance rating</div></article>
          <article class="summary-card"><div class="summary-label">Findings</div><div id="kpi-findings" class="summary-value">—</div><div class="summary-hint">From latest imported scan</div></article>
          <article class="summary-card"><div class="summary-label">Threat detections</div><div id="kpi-threats" class="summary-value">—</div><div class="summary-hint">From matching investigation report</div></article>
          <article class="summary-card"><div class="summary-label">Coverage gaps</div><div id="kpi-gaps" class="summary-value">—</div><div class="summary-hint">Checks not fully assessed</div></article>
        </div>
      </section>
      <div class="exports" id="exports" hidden aria-label="Download latest report">
        <a href="/exports/latest.json">Download JSON</a>
        <a href="/exports/latest.jsonl">Download JSONL</a>
        <a href="/exports/latest.csv">Findings CSV</a>
        <a href="/exports/latest.html">HTML report</a>
      </div>
      <div class="grid dashboard-grid">
        <section class="panel span-4">
          <div class="panel-head"><h2>Latest assessment</h2><span id="posture-tag" class="tag">NOT IMPORTED</span></div>
          <p id="scan-meta">No scan imported</p>
          <p id="posture-status" class="muted"></p>
          <p id="refreshed-at" class="muted">Data refreshes on request.</p>
        </section>
        <section class="panel span-8">
          <div class="panel-head"><h2>Findings by severity</h2><span class="panel-kicker">Latest scan</span></div>
          <div id="severity-chart"></div>
          <div id="severity-cards" class="metric-row"></div>
        </section>
        <section class="panel span-12">
          <div class="panel-head"><h2>Service posture</h2><span class="panel-kicker">Assessment status is based on checks run</span></div>
          <div id="services" class="service-grid"></div>
        </section>
        <section id="coverage-section" class="panel span-6">
          <div class="panel-head"><h2>Compliance coverage</h2><span class="panel-kicker">Mapping status</span></div>
          <div id="compliance"></div>
        </section>
        <section id="threat-section" class="panel span-6">
          <div class="panel-head"><h2>Threat detections</h2><span id="threat-count" class="tag">NOT IMPORTED</span></div>
          <p id="threat-meta" class="muted"></p>
          <div id="threats" class="table-wrap"></div>
        </section>
        <section class="panel span-12">
          <div class="panel-head"><h2>Investigation timeline</h2><span class="panel-kicker">Correlated events from imported investigation</span></div>
          <div id="threat-coverage" class="muted"></div>
          <div id="timeline" class="table-wrap"></div>
        </section>
        <section id="findings-section" class="panel span-12">
          <div class="panel-head">
            <div><h2>Recent findings</h2><span id="finding-result-count" class="result-count">No scan imported</span></div>
            <div class="finding-tools">
              <label class="sr-only" for="finding-search">Search findings</label>
              <input id="finding-search" type="search" placeholder="Search finding, service, resource...">
              <label class="sr-only" for="severity-filter">Filter by severity</label>
              <select id="severity-filter">
                <option value="">All severities</option>
                <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFORMATIONAL</option>
              </select>
            </div>
          </div>
          <div id="findings" class="table-wrap"></div>
        </section>
        <section class="panel span-8">
          <div class="panel-head"><h2>Remediation history</h2><span id="remediation-count" class="tag">NOT IMPORTED</span></div>
          <div id="remediations" class="table-wrap"></div>
        </section>
        <section id="history-section" class="panel span-4">
          <div class="panel-head"><h2>Scan history</h2><span id="scan-count" class="tag">0 scans</span></div>
          <div id="history" class="history-list"></div>
        </section>
      </div>
      <footer><span>AegisForge · Local security reporting</span><span id="footer-status">No report data loaded</span></footer>
    </div>
  </div>`;
app.classList.remove("app-loading");

const navigationLinks = [...document.querySelectorAll(".nav-links a")];
function setActiveNavigation(activeLink) {
  navigationLinks.forEach((link) => {
    const active = link === activeLink;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  });
}
function updateActiveNavigation() {
  let activeLink = navigationLinks[0];
  const activationLine = Math.min(window.innerHeight * 0.32, 180);
  navigationLinks.forEach((link) => {
    const section = document.querySelector(link.hash);
    if (section && section.getBoundingClientRect().top <= activationLine) {
      activeLink = link;
    }
  });
  const atPageBottom = window.scrollY > 0
    && window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  if (atPageBottom) activeLink = navigationLinks[navigationLinks.length - 1];
  setActiveNavigation(activeLink);
}
navigationLinks.forEach((link) => {
  link.addEventListener("click", () => setActiveNavigation(link));
});
window.addEventListener("scroll", updateActiveNavigation, {passive: true});
window.addEventListener("resize", updateActiveNavigation);
updateActiveNavigation();

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined && text !== null) item.textContent = String(text);
  if (className) item.className = className;
  return item;
}

function setText(id, value) {
  document.getElementById(id).textContent = value ?? "—";
}

function empty(target, text) {
  target.replaceChildren(node("p", text, "empty"));
}

function renderTable(target, headers, rows) {
  target.replaceChildren();
  if (!rows.length) {
    empty(target, "No records imported.");
    return;
  }
  const table = node("table");
  const head = node("thead");
  const headerRow = node("tr");
  headers.forEach((value) => headerRow.append(node("th", value)));
  head.append(headerRow);
  table.append(head);
  const body = node("tbody");
  rows.forEach((row) => {
    const tableRow = node("tr");
    row.forEach((value) => {
      const cell = node("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? "—";
      tableRow.append(cell);
    });
    body.append(tableRow);
  });
  table.append(body);
  target.append(table);
}

function renderSeverity(counts) {
  const cards = document.getElementById("severity-cards");
  cards.replaceChildren();
  order.forEach((severity) => {
    const box = node("div", undefined, "metric");
    box.append(
      node("strong", counts[severity] || 0, "sev-" + severity.toLowerCase()),
      node("span", severity)
    );
    cards.append(box);
  });
  const chart = document.getElementById("severity-chart");
  chart.replaceChildren();
  const max = Math.max(1, ...order.map((severity) => counts[severity] || 0));
  order.forEach((severity) => {
    const row = node("div", undefined, "bar-row");
    row.append(node("span", severity, "sev-" + severity.toLowerCase()));
    const bar = node("div", undefined, "bar");
    const fill = node("i");
    fill.style.width = ((counts[severity] || 0) / max * 100) + "%";
    fill.style.backgroundColor = colors[severity];
    bar.append(fill);
    row.append(bar, node("b", counts[severity] || 0));
    chart.append(row);
  });
}

function renderServices(services) {
  const root = document.getElementById("services");
  root.replaceChildren();
  Object.entries(services).forEach(([name, data]) => {
    const card = node("article", undefined, "service");
    card.append(node("h3", name), node("b", data.finding_count));
    card.append(node("p", "Assessment: " + (data.assessment_status || "NOT_ASSESSED")));
    const pills = node("div", undefined, "pills");
    order.slice(0, 4).forEach((severity) => {
      pills.append(node(
        "span",
        severity + " " + (data.by_severity[severity] || 0),
        "pill sev-" + severity.toLowerCase()
      ));
    });
    card.append(pills);
    root.append(card);
  });
}

function renderCompliance(frameworks) {
  const root = document.getElementById("compliance");
  root.replaceChildren();
  if (!Object.keys(frameworks || {}).length) {
    empty(root, "Framework summary is not available in this report.");
    return;
  }
  Object.entries(frameworks).forEach(([name, data]) => {
    const box = node("div", undefined, "framework");
    box.append(
      node("strong", name.replaceAll("_", " ")),
      node("span", " " + (data.status || data.mapping_type || "—"), "tag")
    );
    box.append(node("p", "Version: " + (data.version || "not stated")));
    if (data.verified_control_mappings !== undefined) {
      box.append(node("p", "Verified control mappings: " + data.verified_control_mappings));
    }
    if (Array.isArray(data.areas)) {
      data.areas.forEach((area) => {
        box.append(node("p", area.name + ": " + area.assessment_status
          + " · " + area.finding_count + " findings"));
      });
    }
    if (data.note) box.append(node("p", data.note));
    root.append(box);
  });
}

function filterFindings() {
  const target = document.getElementById("findings");
  const rows = [...target.querySelectorAll("tbody tr")];
  if (!rows.length) return;
  const query = document.getElementById("finding-search").value.trim().toLowerCase();
  const severity = document.getElementById("severity-filter").value;
  let visible = 0;
  rows.forEach((row) => {
    const matches = (!query || row.dataset.search.includes(query))
      && (!severity || row.dataset.severity === severity);
    row.hidden = !matches;
    if (matches) visible += 1;
  });
  setText("finding-result-count", "Showing " + visible + " of " + rows.length + " findings");
  let noMatches = target.querySelector(".filter-empty");
  if (!noMatches) {
    noMatches = node("p", "No findings match these filters.", "empty filter-empty");
    noMatches.hidden = true;
    target.append(noMatches);
  }
  noMatches.hidden = visible !== 0;
}

function renderFindings(rows) {
  const result = rows.map((finding) => {
    const evidence = node("details");
    evidence.append(
      node("summary", "Inspect evidence"),
      node("pre", JSON.stringify(finding.evidence || {}, null, 2))
    );
    return [
      node("span", finding.severity, "sev-" + String(finding.severity || "").toLowerCase()),
      finding.title, finding.service, finding.resource_id, finding.remediation, evidence
    ];
  });
  const target = document.getElementById("findings");
  renderTable(target, ["Severity", "Finding", "Service", "Resource", "Recommended action", "Evidence"], result);
  target.querySelectorAll("tbody tr").forEach((row, index) => {
    const finding = rows[index];
    row.dataset.severity = String(finding.severity || "").toUpperCase();
    row.dataset.search = [
      finding.title, finding.service, finding.resource_id, finding.check_id, finding.remediation
    ].join(" ").toLowerCase();
  });
  setText("finding-result-count", rows.length + " findings");
  filterFindings();
}

function renderThreats(data) {
  const available = data.status === "AVAILABLE";
  setText("threat-count", available ? data.count + " detections" : "NOT IMPORTED");
  setText("threat-meta", available
    ? data.count + " detections · " + (data.report_started_at || "")
      + " · Sources: " + ((data.sources || []).join(", ") || "not recorded")
    : "No investigation report imported.");
  const rows = (data.recent || []).map((event) => [
    event.event_time, event.rule_id,
    node("span", event.severity, "sev-" + String(event.severity || "").toLowerCase()),
    event.event_name, event.recommended_action
  ]);
  renderTable(document.getElementById("threats"),
    ["Time", "Rule", "Severity", "Event", "Recommended action"], rows);
}

function renderTimeline(data) {
  const rows = (data.timeline || []).map((event) => [
    event.event_time,
    event.event_source,
    event.event_name,
    event.source_ip,
    Array.isArray(event.rule_ids)
      ? event.rule_ids.filter((rule) => typeof rule === "string").join(", ")
      : "",
    Array.isArray(event.correlations) ? event.correlations.length : 0
  ]);
  renderTable(document.getElementById("timeline"),
    ["Time", "Source", "Event", "Source IP", "Detections", "Correlations"], rows);
}

function renderInvestigationCoverage(data) {
  const root = document.getElementById("threat-coverage");
  root.replaceChildren();
  if (data.status !== "AVAILABLE") {
    root.append(node("p", "No investigation coverage report imported."));
    return;
  }
  const coverage = data.coverage || {};
  const truncation = coverage.truncation_by_source || {};
  const cloudtrailStatus = truncation.cloudtrail ? "TRUNCATED" : "not truncated";
  const cloudtrailErrors = Array.isArray(coverage.processing_errors)
    ? coverage.processing_errors.length : 0;
  root.append(node("p", "CloudTrail Event History: " + cloudtrailStatus
    + " · " + (coverage.records_received ?? 0) + " records"
    + " · " + cloudtrailErrors + " processing errors"));
  const web = coverage.honeypot_web_access;
  if (!web) {
    root.append(node("p", "Honeypot CloudWatch Logs: not requested"));
    return;
  }
  root.append(node("p", "Honeypot CloudWatch Logs: " + (web.status || "UNKNOWN")
    + " · " + (web.records_received ?? 0) + " records"
    + " · " + (Array.isArray(web.processing_errors)
      ? web.processing_errors.length : 0) + " processing errors"));
  if (web.error) {
    root.append(node("p", "CloudWatch Logs error: "
      + (web.error.error_code || "Error") + " · " + (web.error.message || ""), "error"));
  }
}

function renderRemediations(data) {
  setText("remediation-count", data.status === "AVAILABLE"
    ? data.count + " records" : "NO RECORDS");
  const rows = (data.recent || []).map((event) => [
    event.occurred_at, event.action, event.mode,
    event.status || event.result, event.resource, event.reason
  ]);
  renderTable(document.getElementById("remediations"),
    ["Time", "Action", "Mode", "Result", "Resource", "Reason"], rows);
}

function renderHistory(scans) {
  const target = document.getElementById("history");
  target.replaceChildren();
  setText("scan-count", scans.length + (scans.length === 1 ? " scan" : " scans"));
  if (!scans.length) {
    empty(target, "No scans imported.");
    return;
  }
  scans.forEach((scan) => {
    const item = node("article", undefined, "history-item");
    const top = node("div", undefined, "history-top");
    top.append(
      node("strong", scan.account_id + " · " + scan.region),
      node("span", scan.score ?? "—", "tag")
    );
    item.append(top);
    item.append(node("div", scan.started_at, "history-meta"));
    item.append(node("div", scan.posture_status || "—", "history-meta"));
    const track = node("div", undefined, "history-track");
    const fill = node("i");
    const score = Number(scan.score);
    fill.style.width = (Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0) + "%";
    track.append(fill);
    item.append(track);
    target.append(item);
  });
}

async function refresh(successMessage) {
  const message = document.getElementById("message");
  const refreshButton = document.getElementById("refresh");
  message.className = "muted";
  message.textContent = "Refreshing local report data...";
  refreshButton.disabled = true;
  try {
    const response = await fetch("/api/dashboard", {
      headers: {"Accept": "application/json"},
      cache: "no-store"
    });
    if (!response.ok) throw new Error("Dashboard API returned HTTP " + response.status);
    const data = await response.json();
    const scan = data.latest_scan;
    const hasScan = Boolean(scan);
    const hasData = Boolean(data.has_data);
    document.getElementById("no-data").hidden = hasData;
    document.getElementById("exports").hidden = !hasScan;
    message.textContent = successMessage || (hasScan
      ? "Latest imported scan · " + scan.account_id
      : data.threats.status === "AVAILABLE"
        ? "Investigation report loaded · " + data.threats.count + " detections"
        : data.remediations.status === "AVAILABLE"
          ? "Remediation audit loaded · " + data.remediations.count + " records"
          : "No local report data is available.");
    setText("refreshed-at", "Dashboard refreshed " + new Date().toLocaleString());
    setText("footer-status", hasData ? "Imported report data loaded locally" : "No report data loaded");
    if (scan) {
      const findingsCount = Object.values(scan.severity_counts || {})
        .reduce((total, count) => total + count, 0);
      setText("kpi-score", scan.score ?? "—");
      setText("kpi-findings", findingsCount);
      setText("kpi-threats", data.threats.count ?? 0);
      setText("kpi-gaps", scan.coverage_gaps ?? 0);
      setText("posture-tag", scan.posture_status || "ASSESSED");
      setText("scan-meta", scan.started_at + " · " + scan.region);
      setText("posture-status", scan.coverage_gaps + " coverage gap(s) · " + scan.account_id);
      renderSeverity(scan.severity_counts || {});
      renderServices(scan.services || {});
      renderCompliance(scan.frameworks || {});
      renderFindings(scan.recent_findings || []);
    } else {
      setText("kpi-score", "—");
      setText("kpi-findings", "—");
      setText("kpi-threats", data.threats.status === "AVAILABLE" ? data.threats.count : "—");
      setText("kpi-gaps", "—");
      setText("posture-tag", "NOT IMPORTED");
      setText("scan-meta", "No scan imported");
      setText("posture-status", "");
      renderSeverity({});
      renderServices(data.empty_services || {});
      renderCompliance({});
      renderFindings([]);
    }
    renderThreats(data.threats);
    renderInvestigationCoverage(data.threats);
    renderTimeline(data.threats);
    renderRemediations(data.remediations);
    renderHistory(data.scan_history || []);
  } catch (error) {
    message.className = "error";
    message.textContent = error instanceof Error ? error.message : "Unable to load dashboard";
    setText("footer-status", "Could not load report data");
  } finally {
    refreshButton.disabled = false;
  }
}

async function runLiveScan() {
  const button = document.getElementById("run-scan");
  const message = document.getElementById("message");
  if (!window.confirm(
    "Run a read-only AWS posture scan using the credentials available to this process?"
  )) return;

  button.disabled = true;
  message.className = "muted";
  message.textContent = "Scanning AWS resources... This can take a few minutes.";
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {"Accept": "application/json"},
      cache: "no-store"
    });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(result.detail || "AWS scan failed with HTTP " + response.status);
    }
    await refresh(
      "Scan complete · " + result.findings + " finding(s) · account " + result.account_id
    );
  } catch (error) {
    message.className = "error";
    message.textContent = error instanceof Error ? error.message : "Unable to run AWS scan";
  } finally {
    button.disabled = false;
  }
}

document.getElementById("run-scan").hidden = !liveScanEnabled;
document.getElementById("run-scan").addEventListener("click", runLiveScan);
document.getElementById("refresh").addEventListener("click", refresh);
document.getElementById("finding-search").addEventListener("input", filterFindings);
document.getElementById("severity-filter").addEventListener("change", filterFindings);
refresh();
