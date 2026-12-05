"use strict";

const SEVERITY_BADGES = {
  critical: { symbol: "[!!]", cls: "pill-critical" },
  high: { symbol: "[!]", cls: "pill-high" },
  medium: { symbol: "[~]", cls: "pill-medium" },
  low: { symbol: "[i]", cls: "pill-low" },
};

let latestReport = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function initEngineStatus() {
  const container = document.getElementById("engine-status");
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    container.innerHTML = "";
    const modeText = data.gemini_configured
      ? `Gemini Ready (${data.model})`
      : "Deterministic Fallback Mode (No API Key)";
    container.appendChild(el("span", "pill pill-neutral", modeText));
    container.appendChild(
      el("span", "pill pill-neutral", `${data.runbook_documents} Runbooks / ${data.runbook_chunks} Chunks`)
    );
  } catch {
    container.textContent = "Engine offline";
  }
}

async function loadScenarioButtons() {
  const container = document.getElementById("scenario-buttons");
  try {
    const res = await fetch("/api/scenarios");
    const data = await res.json();
    container.innerHTML = "";
    for (const s of data.scenarios || []) {
      const btn = el("button", "btn-secondary", `${s.label} (${s.lines} lines)`);
      btn.type = "button";
      btn.addEventListener("click", () => fetchScenario(s.name, s.label));
      container.appendChild(btn);
    }
  } catch {
    container.textContent = "Unable to load sample scenarios.";
  }
}

async function fetchScenario(filename, label) {
  const status = document.getElementById("live-status");
  status.textContent = `Loading scenario: ${label}...`;
  const res = await fetch(`/api/scenarios/${encodeURIComponent(filename)}`);
  if (!res.ok) {
    status.textContent = "Failed to load scenario.";
    return;
  }
  const data = await res.json();
  document.getElementById("raw-logs").value = data.raw_logs;
  status.textContent = `Loaded ${label}. Ready to triage.`;
}

function setupTabs() {
  const buttons = Array.from(document.querySelectorAll(".tab-btn"));
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      for (const b of buttons) {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
        const panel = document.getElementById(b.getAttribute("aria-controls"));
        if (panel) panel.hidden = !active;
      }
    });
  }
}

function renderReport(report) {
  latestReport = report;
  document.getElementById("empty-state").hidden = true;
  document.getElementById("report-view").hidden = false;
  document.getElementById("copy-json-btn").disabled = false;
  document.getElementById("download-json-btn").disabled = false;

  // Summary cards
  const cards = document.getElementById("summary-cards");
  cards.innerHTML = "";

  const sevInfo = SEVERITY_BADGES[report.severity] || SEVERITY_BADGES.medium;
  const sevCard = el("div", "stat-card");
  sevCard.appendChild(el("div", "stat-label", "Severity"));
  const sevVal = el("div", "stat-value");
  sevVal.appendChild(el("span", `pill ${sevInfo.cls}`, `${sevInfo.symbol} ${report.severity.toUpperCase()}`));
  sevCard.appendChild(sevVal);
  cards.appendChild(sevCard);

  const noisePct = Math.round((report.noise_stats.reduction_ratio || 0) * 100);
  const metrics = [
    ["Noise Filtered", `${noisePct}% (${report.noise_stats.filtered_out}/${report.noise_stats.parsed_records})`],
    ["Clusters", `${report.noise_stats.anomaly_clusters}`],
    ["Verified Steps", `${report.remediation.length}`],
    ["Rejected Steps", `${report.rejected_steps.length}`],
    ["Engine Mode", report.mode === "gemini" ? "Gemini + Verifier" : "Deterministic Fallback"],
  ];
  for (const [label, value] of metrics) {
    const c = el("div", "stat-card");
    c.appendChild(el("div", "stat-label", label));
    c.appendChild(el("div", "stat-value", value));
    cards.appendChild(c);
  }

  // Security banner
  const secBanner = document.getElementById("security-banner");
  secBanner.innerHTML = "";
  if (report.security_flags && report.security_flags.length > 0) {
    secBanner.hidden = false;
    secBanner.appendChild(
      el("strong", "", `Security Alert: ${report.security_flags.length} adversarial / prompt-injection line(s) isolated:`)
    );
    const ul = el("ul");
    for (const flag of report.security_flags) {
      ul.appendChild(
        el("li", "", `Line ${flag.line_number} [${flag.category} / ${flag.pattern_matched}]: ${flag.excerpt}`)
      );
    }
    secBanner.appendChild(ul);
  } else {
    secBanner.hidden = true;
  }

  // Root cause & rationale
  document.getElementById("root-cause-summary").textContent =
    `${report.root_cause.summary} (Primary service: ${report.root_cause.primary_service}, Confidence: ${Math.round(report.root_cause.confidence * 100)}%)`;

  const ratBox = document.getElementById("decision-rationale");
  ratBox.innerHTML = "";
  if (report.decision_rationale.length > 0) {
    ratBox.appendChild(el("h4", "", "Context-Aware Decision Logic"));
    const ul = el("ul");
    for (const r of report.decision_rationale) {
      ul.appendChild(el("li", "", r));
    }
    ratBox.appendChild(ul);
  }

  const evList = document.getElementById("evidence-list");
  evList.innerHTML = "";
  for (const ev of report.root_cause.evidence) {
    const box = el("div", "item-box");
    box.appendChild(el("strong", "", `Lines ${ev.line_start}-${ev.line_end} [${ev.service} / ${ev.level}]`));
    box.appendChild(el("pre", "code-block", ev.excerpt));
    evList.appendChild(box);
  }

  // Verified remediation
  const remList = document.getElementById("remediation-list");
  remList.innerHTML = "";
  if (report.remediation.length === 0) {
    remList.appendChild(el("p", "", "No verified runbook steps matched. See Uncovered Anomalies."));
  } else {
    for (const step of report.remediation) {
      const box = el("div", "item-box");
      box.appendChild(
        el("strong", "", `Step ${step.step_number} [VERIFIED | ${step.risk_level.toUpperCase()}]: ${step.action}`)
      );
      if (step.constraint_warning) {
        box.appendChild(el("div", "alert-box alert-danger", step.constraint_warning));
      }
      if (step.command) {
        box.appendChild(el("pre", "code-block", step.command));
      }
      box.appendChild(
        el(
          "div",
          "citation-tag",
          `Source: ${step.citation.document} # ${step.citation.section} (L${step.citation.line_start}-L${step.citation.line_end}) — "${step.citation.quote}"`
        )
      );
      remList.appendChild(box);
    }
  }

  // Rejected steps
  const rejCard = document.getElementById("rejected-card");
  const rejList = document.getElementById("rejected-list");
  rejList.innerHTML = "";
  if (report.rejected_steps.length > 0) {
    rejCard.hidden = false;
    for (const rej of report.rejected_steps) {
      const box = el("div", "item-box");
      box.appendChild(el("strong", "", `Blocked: ${rej.action}`));
      box.appendChild(el("div", "", `Reason: ${rej.reason}`));
      if (rej.command) box.appendChild(el("pre", "code-block", rej.command));
      rejList.appendChild(box);
    }
  } else {
    rejCard.hidden = true;
  }

  // Uncovered anomalies
  const uncCard = document.getElementById("uncovered-card");
  const uncList = document.getElementById("uncovered-list");
  uncList.innerHTML = "";
  if (report.uncovered_anomalies.length > 0) {
    uncCard.hidden = false;
    for (const u of report.uncovered_anomalies) {
      uncList.appendChild(el("li", "", u));
    }
  } else {
    uncCard.hidden = true;
  }

  // Noise breakdown
  const nb = document.getElementById("noise-breakdown");
  nb.innerHTML = "";
  const entries = Object.entries(report.noise_stats.spam_breakdown || {});
  if (entries.length === 0) {
    nb.appendChild(el("div", "item-box", "No background spam lines detected."));
  } else {
    for (const [k, v] of entries) {
      const box = el("div", "stat-card");
      box.appendChild(el("div", "stat-label", k.replace(/_/g, " ")));
      box.appendChild(el("div", "stat-value", String(v)));
      nb.appendChild(box);
    }
  }

  // Clusters
  const clList = document.getElementById("clusters-list");
  clList.innerHTML = "";
  for (const c of report.anomaly_clusters) {
    const box = el("div", "item-box");
    box.appendChild(
      el("strong", "", `${c.cluster_id} | ${c.severity.toUpperCase()} | count=${c.count} | score=${c.score}`)
    );
    box.appendChild(el("div", "", c.template));
    box.appendChild(el("pre", "code-block", c.sample_excerpt));
    clList.appendChild(box);
  }

  // Timeline
  const tlList = document.getElementById("timeline-list");
  tlList.innerHTML = "";
  for (const ev of report.timeline) {
    tlList.appendChild(el("li", "", `${ev.timestamp} [${ev.service} / ${ev.level}] ${ev.event} (${ev.cluster_id})`));
  }

  // Raw JSON
  document.getElementById("raw-json-output").textContent = JSON.stringify(report, null, 2);
}

document.addEventListener("DOMContentLoaded", () => {
  initEngineStatus();
  loadScenarioButtons();
  setupTabs();

  document.getElementById("log-file-input").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const text = await file.text();
    document.getElementById("raw-logs").value = text;
    document.getElementById("live-status").textContent = `Loaded file ${file.name} (${text.length} chars).`;
  });

  document.getElementById("triage-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = document.getElementById("live-status");
    const submitBtn = document.getElementById("submit-btn");
    const rawLogs = document.getElementById("raw-logs").value;

    if (!rawLogs.trim()) {
      status.textContent = "Please paste logs or load a sample scenario first.";
      return;
    }

    submitBtn.disabled = true;
    status.textContent = "Running noise filter, BM25 retrieval, and citation verification...";

    try {
      const payload = {
        raw_logs: rawLogs,
        context: {
          environment: document.getElementById("env-select").value,
          service_tier: document.getElementById("tier-select").value,
          oncall_role: document.getElementById("role-input").value || "SRE",
          constraints: document.getElementById("constraints-input").value || "",
        },
        force_fallback: document.getElementById("fallback-checkbox").checked,
      };

      const res = await fetch("/api/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        status.textContent = `Triage failed: ${err.detail || res.statusText}`;
        return;
      }

      const report = await res.json();
      renderReport(report);
      status.textContent = `Triage complete (${report.incident_id}) — Severity: ${report.severity.toUpperCase()}, Verified steps: ${report.remediation.length}.`;
    } catch (err) {
      status.textContent = `Request error: ${err.message}`;
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById("copy-json-btn").addEventListener("click", async () => {
    if (!latestReport) return;
    await navigator.clipboard.writeText(JSON.stringify(latestReport, null, 2));
    document.getElementById("live-status").textContent = "Copied strict JSON report to clipboard.";
  });

  document.getElementById("download-json-btn").addEventListener("click", () => {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${latestReport.incident_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
});
