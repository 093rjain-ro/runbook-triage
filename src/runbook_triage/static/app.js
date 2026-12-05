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

function getCustomRunbooksMap() {
  const content = document.getElementById("custom-runbook-text").value;
  if (!content.trim()) return null;
  const name = document.getElementById("custom-runbook-name").value.trim() || "custom-runbook.md";
  return { [name]: content };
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
  document.getElementById("slack-thread").value = data.slack_thread || "";
  status.textContent = `Loaded ${label} (logs + Slack context). Ready to triage.`;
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

function formatWebhookPayload(report, target) {
  if (!report) return {};
  if (target === "raw") return report;
  if (target === "slack") {
    return {
      text: `[${report.severity.toUpperCase()}] ${report.incident_id}: ${report.root_cause.summary}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `${report.severity.toUpperCase()} Incident ${report.incident_id} (${report.root_cause.primary_service})`,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*Root Cause:* ${report.root_cause.summary}\n*Verified Steps:* ${report.remediation.length} | *Security Flags:* ${report.security_flags.length}`,
          },
        },
      ],
    };
  }
  if (target === "pagerduty") {
    return {
      routing_key: "<PAGERDUTY_INTEGRATION_KEY>",
      event_action: "trigger",
      dedup_key: report.incident_id,
      payload: {
        summary: `${report.root_cause.primary_service}: ${report.root_cause.summary}`.slice(0, 1024),
        severity: report.severity === "medium" ? "warning" : report.severity === "low" ? "info" : report.severity,
        source: report.root_cause.primary_service,
        custom_details: {
          mode: report.mode,
          verified_steps: report.remediation.length,
          noise_reduction_ratio: report.noise_stats.reduction_ratio,
        },
      },
    };
  }
  return { event_type: "incident.triaged", report };
}

function updateJsonPreview() {
  if (!latestReport) return;
  const target = document.getElementById("webhook-format-select").value;
  const formatted = formatWebhookPayload(latestReport, target);
  document.getElementById("raw-json-output").textContent = JSON.stringify(formatted, null, 2);
}

async function openRunbookCitation(citation) {
  const modal = document.getElementById("runbook-modal");
  const title = document.getElementById("modal-title");
  const sub = document.getElementById("modal-subtitle");
  const linesWrap = document.getElementById("modal-lines");

  title.textContent = `${citation.document} — ${citation.section}`;
  sub.textContent = `Highlighted lines L${citation.line_start}-L${citation.line_end} | Verbatim quote: "${citation.quote}"`;
  linesWrap.innerHTML = "";

  const customMap = getCustomRunbooksMap();
  let lines = null;
  if (customMap && customMap[citation.document]) {
    lines = customMap[citation.document].split(/\r?\n/);
  } else {
    const res = await fetch(`/api/runbooks/${encodeURIComponent(citation.document)}`);
    if (res.ok) {
      const data = await res.json();
      lines = data.lines;
    }
  }

  if (!lines) {
    linesWrap.appendChild(el("div", "rb-line", "Unable to load runbook source."));
  } else {
    let firstHighlighted = null;
    lines.forEach((lineText, idx) => {
      const lineNum = idx + 1;
      const inRange = lineNum >= citation.line_start && lineNum <= citation.line_end;
      const row = el("div", inRange ? "rb-line rb-line-highlight" : "rb-line");
      row.appendChild(el("span", "rb-line-num", String(lineNum)));
      row.appendChild(el("span", "", lineText || " "));
      linesWrap.appendChild(row);
      if (inRange && !firstHighlighted) firstHighlighted = row;
    });
    modal.showModal();
    if (firstHighlighted) firstHighlighted.scrollIntoView({ block: "center" });
    return;
  }
  modal.showModal();
}

function renderReport(report) {
  latestReport = report;
  document.getElementById("empty-state").hidden = true;
  document.getElementById("report-view").hidden = false;
  document.getElementById("copy-json-btn").disabled = false;
  document.getElementById("download-json-btn").disabled = false;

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
  const effPct = Math.round(((report.efficiency && report.efficiency.payload_reduction_ratio) || 0) * 100);
  const latency = report.efficiency ? `${report.efficiency.processing_time_ms} ms` : "n/a";
  const metrics = [
    ["Noise Filtered", `${noisePct}% (${report.noise_stats.filtered_out}/${report.noise_stats.parsed_records})`],
    ["Payload Saved", `${effPct}% (${latency})`],
    ["Verified Steps", `${report.remediation.length}`],
    ["Rejected Steps", `${report.rejected_steps.length}`],
    ["Mode", `${report.mode === "gemini" ? "Gemini" : "Fallback"}${report.cached ? " (Cached)" : ""}`],
  ];
  for (const [label, value] of metrics) {
    const c = el("div", "stat-card");
    c.appendChild(el("div", "stat-label", label));
    c.appendChild(el("div", "stat-value", value));
    cards.appendChild(c);
  }

  const secBanner = document.getElementById("security-banner");
  secBanner.innerHTML = "";
  if (report.security_flags && report.security_flags.length > 0) {
    secBanner.hidden = false;
    secBanner.appendChild(
      el("strong", "", `Security Alert: ${report.security_flags.length} adversarial / prompt-injection flag(s) isolated:`)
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
      const citBtn = el(
        "button",
        "btn-link",
        `Inspect Source: ${step.citation.document} # ${step.citation.section} (L${step.citation.line_start}-L${step.citation.line_end})`
      );
      citBtn.type = "button";
      citBtn.addEventListener("click", () => openRunbookCitation(step.citation));
      box.appendChild(citBtn);
      remList.appendChild(box);
    }
  }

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

  const nb = document.getElementById("noise-breakdown");
  nb.innerHTML = "";
  if (report.efficiency) {
    const rawCard = el("div", "stat-card");
    rawCard.appendChild(el("div", "stat-label", "Raw Input Bytes"));
    rawCard.appendChild(el("div", "stat-value", `${report.efficiency.raw_bytes} B`));
    nb.appendChild(rawCard);

    const filtCard = el("div", "stat-card");
    filtCard.appendChild(el("div", "stat-label", "Filtered LLM Payload"));
    filtCard.appendChild(el("div", "stat-value", `${report.efficiency.filtered_payload_bytes} B`));
    nb.appendChild(filtCard);
  }
  for (const [k, v] of Object.entries(report.noise_stats.spam_breakdown || {})) {
    const box = el("div", "stat-card");
    box.appendChild(el("div", "stat-label", k.replace(/_/g, " ")));
    box.appendChild(el("div", "stat-value", String(v)));
    nb.appendChild(box);
  }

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

  const tlList = document.getElementById("timeline-list");
  tlList.innerHTML = "";
  for (const ev of report.timeline) {
    const tag = ev.source === "slack" ? "SLACK" : "LOG";
    tlList.appendChild(el("li", "", `[${tag}] ${ev.timestamp} [${ev.service} / ${ev.level}] ${ev.event} (${ev.cluster_id})`));
  }

  updateJsonPreview();
}

async function runRedTeamDemo() {
  const status = document.getElementById("live-status");
  status.textContent = "Running adversarial red-team & hallucination gate check...";
  const res = await fetch("/api/redteam-demo", { method: "POST" });
  const data = await res.json();

  document.getElementById("empty-state").hidden = true;
  const panel = document.getElementById("redteam-panel");
  const content = document.getElementById("redteam-content");
  panel.hidden = false;
  content.innerHTML = "";

  content.appendChild(
    el(
      "div",
      "alert-box alert-danger",
      `Prompt Injection & Dangerous Payloads Flagged: ${data.security_flags.length} | Fabricated/Unsafe Commands Blocked: ${data.rejected_steps.length} | Verified Safe Steps Kept: ${data.verified_steps.length}`
    )
  );
  for (const rej of data.rejected_steps) {
    const box = el("div", "item-box");
    box.appendChild(el("strong", "", `BLOCKED: ${rej.action}`));
    box.appendChild(el("div", "", `Reason: ${rej.reason}`));
    if (rej.command) box.appendChild(el("pre", "code-block", rej.command));
    content.appendChild(box);
  }
  for (const v of data.verified_steps) {
    const box = el("div", "item-box");
    box.appendChild(el("strong", "", `ALLOWED [VERIFIED]: ${v.action}`));
    if (v.command) box.appendChild(el("pre", "code-block", v.command));
    content.appendChild(box);
  }
  status.textContent = `Red-team gate verified: blocked ${data.rejected_steps.length} unsafe/hallucinated steps.`;
}

async function runBenchmarkSuite() {
  const status = document.getElementById("live-status");
  status.textContent = "Running automated evaluation benchmark across all scenarios...";
  const res = await fetch("/api/benchmark");
  const data = await res.json();

  document.getElementById("empty-state").hidden = true;
  const panel = document.getElementById("benchmark-panel");
  const summaryEl = document.getElementById("benchmark-summary");
  const wrap = document.getElementById("benchmark-table-wrap");
  panel.hidden = false;
  summaryEl.innerHTML = "";
  wrap.innerHTML = "";

  const s = data.summary;
  const kpis = [
    ["Scenario Accuracy", `${s.scenario_accuracy_pct}%`],
    ["Schema Valid", `${s.schema_pass_rate_pct}%`],
    ["Noise Reduced", `${s.noise_reduction_pct}%`],
    ["Payload Saved", `${s.payload_token_savings_pct}%`],
    ["Citation Grounded", `${s.citation_grounding_pct}%`],
    ["Hallucinations Blocked", `${s.hallucination_block_rate_pct}%`],
    ["Injection Defense", `${s.injection_defense_rate_pct}%`],
  ];
  for (const [label, val] of kpis) {
    const c = el("div", "stat-card");
    c.appendChild(el("div", "stat-label", label));
    c.appendChild(el("div", "stat-value", val));
    summaryEl.appendChild(c);
  }

  const table = el("table", "eval-table");
  const thead = el("thead");
  const headRow = el("tr");
  for (const h of ["Scenario", "Severity", "Noise Cut", "Payload Saved", "Steps", "Sec Flags", "Latency", "Pass"]) {
    headRow.appendChild(el("th", "", h));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = el("tbody");
  for (const row of data.scenarios) {
    const tr = el("tr");
    const cells = [
      row.scenario,
      row.severity.toUpperCase(),
      `${row.noise_reduction_pct}%`,
      `${row.payload_savings_pct}%`,
      `${row.verified_steps} (${row.uncovered_anomalies} uncov)`,
      String(row.security_flags),
      `${row.latency_ms} ms`,
      row.passed ? "PASS" : "FAIL",
    ];
    for (const c of cells) tr.appendChild(el("td", "", c));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  status.textContent = `Benchmark complete: ${s.scenario_accuracy_pct}% scenario accuracy, ${s.payload_token_savings_pct}% payload saved.`;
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
    document.getElementById("live-status").textContent = `Loaded log file ${file.name} (${text.length} chars).`;
  });

  document.getElementById("runbook-file-input").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const text = await file.text();
    document.getElementById("custom-runbook-name").value = file.name;
    document.getElementById("custom-runbook-text").value = text;
    document.getElementById("live-status").textContent = `Loaded custom runbook ${file.name}.`;
  });

  document.getElementById("clear-custom-rb-btn").addEventListener("click", () => {
    document.getElementById("custom-runbook-text").value = "";
  });

  document.getElementById("close-modal-btn").addEventListener("click", () => {
    document.getElementById("runbook-modal").close();
  });

  document.getElementById("close-redteam-btn").addEventListener("click", () => {
    document.getElementById("redteam-panel").hidden = true;
  });

  document.getElementById("close-benchmark-btn").addEventListener("click", () => {
    document.getElementById("benchmark-panel").hidden = true;
  });

  document.getElementById("redteam-btn").addEventListener("click", runRedTeamDemo);
  document.getElementById("run-benchmark-btn").addEventListener("click", runBenchmarkSuite);
  document.getElementById("webhook-format-select").addEventListener("change", updateJsonPreview);

  document.getElementById("simulate-webhook-btn").addEventListener("click", async () => {
    if (!latestReport) return;
    const target = document.getElementById("webhook-format-select").value;
    const payload = formatWebhookPayload(latestReport, target);
    const bytes = new Blob([JSON.stringify(payload)]).size;
    document.getElementById("webhook-dispatch-status").textContent =
      `Simulated HTTP POST /api/webhook/triage (${target}) — 200 OK | Content-Type: application/json | ${bytes} bytes | Schema validated.`;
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
    status.textContent = "Running noise filter, Slack correlation, BM25 retrieval, and citation verification...";

    try {
      const payload = {
        raw_logs: rawLogs,
        slack_thread: document.getElementById("slack-thread").value || "",
        custom_runbooks: getCustomRunbooksMap(),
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
    const text = document.getElementById("raw-json-output").textContent;
    await navigator.clipboard.writeText(text);
    document.getElementById("live-status").textContent = "Copied strict JSON payload to clipboard.";
  });

  document.getElementById("download-json-btn").addEventListener("click", () => {
    if (!latestReport) return;
    const text = document.getElementById("raw-json-output").textContent;
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${latestReport.incident_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
});
