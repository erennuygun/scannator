"use strict";

const byId = (id) => document.getElementById(id);
const state = {
  report: null,
  meta: null,
  view: "overview",
  page: 0,
  files: [],
  selected: null,
  expandedGroups: new Set(),
  detailTab: "description",
  runs: [],
  run: null,
  runID: null,
  ai: null,
  preview: null,
  scanTools: null,
  scanPlan: null,
  scanRequest: null,
};
const severities = ["critical", "high", "medium", "low", "info"];
const sessionKey = "scannator.session";
const fragment = new URLSearchParams(location.hash.slice(1));
const provided = fragment.get("session");
if (provided && /^[a-f0-9]{64}$/.test(provided)) {
  sessionStorage.setItem(sessionKey, provided);
  history.replaceState(null, "", location.pathname);
}
const token = sessionStorage.getItem(sessionKey) || "";

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function clear(node) {
  node.replaceChildren();
}
function notice(id, message) {
  byId(id).textContent = message || "";
  byId(id).hidden = !message;
}
function toast(message) {
  byId("toast").textContent = message;
  byId("toast").hidden = false;
  setTimeout(() => {
    byId("toast").hidden = true;
  }, 3500);
}
async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", "Bearer " + token);
  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "omit",
    redirect: "error",
  });
  if (!response.ok) {
    let message = "Request failed (" + response.status + ").";
    try {
      const data = await response.json();
      if (typeof data.error === "string") message = data.error;
    } catch (_) {
      if (response.status === 401)
        message =
          "Session unavailable. Reopen the workspace URL from the CLI or restart the desktop app.";
    }
    throw new Error(message);
  }
  return response;
}
async function jsonAPI(path, options) {
  return (await api(path, options)).json();
}

const viewMeta = {
  live: [
    "ANALYSIS WORKSPACE",
    "Live analysis",
    "Follow the modules processing your evidence and inspect the completed run.",
  ],
  runs: [
    "LOCAL WORKSPACE",
    "Analysis history",
    "Reopen a completed report with its modules, findings and review decisions.",
  ],
  tools: [
    "TRANSPARENT CAPABILITIES",
    "Tools & modules",
    "See what is available and which modules ran in the selected analysis.",
  ],
  settings: [
    "WORKSPACE PREFERENCES",
    "Settings",
    "Configure optional assistance and understand how your evidence is handled.",
  ],
  overview: [
    "YOUR ASSESSMENT, IN FOCUS",
    "Assessment overview",
    "Review priorities, engagement boundaries and the evidence behind your findings.",
  ],
  findings: [
    "REVIEW QUEUE",
    "Findings",
    "Inspect indicators, validate context and record your review decisions.",
  ],
  assets: [
    "EVIDENCE INVENTORY",
    "Observed assets",
    "Hosts and URLs extracted from supplied evidence. No reachability checks are performed.",
  ],
  dependencies: [
    "SOFTWARE INVENTORY",
    "Dependencies",
    "Understand package declarations and versions recorded in your evidence.",
  ],
  vulns: [
    "PUBLIC ADVISORY DATA",
    "Vulnerabilities",
    "Library versions matched against OSV and NVD. Confirm deployed versions before assigning impact.",
  ],
  dns: [
    "OWNER-SUPPLIED RECORDS",
    "DNS inventory",
    "Review DNS record evidence alongside your application assessment.",
  ],
  plan: [
    "ENGAGEMENT WORKFLOW",
    "Review plan",
    "A practical sequence for collecting evidence, validating context and reporting outcomes.",
  ],
  rules: [
    "TRANSPARENT ANALYSIS",
    "Rule catalog",
    "Know what Scannator looks for and how each indicator is classified.",
  ],
};
function navigate(view) {
  const changed = state.view !== view;
  state.view = view;
  for (const section of document.querySelectorAll(".view"))
    section.hidden = section.id !== "view-" + view;
  for (const button of document.querySelectorAll("[data-view]"))
    button.classList.toggle("active", button.dataset.view === view);
  const meta = viewMeta[view];
  byId("page-eyebrow").textContent = meta[0];
  byId("page-title").textContent =
    !state.report && view === "overview"
      ? "Evidence in. Clarity out."
      : meta[1];
  byId("page-description").textContent = meta[2];
  renderView();
  if (changed) window.scrollTo(0, 0);
}
function setReport(report) {
  state.report = report;
  state.page = 0;
  byId("project-crumb").textContent = report
    ? report.project
    : "New assessment";
  byId("nav-count").textContent = report ? report.findings.length : "0";
  byId("vuln-count").textContent = report?.advisories
    ? report.advisories.length
    : "0";
  byId("export-toggle").disabled = !report;
  navigate(state.view);
}
function renderWorkspaceContext() {
  const run =
    state.view === "live" && state.run
      ? state.run
      : state.runs.find((value) => value.id === state.meta?.current_run);
  const box = byId("workspace-context");
  box.hidden = !run;
  if (!run) return;
  const labels = {
    sample: [
      "SAMPLE WORKSPACE · No live scan was performed",
      "These findings come from built-in demonstration files. Use Start analysis → Local Juice Shop check to collect real local HTTP evidence.",
    ],
    "local-lab": [
      "LIVE LOCAL LAB CHECK",
      "A real loopback HTTP response was captured and analyzed. Findings remain review indicators; no exploit verification was attempted.",
    ],
    "active-scan": [
      "ACTIVE PENTEST SCAN",
      "Real requests were sent to the approved host. Findings remain review observations until validated; confirm scope before relying on them.",
    ],
    evidence: [
      "SAVED EVIDENCE ANALYSIS",
      "These modules processed supplied files. No target requests were made during this analysis.",
    ],
    import: [
      "IMPORTED REPORT",
      "The report was opened for review. Its original tools were not executed again.",
    ],
    "opened-report": [
      "OPENED REPORT",
      "The report was opened for review. No analysis was replayed.",
    ],
    restored: [
      "RESTORED REPORT",
      "This saved report has no recorded execution timeline.",
    ],
  };
  let label = labels[run.mode] || labels.restored;
  if (running(run)) {
    label = [
      "ANALYSIS IN PROGRESS",
      run.mode === "local-lab"
        ? "Collecting one local root response and processing evidence. Follow the module activity below for the actual outcome."
        : run.mode === "active-scan"
          ? "Sending bounded requests to the approved host. Follow module activity and external tool status below."
          : "Processing supplied evidence. Follow the module activity below for the actual outcome.",
    ];
  } else if (["failed", "cancelled"].includes(run.status)) {
    label = [
      "ANALYSIS " + words(run.status).toUpperCase(),
      "This run did not produce a completed report. Inspect the recorded error and module activity before starting again.",
    ];
  }
  box.className =
    "workspace-context" + (run.mode === "sample" ? " sample" : "");
  byId("workspace-context-title").textContent = label[0];
  byId("workspace-context-note").textContent = label[1];
}
function badge(value) {
  return element(
    "span",
    value,
    "badge " + (severities.includes(value) ? value : ""),
  );
}
function renderView() {
  renderWorkspaceContext();
  if (state.view === "overview") renderOverview();
  if (state.view === "findings") renderFindings();
  if (state.view === "assets") renderAssets();
  if (state.view === "dependencies") renderDependencies();
  if (state.view === "vulns") renderVulns();
  if (state.view === "dns") renderDNS();
  if (state.view === "live") renderRun();
  if (state.view === "runs") renderRuns();
  if (state.view === "tools") renderTools();
}
function metric(label, value, note, icon) {
  const box = element("article", null, "metric");
  const head = element("div", label, "metric-label");
  head.append(element("span", icon, "metric-icon"));
  box.append(
    head,
    element("div", value, "metric-value"),
    element("div", note, "metric-note"),
  );
  return box;
}
function renderOverview() {
  const r = state.report;
  byId("empty-state").hidden = Boolean(r);
  byId("dashboard").hidden = !r;
  if (!r) return;
  const open = r.findings.filter(
    (f) => f.status === "open" || f.status === "in_review",
  );
  const hosts = new Set(r.assets.map((a) => a.host));
  const metrics = byId("metrics");
  clear(metrics);
  metrics.append(
    metric(
      "Findings",
      r.findings.length,
      open.length + " awaiting a decision",
      "◇",
    ),
    metric(
      "Evidence artifacts",
      r.artifacts.length,
      r.errors?.length
        ? "Coverage errors need review"
        : "Supplied evidence processed",
      "▤",
    ),
    metric(
      "Observed hosts",
      hosts.size,
      r.assets.length + " unique observed assets",
      "⌁",
    ),
    metric(
      "Dependencies",
      r.dependencies.length,
      "Manifest and lockfile inventory",
      "▦",
    ),
    metric(
      "Advisories",
      r.advisories?.length || 0,
      "OSV / NVD version matches",
      "☣",
    ),
  );
  clear(byId("severity-chart"));
  clear(byId("severity-legend"));
  renderScanInfo(r);
  for (const severity of severities) {
    const count = r.findings.filter((f) => f.severity === severity).length;
    if (count) {
      const segment = element("div", null, "severity-segment " + severity);
      segment.style.flexGrow = String(count);
      segment.setAttribute("aria-label", count + " " + severity);
      byId("severity-chart").append(segment);
    }
    const legend = element("div", null, "legend-item");
    const dot = element("span", null, "legend-dot");
    dot.style.backgroundColor = "var(--" + severity + ")";
    legend.append(dot, element("span", severity), element("b", count));
    byId("severity-legend").append(legend);
  }
  clear(byId("scope-summary"));
  for (const [label, values, included] of [
    ["INCLUDED", r.scope.include, true],
    ["EXCLUDED", r.scope.exclude || [], false],
  ]) {
    if (!values.length) continue;
    byId("scope-summary").append(element("div", label, "scope-caption"));
    const chips = element("div", null, "scope-chips");
    for (const value of values)
      chips.append(
        element("span", value, "scope-chip" + (included ? " included" : "")),
      );
    byId("scope-summary").append(chips);
  }
  clear(byId("review-queue"));
  const queue = open.slice(0, 5);
  for (const finding of queue) {
    const button = element("button", null, "queue-row");
    const title = element("span", finding.title, "queue-title");
    title.append(
      element(
        "small",
        finding.artifact + (finding.line ? ":" + finding.line : ""),
      ),
    );
    button.append(
      badge(finding.severity),
      title,
      element("span", "↗", "queue-arrow"),
    );
    button.addEventListener("click", () => openFinding(finding.id));
    byId("review-queue").append(button);
  }
  if (!queue.length)
    byId("review-queue").append(
      element("p", "No findings awaiting a decision.", "section-note"),
    );
  const evidence = byId("evidence-list");
  clear(evidence);
  for (const artifact of r.artifacts.slice(0, 7)) {
    const item = element("div", null, "evidence-item");
    const label = element("div");
    label.append(
      element("strong", artifact.name),
      element(
        "small",
        formatBytes(artifact.bytes) +
          " · SHA-256 " +
          artifact.sha256.slice(0, 12),
      ),
    );
    item.append(element("span", "▤", "evidence-icon"), label);
    evidence.append(item);
  }
  if (r.artifacts.length > 7)
    evidence.append(
      element(
        "p",
        "+" + (r.artifacts.length - 7) + " more artifacts",
        "footnote",
      ),
    );
  const errors = r.errors || [];
  byId("coverage-state").textContent = errors.length
    ? "Review gaps"
    : "Processed";
  for (const error of errors.slice(0, 5))
    evidence.append(element("p", error, "notice warning"));
}
function renderScanInfo(report) {
  const card = byId("scan-info-card");
  const scan = report.scan;
  card.hidden = !scan;
  if (!scan) return;
  byId("scan-info-profile").textContent = words(scan.profile) + " profile";
  const box = byId("scan-info");
  clear(box);
  const facts = element("div", null, "scan-facts");
  for (const [label, value] of [
    ["Target", scan.target],
    ["Host", scan.host],
    ["Pages crawled", scan.pages_crawled],
    ["HTTP requests", scan.requests],
    [
      "TLS",
      scan.tls_version ? scan.tls_version + " · " + scan.tls_cipher : "—",
    ],
  ]) {
    const item = element("div", null, "scan-fact");
    item.append(
      element("small", label, "scan-fact-label"),
      element("strong", value, "scan-fact-value"),
    );
    facts.append(item);
  }
  box.append(facts);
  if (scan.open_ports?.length) {
    box.append(element("h3", "Open services"));
    const chips = element("div", null, "scope-chips");
    for (const port of scan.open_ports) {
      chips.append(
        element(
          "span",
          port.port + "/tcp" + (port.service ? " · " + port.service : ""),
          "scope-chip included",
        ),
      );
    }
    box.append(chips);
  }
  if (scan.technologies?.length) {
    box.append(element("h3", "Technologies"));
    const chips = element("div", null, "scope-chips");
    for (const technology of scan.technologies.slice(0, 30))
      chips.append(element("span", technology, "scope-chip"));
    box.append(chips);
  }
  if (scan.libraries?.length) {
    box.append(element("h3", "Libraries"));
    const chips = element("div", null, "scope-chips");
    for (const library of scan.libraries.slice(0, 40))
      chips.append(
        element("span", library.name + " " + library.version, "scope-chip"),
      );
    box.append(chips);
  }
  if (scan.tools?.length) {
    box.append(element("h3", "External tools"));
    for (const tool of scan.tools) {
      const row = element("div", null, "evidence-item");
      row.append(
        element("span", "◫", "evidence-icon"),
        element("div", null, ""),
      );
      row.lastChild.append(
        element("strong", tool.name + " · " + words(tool.status)),
        element(
          "small",
          tool.findings +
            " findings" +
            (tool.version ? " · " + tool.version : "") +
            (tool.detail ? " · " + tool.detail : ""),
        ),
      );
      box.append(row);
    }
  }
  if (scan.ai_summary) {
    const summary = element("div", null, "scan-ai-summary");
    summary.append(
      element("h3", "AI scan summary"),
      element("p", scan.ai_summary.summary),
    );
    if (scan.ai_summary.top_risks?.length) {
      summary.append(element("h4", "Top risks"));
      const list = element("ul");
      for (const risk of scan.ai_summary.top_risks)
        list.append(element("li", risk));
      summary.append(list);
    }
    if (scan.ai_summary.next_steps?.length) {
      summary.append(element("h4", "Next steps"));
      const list = element("ul");
      for (const step of scan.ai_summary.next_steps)
        list.append(element("li", step));
      summary.append(list);
    }
    summary.append(
      element(
        "small",
        scan.ai_summary.model + " · " + dateTime(scan.ai_summary.generated_at),
        "subtle",
      ),
    );
    box.append(summary);
  }
}
function formatBytes(value) {
  if (value < 1024) return value + " B";
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " KiB";
  return (value / (1024 * 1024)).toFixed(1) + " MiB";
}
function filteredFindings() {
  const search = byId("finding-search").value.trim().toLowerCase();
  const severity = byId("severity-filter").value;
  const status = byId("status-filter").value;
  return (state.report?.findings || []).filter(
    (f) =>
      (!severity || f.severity === severity) &&
      (!status || f.status === status) &&
      (!search ||
        [f.title, f.rule, f.artifact, f.url || "", f.cwe || ""].some((v) =>
          v.toLowerCase().includes(search),
        )),
  );
}
function renderFindings() {
  const findings = filteredFindings();
  const visible = new Set(findings.map((f) => f.id));
  const groups = (state.report?.groups || []).filter((g) =>
    g.finding_ids.some((id) => visible.has(id)),
  );
  const pageSize = 30;
  state.page = Math.min(
    state.page,
    Math.max(0, Math.ceil(groups.length / pageSize) - 1),
  );
  const rows = byId("finding-rows");
  clear(rows);
  for (const group of groups.slice(
    state.page * pageSize,
    (state.page + 1) * pageSize,
  )) {
    const members = findings.filter((f) => f.group_id === group.id);
    const expanded = state.expandedGroups.has(group.id);
    const row = element("tr", null, "group-row");
    const sev = element("td");
    sev.append(badge(group.severity));
    const name = element("td");
    const toggle = element(
      "button",
      (expanded ? "▾  " : "▸  ") + group.title,
      "finding-link group-toggle",
    );
    toggle.setAttribute("aria-expanded", String(expanded));
    toggle.append(
      element("small", group.category + (group.cwe ? " · " + group.cwe : "")),
    );
    toggle.addEventListener("click", () => {
      expanded
        ? state.expandedGroups.delete(group.id)
        : state.expandedGroups.add(group.id);
      renderFindings();
    });
    name.append(toggle);
    const pending = members.filter(
      (f) => f.status === "open" || f.status === "in_review",
    ).length;
    row.append(
      sev,
      name,
      element(
        "td",
        members.length +
          (members.length !== group.count ? " of " + group.count : "") +
          " instances",
      ),
      element("td", pending + " to review", "status-tag"),
    );
    rows.append(row);
    if (!expanded) continue;
    const nestedRow = element("tr", null, "group-content");
    const cell = element("td");
    cell.colSpan = 4;
    const table = element("table", null, "instance-table");
    const head = element("thead");
    const heading = element("tr");
    for (const text of [
      "Occurrence",
      "Evidence location",
      "Verification",
      "Status",
    ])
      heading.append(element("th", text));
    head.append(heading);
    table.append(head);
    const body = element("tbody");
    // Large groups remain bounded in the view; all instances are retained in exports.
    for (const f of members.slice(0, 100)) {
      const instance = element(
        "tr",
        null,
        state.selected === f.id ? "instance-selected" : "",
      );
      const title = element("td");
      const button = element(
        "button",
        (state.selected === f.id ? "▾ " : "▸ ") + f.title,
        "finding-link",
      );
      button.setAttribute("aria-expanded", String(state.selected === f.id));
      button.append(element("small", f.rule + " · " + f.id));
      button.addEventListener("click", () => {
        state.selected = state.selected === f.id ? null : f.id;
        state.detailTab = "description";
        renderFindings();
      });
      title.append(button);
      instance.append(
        title,
        element(
          "td",
          f.artifact +
            (f.line ? ":" + f.line : "") +
            (f.url ? "\n" + f.url : ""),
          "artifact-cell",
        ),
        element("td", words(f.verification), "status-tag"),
        element("td", words(f.status), "status-tag"),
      );
      body.append(instance);
      if (state.selected === f.id) {
        const detailRow = element("tr");
        const detailCell = element("td");
        detailCell.colSpan = 4;
        detailCell.append(findingDetail(f));
        detailRow.append(detailCell);
        body.append(detailRow);
      }
    }
    table.append(body);
    cell.append(table);
    if (members.length > 100)
      cell.append(
        element(
          "p",
          "Showing 100 of " +
            members.length +
            " instances. Narrow the filters or export JSON for the complete group.",
          "footnote",
        ),
      );
    nestedRow.append(cell);
    rows.append(nestedRow);
  }
  byId("finding-empty").hidden = Boolean(findings.length);
  byId("finding-page").textContent =
    groups.length +
    " groups · " +
    findings.length +
    " matching instances" +
    (groups.length > pageSize
      ? " · page " +
        (state.page + 1) +
        " of " +
        Math.ceil(groups.length / pageSize)
      : "");
  byId("prev-page").disabled = state.page === 0;
  byId("next-page").disabled = (state.page + 1) * pageSize >= groups.length;
}
function words(value) {
  return (value || "not verified").replaceAll("_", " ");
}
function findingDetail(f) {
  const panel = element("section", null, "finding-detail");
  const tabs = element("div", null, "detail-tabs");
  tabs.setAttribute("aria-label", "Finding sections");
  for (const [id, name] of [
    ["description", "Description & impact"],
    ["evidence", "Details"],
    ["remediation", "Remediation"],
    ["audit", "Audit & triage"],
  ]) {
    const button = element(
      "button",
      name,
      state.detailTab === id ? "active" : "",
    );
    button.setAttribute("aria-pressed", String(state.detailTab === id));
    button.addEventListener("click", () => {
      state.detailTab = id;
      renderFindings();
    });
    tabs.append(button);
  }
  panel.append(tabs);
  const content = element("div", null, "detail-content");
  const paragraph = (title, text) => {
    content.append(element("h3", title), element("p", text));
  };
  if (state.detailTab === "description") {
    paragraph("Finding description", f.description);
    paragraph("Potential impact", f.impact);
    const badges = element("div", null, "badge-row");
    badges.append(
      badge(f.severity),
      badge(f.confidence + " confidence"),
      badge(words(f.verification)),
    );
    content.append(badges);
  }
  if (state.detailTab === "evidence") {
    paragraph("Observed evidence", f.evidence);
    paragraph(
      "Location",
      f.artifact + (f.line ? ":" + f.line : "") + (f.url ? "\n" + f.url : ""),
    );
    paragraph(
      "Provenance",
      f.source +
        (f.sources?.length > 1
          ? " · also reported by " + f.sources.join(", ")
          : "") +
        " · Rule " +
        f.rule,
    );
    paragraph(
      "Validation",
      words(f.verification) +
        ". This field records a manual decision; imported results and source patterns start unverified.",
    );
    const ai = element(
      "button",
      "Prepare AI advisory preview",
      "button quiet small",
    );
    ai.addEventListener("click", () => prepareAI([f.id]));
    content.append(ai);
    if (f.ai_review) {
      paragraph(
        "AI advisory · " + words(f.ai_review.assessment),
        f.ai_review.reason,
      );
      content.append(
        element(
          "small",
          f.ai_review.model +
            " · " +
            words(f.ai_review.confidence) +
            " confidence · " +
            dateTime(f.ai_review.reviewed_at),
          "subtle",
        ),
      );
    }
  }
  if (state.detailTab === "remediation") {
    paragraph("Recommended review / remediation", f.remediation);
    content.append(element("h3", "References"));
    for (const ref of f.references || []) {
      const url = new URL(ref);
      if (
        url.protocol !== "https:" ||
        !["cheatsheetseries.owasp.org", "owasp.org", "cwe.mitre.org"].includes(
          url.hostname,
        )
      )
        continue;
      const link = element("a", ref, "reference-link");
      link.href = ref;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      content.append(link);
    }
  }
  if (state.detailTab === "audit") {
    const form = element("form");
    form.id = "triage-form";
    const grid = element("div", null, "form-grid");
    for (const [id, title, entries, current] of [
      [
        "detail-status",
        "Review status",
        ["open", "in_review", "accepted_risk", "false_positive", "resolved"],
        f.status,
      ],
      [
        "detail-verification",
        "Manual verification",
        ["not_verified", "verified", "false_positive"],
        f.verification,
      ],
    ]) {
      const label = element("label", title);
      const select = element("select");
      select.id = id;
      for (const value of entries) {
        const option = element("option", words(value));
        option.value = value;
        select.append(option);
      }
      select.value = current;
      label.append(select);
      grid.append(label);
    }
    const label = element("label", "Review note");
    const note = element("textarea");
    note.id = "detail-note";
    note.maxLength = 1000;
    note.rows = 3;
    note.value = f.note || "";
    note.placeholder =
      "Record the evidence and rationale behind your decision.";
    label.append(note);
    const error = element("div", null, "notice error");
    error.id = "triage-error";
    error.hidden = true;
    error.setAttribute("role", "alert");
    const save = element("button", "Save review", "button primary small");
    save.id = "save-triage";
    save.type = "submit";
    form.append(grid, label, error, save);
    form.addEventListener("submit", saveTriage);
    content.append(form, element("h3", "Review history"));
    if (!f.audit?.length)
      content.append(
        element("p", "No review decisions recorded yet.", "subtle"),
      );
    for (const entry of (f.audit || []).slice().reverse()) {
      const item = element("div", null, "audit-entry");
      item.append(
        element(
          "strong",
          words(entry.action) +
            " · " +
            words(entry.status) +
            " · " +
            words(entry.verification),
        ),
        element("small", dateTime(entry.at)),
        element("p", entry.note || "No note recorded."),
      );
      content.append(item);
    }
  }
  panel.append(content);
  return panel;
}
function renderAssets() {
  const search = byId("asset-search").value.trim().toLowerCase();
  const scope = byId("asset-scope").value;
  const assets = (state.report?.assets || []).filter(
    (a) =>
      (!search || a.url.toLowerCase().includes(search)) &&
      (!scope || (scope === "included" ? a.in_scope : !a.in_scope)),
  );
  const rows = byId("asset-rows");
  clear(rows);
  for (const asset of assets.slice(0, 500)) {
    const row = element("tr");
    row.append(
      element("td", asset.url, "artifact-cell"),
      element("td", asset.kind),
      element(
        "td",
        asset.in_scope ? "Included" : "Outside scope",
        "status-tag",
      ),
    );
    rows.append(row);
  }
  byId("asset-empty").hidden = Boolean(assets.length);
  byId("asset-count").textContent =
    "Showing " +
    Math.min(500, assets.length) +
    " of " +
    assets.length +
    " observed assets. Export JSON for the complete inventory.";
}
function renderVulns() {
  const advisories = state.report?.advisories || [];
  const search = byId("vuln-search").value.trim().toLowerCase();
  const severity = byId("vuln-severity").value;
  const filtered = advisories.filter(
    (item) =>
      (!severity || item.severity === severity) &&
      (!search ||
        [
          item.id,
          item.title,
          item.library,
          (item.aliases || []).join(" "),
          item.summary || "",
        ].some((value) => String(value).toLowerCase().includes(search))),
  );
  const rows = byId("vuln-rows");
  clear(rows);
  for (const item of filtered.slice(0, 1000)) {
    const row = element("tr");
    const sev = element("td");
    sev.append(badge(item.severity));
    const advisory = element("td");
    advisory.append(element("strong", item.title));
    const link = element("a", item.id, "reference-link");
    link.href = item.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    advisory.append(
      element("small", item.source.toUpperCase() + " · "),
      link,
      element(
        "small",
        (item.cwe ? " · " + item.cwe : "") +
          (item.score ? " · CVSS " + item.score : ""),
      ),
    );
    if (item.summary) advisory.append(element("p", item.summary, "footnote"));
    row.append(
      sev,
      advisory,
      element("td", item.library + " " + item.version, "artifact-cell"),
      element("td", item.fixed || "—", "status-tag"),
    );
    rows.append(row);
  }
  byId("vuln-empty").hidden = Boolean(filtered.length);
  const libraries = state.report?.scan?.libraries || [];
  const container = byId("vuln-libraries");
  clear(container);
  if (libraries.length) {
    container.append(
      element("h2", "Detected libraries"),
      element(
        "p",
        libraries.length +
          " versioned libraries were detected in responses or exposed manifests.",
        "section-note",
      ),
    );
    const chips = element("div", null, "scope-chips");
    for (const library of libraries.slice(0, 100))
      chips.append(
        element(
          "span",
          library.name +
            " " +
            library.version +
            (library.ecosystem ? " · " + library.ecosystem : ""),
          "scope-chip",
        ),
      );
    container.append(chips);
  }
}

function renderDependencies() {
  const values = state.report?.dependencies || [];
  const rows = byId("dependency-rows");
  clear(rows);
  for (const dependency of values.slice(0, 1000)) {
    const row = element("tr");
    row.append(
      element("td", dependency.name),
      element("td", dependency.version, "artifact-cell"),
      element("td", dependency.source, "artifact-cell"),
    );
    rows.append(row);
  }
  byId("dependency-empty").hidden = Boolean(values.length);
}
function renderMeta() {
  byId("version").textContent = "v" + state.meta.version;
  const plan = byId("plan-list");
  clear(plan);
  state.meta.checklist.forEach((item, index) => {
    const card = element("article", null, "plan-card");
    card.append(
      element(
        "div",
        String(index + 1).padStart(2, "0") + " / " + item.stage.toUpperCase(),
        "plan-step",
      ),
      element("p", item.task),
      element("small", "Evidence · " + item.evidence),
    );
    plan.append(card);
  });
  clear(byId("rule-list"));
  for (const rule of state.meta.rules) {
    const card = element("article", null, "rule-card");
    card.append(
      badge(rule.severity),
      element("h3", rule.title),
      element("code", rule.id),
    );
    byId("rule-list").append(card);
  }
}
function openAnalysis() {
  notice("analysis-error", "");
  const run =
    state.view === "live" && state.run
      ? state.run
      : state.runs.find((value) => value.id === state.meta?.current_run);
  const sample = !run || run.mode === "sample";
  byId("analysis-mode").value =
    run?.mode === "evidence" ? "evidence" : "local-lab";
  byId("project-name").value = sample ? "Juice Shop local check" : run.name;
  if (run?.target) byId("lab-url").value = run.target;
  if (state.report && !sample) {
    byId("include-hosts").value = state.report.scope.include.join("\n");
    byId("exclude-hosts").value = (state.report.scope.exclude || []).join("\n");
  }
  selectFiles([]);
  byId("artifact-files").value = "";
  updateAnalysisMode();
  byId("analysis-dialog").showModal();
}
function selectFiles(files) {
  const values = Array.from(files);
  const maxFile = state.meta?.limits.file_bytes || 8 * 1024 * 1024;
  if (
    values.length > 256 ||
    values.some((f) => f.size > maxFile) ||
    values.reduce((sum, f) => sum + f.size, 0) > 32 * 1024 * 1024
  ) {
    notice("analysis-error", "Evidence exceeds the file count or size limits.");
    return;
  }
  state.files = values;
  byId("drop-title").textContent = values.length
    ? values.length +
      " evidence file" +
      (values.length === 1 ? "" : "s") +
      " selected"
    : "Choose evidence files or drop them here";
  byId("file-description").textContent = values.length
    ? values
        .slice(0, 4)
        .map((f) => f.name)
        .join(" · ") + (values.length > 4 ? " · …" : "")
    : "Up to 256 files · 8 MiB per file · 32 MiB total";
  notice("analysis-error", "");
}
function hostList(value) {
  return value
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter(Boolean);
}
async function analyzeEvidence(event) {
  event.preventDefault();
  notice("analysis-error", "");
  const mode = byId("analysis-mode").value;
  if (mode === "evidence" && !state.files.length) {
    notice("analysis-error", "Choose at least one evidence file.");
    return;
  }
  let base = byId(mode === "local-lab" ? "lab-url" : "base-url").value.trim();
  let included = hostList(byId("include-hosts").value);
  if (mode === "local-lab") {
    try {
      included = [
        new URL(base).hostname.replaceAll("[", "").replaceAll("]", ""),
      ];
    } catch {
      notice("analysis-error", "Enter a valid local Juice Shop URL.");
      return;
    }
  }
  const scope = {
    name: byId("project-name").value.trim(),
    include: included,
    exclude: mode === "local-lab" ? [] : hostList(byId("exclude-hosts").value),
  };
  const form = new FormData();
  form.append("scope", JSON.stringify(scope));
  form.append("base_url", base);
  form.append("mode", mode);
  for (const file of state.files) form.append("files", file, file.name);
  byId("analyze-submit").disabled = true;
  byId("analyze-submit").textContent = "Analyzing evidence…";
  try {
    const run = await jsonAPI("/api/jobs", {
      method: "POST",
      body: form,
    });
    state.runID = run.id;
    state.run = run;
    byId("analysis-dialog").close();
    navigate("live");
    await refreshRuns();
    toast("Analysis started.");
  } catch (error) {
    notice("analysis-error", error.message);
  } finally {
    byId("analyze-submit").disabled = false;
    updateAnalysisMode();
  }
}
function openFinding(id) {
  const finding = state.report?.findings.find((f) => f.id === id);
  if (!finding) return;
  state.selected = id;
  state.detailTab = "description";
  state.expandedGroups.add(finding.group_id);
  for (const field of ["finding-search", "severity-filter", "status-filter"])
    byId(field).value = "";
  state.page = Math.floor(
    (state.report.groups || []).findIndex((g) => g.id === finding.group_id) /
      30,
  );
  navigate("findings");
  byId("triage-form")?.scrollIntoView({ block: "nearest" });
}
async function saveTriage(event) {
  event.preventDefault();
  byId("save-triage").disabled = true;
  try {
    const report = await jsonAPI("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: state.selected,
        status: byId("detail-status").value,
        verification: byId("detail-verification").value,
        note: byId("detail-note").value,
      }),
    });
    setReport(report);
    toast(
      state.meta?.autosave
        ? "Review decision saved locally."
        : "Review decision saved. Export JSON to keep the workspace.",
    );
  } catch (error) {
    notice("triage-error", error.message);
  } finally {
    if (byId("save-triage")) byId("save-triage").disabled = false;
  }
}
async function exportReport(format) {
  byId("export-menu").hidden = true;
  try {
    const response = await api(
      "/api/export?format=" + encodeURIComponent(format),
    );
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = element("a");
    link.href = url;
    link.download = "scannator-report." + format;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  } catch (error) {
    notice("global-error", error.message);
  }
}
async function loadReport(file) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) {
    notice("global-error", "Report exceeds 32 MiB limit.");
    return;
  }
  try {
    const report = await jsonAPI("/api/load", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: file,
    });
    setReport(report);
    await refreshRuns();
    navigate("overview");
    notice("global-error", "");
    toast("Workspace opened.");
  } catch (error) {
    notice("global-error", error.message);
  }
}
for (const button of document.querySelectorAll("[data-view]"))
  button.addEventListener("click", () => navigate(button.dataset.view));
for (const button of document.querySelectorAll("[data-jump]"))
  button.addEventListener("click", () => navigate(button.dataset.jump));
for (const button of document.querySelectorAll(".close-dialog"))
  button.addEventListener("click", () => button.closest("dialog").close());
for (const id of ["new-analysis", "empty-analyze"])
  byId(id).addEventListener("click", openAnalysis);
for (const id of ["finding-search", "severity-filter", "status-filter"])
  byId(id).addEventListener("input", () => {
    state.page = 0;
    renderFindings();
  });
for (const id of ["asset-search", "asset-scope"])
  byId(id).addEventListener("input", renderAssets);
for (const id of ["vuln-search", "vuln-severity"])
  byId(id).addEventListener("input", renderVulns);
byId("prev-page").addEventListener("click", () => {
  state.page--;
  renderFindings();
});
byId("next-page").addEventListener("click", () => {
  state.page++;
  renderFindings();
});
byId("artifact-files").addEventListener("change", (event) =>
  selectFiles(event.target.files),
);
byId("analysis-form").addEventListener("submit", analyzeEvidence);
byId("new-scan").addEventListener("click", openScan);
byId("empty-scan").addEventListener("click", openScan);
byId("scan-form").addEventListener("submit", reviewScanPlan);
byId("scan-plan-confirm").addEventListener("click", confirmScan);
byId("summarize-run").addEventListener("click", summarizeRun);

byId("open-report").addEventListener("click", () =>
  byId("report-file").click(),
);
byId("report-file").addEventListener("change", (event) =>
  loadReport(event.target.files[0]),
);
byId("export-toggle").addEventListener("click", () => {
  byId("export-menu").hidden = !byId("export-menu").hidden;
});
for (const button of document.querySelectorAll("[data-export]"))
  button.addEventListener("click", () => exportReport(button.dataset.export));
document.addEventListener("click", (event) => {
  if (!event.target.closest(".export-wrap")) byId("export-menu").hidden = true;
});
const drop = byId("drop-zone");
drop.addEventListener("dragover", (event) => {
  event.preventDefault();
  drop.classList.add("dragging");
});
drop.addEventListener("dragleave", () => drop.classList.remove("dragging"));
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  drop.classList.remove("dragging");
  selectFiles(event.dataTransfer.files);
});
byId("demo").addEventListener("click", async () => {
  byId("demo").disabled = true;
  try {
    setReport(await jsonAPI("/api/demo", { method: "POST" }));
    await refreshRuns();
    navigate("overview");
  } catch (error) {
    notice("global-error", error.message);
  } finally {
    byId("demo").disabled = false;
  }
});
async function start() {
  try {
    state.meta = await jsonAPI("/api/meta");
    renderMeta();
    setReport(await jsonAPI("/api/report"));
    await refreshRuns();
    await loadAISettings();
    loadScanTools(true).catch(() => {});
    pollRuns();
  } catch (error) {
    notice("global-error", error.message);
  }
}
start();

function renderDNS() {
  const records = state.report?.dns_records || [];
  const rows = byId("dns-rows");
  clear(rows);
  for (const record of records.slice(0, 1000)) {
    const row = element("tr");
    row.append(
      element("td", record.name, "artifact-cell"),
      element("td", record.type),
      element("td", record.value, "artifact-cell"),
      element("td", record.ttl),
    );
    rows.append(row);
  }
  byId("dns-empty").hidden = Boolean(records.length);
}

function dateTime(value) {
  if (!value || value.startsWith("0001-")) return "—";
  return new Date(value).toLocaleString();
}
function running(run) {
  return ["running", "queued", "cancelling"].includes(run?.status);
}
async function refreshRuns() {
  const [meta, runs] = await Promise.all([
    jsonAPI("/api/meta"),
    jsonAPI("/api/runs"),
  ]);
  const previous = state.meta?.current_run;
  state.meta = meta;
  state.runs = runs;
  byId("live-dot").hidden = !meta.active_run;
  if (!state.runID)
    state.runID = meta.active_run || meta.current_run || runs[0]?.id;
  if (state.runID) {
    state.run = runs.find((run) => run.id === state.runID) || null;
    if (!state.run) state.runID = null;
  }
  renderWorkspaceContext();
  if (meta.current_run && previous !== meta.current_run)
    setReport(await jsonAPI("/api/report"));
  if (["live", "runs", "tools"].includes(state.view)) renderView();
}
async function pollRuns() {
  try {
    await refreshRuns();
  } catch (error) {
    notice("global-error", error.message);
  }
  setTimeout(
    pollRuns,
    state.meta?.active_run || running(state.run) ? 600 : 4000,
  );
}
function renderRun() {
  const run = state.run;
  byId("run-empty").hidden = Boolean(run);
  byId("run-detail").hidden = !run;
  if (!run) return;
  byId("run-name").textContent = run.name;
  byId("run-mode").textContent =
    words(run.mode).toUpperCase() + " · " + run.id.slice(0, 12);
  byId("run-status").textContent = words(run.status);
  byId("run-status").className = "pill state-" + run.status;
  byId("run-time").textContent =
    "Started " +
    dateTime(run.started_at) +
    (run.finished_at && !run.finished_at.startsWith("0001-")
      ? " · Finished " + dateTime(run.finished_at)
      : "") +
    (run.target ? " · Target " + run.target : "");
  byId("run-progress-bar").style.width =
    (run.total ? Math.min(100, (run.processed / run.total) * 100) : 0) + "%";
  byId("run-summary").textContent =
    run.processed +
    " / " +
    run.total +
    " artifacts processed · " +
    run.findings +
    " findings · " +
    run.modules.filter(
      (m) => m.state === "completed" || m.state === "completed_with_errors",
    ).length +
    " modules completed";
  byId("cancel-run").hidden = !running(run);
  byId("cancel-run").disabled = run.status === "cancelling";
  byId("select-run").hidden = !["completed", "completed_with_errors"].includes(
    run.status,
  );
  byId("summarize-run").hidden = !(
    run.mode === "active-scan" &&
    ["completed", "completed_with_errors"].includes(run.status) &&
    state.ai?.enabled
  );
  notice("run-error", run.error || "");
  const grid = byId("module-grid");
  clear(grid);
  for (const module of run.modules) {
    const normalized = moduleState(module, run);
    grid.append(moduleCard(normalized, normalized.state));
  }
  const events = byId("event-list");
  clear(events);
  for (const event of (run.events || []).slice().reverse()) {
    const line = element("div", null, "event-row");
    const module = state.meta.modules.find((m) => m.id === event.module_id);
    line.append(
      element("time", new Date(event.at).toLocaleTimeString()),
      element("span", words(event.state), "event-state state-" + event.state),
      element("div", null),
    );
    line.lastChild.append(
      element("strong", module?.name || event.module_id),
      element("small", event.detail),
    );
    events.append(line);
  }
  if (!run.events?.length)
    events.append(
      element(
        "p",
        "This report was opened without a live execution timeline.",
        "section-note",
      ),
    );
  byId("event-count").textContent =
    Math.min(150, run.events?.length || 0) + " recent events";
}
function moduleCard(module, status) {
  const card = element(
    "article",
    null,
    "module-card state-" + status.replaceAll(" ", "_"),
  );
  const head = element("div", null, "module-top");
  head.append(
    element("span", module.kind.toUpperCase(), "eyebrow"),
    element("span", words(status), "module-state"),
  );
  card.append(
    head,
    element("h3", module.name),
    element("p", module.description),
  );
  if (module.detail)
    card.append(element("small", module.detail, "module-detail"));
  if (module.completed)
    card.append(
      element(
        "small",
        module.completed +
          " completed operation" +
          (module.completed === 1 ? "" : "s"),
        "subtle",
      ),
    );
  return card;
}
function renderRuns() {
  const list = byId("run-list");
  clear(list);
  byId("history-empty").hidden = Boolean(state.runs.length);
  for (const run of state.runs) {
    const button = element("button", null, "run-row");
    const title = element("div");
    title.append(
      element("strong", run.name),
      element("small", dateTime(run.started_at) + " · " + words(run.mode)),
    );
    button.append(
      element("span", "▤", "run-icon"),
      title,
      element("span", run.findings + " findings", "subtle"),
      element("span", words(run.status), "pill state-" + run.status),
      element("span", "→"),
    );
    button.addEventListener("click", () => {
      state.runID = run.id;
      state.run = run;
      navigate("live");
    });
    list.append(button);
  }
}
function renderTools() {
  const list = byId("tool-list");
  clear(list);
  const selected = state.runs.find((run) => run.id === state.meta.current_run);
  for (const module of state.meta.modules) {
    const used = selected?.modules.find((value) => value.id === module.id);
    let status =
      module.kind === "importer"
        ? "import ready"
        : module.kind === "optional"
          ? state.ai?.enabled
            ? "configured"
            : "setup required"
          : module.kind === "active" || module.kind === "external"
            ? "active scan"
            : "ready";
    let detail =
      module.kind === "importer"
        ? "Accepts existing Nuclei JSONL and SARIF. No scanner executable is launched."
        : module.kind === "external"
          ? "Requires a matching binary on PATH. Results are parsed into unverified findings."
          : "";
    if (used) {
      const normalized = moduleState(used, selected);
      detail +=
        (detail ? " " : "") +
        "Selected run: " +
        words(normalized.state) +
        ". " +
        (normalized.detail || "");
    }
    list.append(moduleCard({ ...module, detail }, status));
  }
  const external = byId("external-tool-list");
  clear(external);
  const tools = state.scanTools?.tools || [];
  const available = tools.filter((tool) => tool.available).length;
  byId("external-tool-note").textContent =
    available + " of " + tools.length + " adapters available";
  for (const tool of tools) {
    const card = element(
      "article",
      null,
      "module-card " + (tool.available ? "state-completed" : "state-not_run"),
    );
    const head = element("div", null, "module-top");
    head.append(
      element("span", tool.category.toUpperCase(), "eyebrow"),
      element(
        "span",
        tool.available ? "available" : "not installed",
        "module-state",
      ),
    );
    card.append(head, element("h3", tool.name), element("p", tool.description));
    if (tool.available)
      card.append(
        element(
          "small",
          tool.path + (tool.version ? " · " + tool.version : ""),
          "module-detail",
        ),
      );
    if (tool.intrusive)
      card.append(element("small", "Intrusive · select explicitly", "subtle"));
    external.append(card);
  }
}
function moduleState(module, run) {
  if (module.state !== "skipped") return module;
  const sample = ["sample", "import", "opened-report", "restored"].includes(
    run.mode,
  );
  return {
    ...module,
    state: sample ? "not_run" : "not_applicable",
    detail:
      module.detail ||
      (sample
        ? "Opened report; no live execution was recorded."
        : "No matching evidence was supplied for this module."),
  };
}
async function selectRun() {
  if (!state.runID) return;
  try {
    const report = await jsonAPI("/api/runs/" + state.runID + "/select", {
      method: "POST",
    });
    setReport(report);
    await refreshRuns();
    navigate("findings");
  } catch (error) {
    notice("global-error", error.message);
  }
}
async function loadAISettings() {
  state.ai = await jsonAPI("/api/ai/settings");
  const settings = state.ai;
  byId("ai-enabled").checked = settings.enabled;
  byId("ai-provider").value = settings.provider || "codex-sdk";
  byId("ai-endpoint").value = settings.endpoint || "";
  byId("ai-model").value = settings.model || "default";
  byId("ai-key").value = "";
  byId("ai-clear-key").checked = false;
  byId("ai-clear-key-row").hidden = !settings.has_key;
  updateAIProviderFields();
  byId("ai-state").textContent = settings.enabled
    ? "Enabled for this session"
    : "Off";
  if (byId("scan-ai-plan")) {
    byId("scan-ai-plan").checked = settings.enabled;
    byId("scan-ai-plan").disabled = !settings.enabled;
  }
  byId("ai-key-state").textContent =
    (settings.has_key ? "API key held in memory. " : "") +
    "AI is off after restart. Settings and keys are never saved in reports.";
  byId("workspace-mode").textContent = state.meta.autosave
    ? "Reports, history and triage are saved locally in your selected workspace file. AI settings are memory-only."
    : "This session is kept in memory. Export JSON to retain a report, or start the CLI with --workspace for local autosave.";
}
async function prepareAI(ids) {
  try {
    if (!state.ai?.enabled) {
      navigate("settings");
      toast("Configure and enable a provider before requesting advice.");
      return;
    }
    state.preview = await jsonAPI("/api/ai/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    byId("ai-destination").textContent = state.preview.destination;
    byId("ai-payload").textContent = JSON.stringify(
      state.preview.payload,
      null,
      2,
    );
    notice("ai-review-error", "");
    byId("ai-preview-dialog").showModal();
  } catch (error) {
    notice("global-error", error.message);
  }
}
byId("ai-settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  notice("ai-settings-error", "");
  try {
    await jsonAPI("/api/ai/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(aiFormSettings()),
    });
    await loadAISettings();
    toast("Session settings saved.");
  } catch (error) {
    notice("ai-settings-error", error.message);
  }
});
byId("ai-confirm").addEventListener("click", async () => {
  byId("ai-confirm").disabled = true;
  byId("ai-confirm").textContent = "Requesting advice…";
  try {
    const report = await jsonAPI("/api/ai/review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        preview_id: state.preview.id,
        confirm_send: true,
      }),
    });
    setReport(report);
    byId("ai-preview-dialog").close();
    toast("AI advice added. Manual verification remains unchanged.");
  } catch (error) {
    notice(
      "ai-review-error",
      error.message + " Prepare a new preview before retrying.",
    );
  } finally {
    byId("ai-confirm").disabled = false;
    byId("ai-confirm").textContent = "Send approved summary";
  }
});
byId("cancel-run").addEventListener("click", async () => {
  try {
    await jsonAPI("/api/runs/" + state.runID + "/cancel", { method: "POST" });
    await refreshRuns();
  } catch (error) {
    notice("global-error", error.message);
  }
});
byId("select-run").addEventListener("click", selectRun);
for (const button of document.querySelectorAll("[data-start]"))
  button.addEventListener("click", openAnalysis);

function updateAnalysisMode() {
  const lab = byId("analysis-mode").value === "local-lab";
  byId("lab-controls").hidden = !lab;
  byId("lab-url").required = lab;
  byId("include-hosts").required = !lab;
  for (const field of document.querySelectorAll(".offline-field"))
    field.hidden = lab;
  byId("analysis-mode-note").textContent = lab
    ? "One real local HTTP response will be captured. Additional source files are optional."
    : "Selected files are inspected as data; no URL is fetched.";
  byId("analyze-submit").textContent = lab
    ? "Run local lab check →"
    : "Analyze saved evidence →";
  if (!byId("project-name").value)
    byId("project-name").value = lab
      ? "Juice Shop local check"
      : "Application evidence review";
}
async function loadScanTools(force) {
  if (state.scanTools && !force) return state.scanTools;
  state.scanTools = await jsonAPI("/api/scan/tools");
  renderScanToolOptions();
  if (state.view === "tools") renderTools();
  return state.scanTools;
}
function renderScanToolOptions() {
  const box = byId("scan-tools");
  if (!box) return;
  clear(box);
  const tools = state.scanTools?.tools || [];
  const defaults = new Set(state.scanTools?.default_tools || []);
  const available = tools.filter((tool) => tool.available);
  byId("scan-tools-state").textContent =
    available.length + " of " + tools.length + " available";
  for (const tool of tools) {
    const label = element("label", null, "scan-tool");
    const input = element("input");
    input.type = "checkbox";
    input.dataset.toolId = tool.id;
    input.checked = tool.available && defaults.has(tool.id);
    input.disabled = !tool.available;
    const text = element("span");
    text.append(
      element("strong", tool.name),
      element(
        "small",
        tool.available
          ? (tool.version || "installed") +
              (tool.intrusive ? " · intrusive" : "")
          : "not installed",
      ),
    );
    label.append(input, text);
    box.append(label);
  }
}
function openScan() {
  notice("scan-error", "");
  const scan = state.report?.scan;
  byId("scan-target").value =
    scan?.target || (state.run?.mode === "local-lab" && state.run.target) || "";
  byId("scan-project").value = scan?.host || state.report?.project || "";
  byId("scan-profile").value = scan?.profile || "standard";
  byId("scan-requests").value = "";
  byId("scan-pages").value = "";
  byId("scan-ports").value = "";
  byId("scan-mod-dns").checked = true;
  byId("scan-mod-ports").checked = true;
  byId("scan-mod-http").checked = true;
  byId("scan-mod-tls").checked = true;
  byId("scan-mod-tech").checked = true;
  byId("scan-mod-content").checked = true;
  byId("scan-mod-external").checked = true;
  byId("scan-mod-vuln").checked = true;
  byId("scan-ai-plan").checked = Boolean(state.ai?.enabled);
  byId("scan-ai-plan").disabled = !state.ai?.enabled;
  loadScanTools()
    .then(renderScanToolOptions)
    .catch((error) => notice("scan-error", error.message));
  byId("scan-dialog").showModal();
}
function scanModuleSelections() {
  const modules = [];
  for (const [id, key] of [
    ["scan-mod-dns", "dns"],
    ["scan-mod-ports", "ports"],
    ["scan-mod-http", "http"],
    ["scan-mod-tls", "tls"],
    ["scan-mod-tech", "tech"],
    ["scan-mod-content", "content"],
    ["scan-mod-external", "external"],
    ["scan-mod-vuln", "vuln"],
  ])
    if (byId(id).checked) modules.push(key);
  return modules;
}
function selectedScanTools() {
  if (!byId("scan-mod-external").checked) return [];
  return Array.from(document.querySelectorAll("[data-tool-id]"))
    .filter((input) => input.checked && !input.disabled)
    .map((input) => input.dataset.toolId);
}
function scanRequestFromForm() {
  const ports = byId("scan-ports")
    .value.split(/[\s,]+/)
    .map((value) => value.trim())
    .filter(Boolean)
    .map((value) => Number(value));
  if (
    ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)
  ) {
    throw new Error("Ports must be whole numbers between 1 and 65535.");
  }
  const request = {
    target: byId("scan-target").value.trim(),
    project: byId("scan-project").value.trim(),
    profile: byId("scan-profile").value,
    modules: scanModuleSelections(),
    tools: selectedScanTools(),
    use_ai: byId("scan-ai-plan").checked && Boolean(state.ai?.enabled),
  };
  if (ports.length) request.ports = ports;
  const requests = Number(byId("scan-requests").value);
  if (requests) request.max_requests = requests;
  const pages = Number(byId("scan-pages").value);
  if (pages) request.max_pages = pages;
  return request;
}
async function reviewScanPlan(event) {
  event.preventDefault();
  notice("scan-error", "");
  let request;
  try {
    request = scanRequestFromForm();
  } catch (error) {
    notice("scan-error", error.message);
    return;
  }
  if (!request.target) {
    notice("scan-error", "Enter the target URL to scan.");
    return;
  }
  if (!request.modules.length) {
    notice("scan-error", "Select at least one scan module.");
    return;
  }
  byId("scan-review-submit").disabled = true;
  byId("scan-review-submit").textContent = request.use_ai
    ? "Asking the model…"
    : "Preparing plan…";
  try {
    const response = await jsonAPI("/api/scan/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
    });
    state.scanRequest = request;
    state.scanPlan = response;
    renderScanPlan(response);
    byId("scan-dialog").close();
    byId("scan-plan-dialog").showModal();
  } catch (error) {
    notice("scan-error", error.message);
  } finally {
    byId("scan-review-submit").disabled = false;
    byId("scan-review-submit").textContent = "Review plan →";
  }
}
function planBadgeClass(verdict) {
  return verdict === "proceed"
    ? "badge low"
    : verdict === "hold"
      ? "badge critical"
      : "badge medium";
}
function renderScanPlan(response) {
  const plan = response.plan;
  const body = byId("scan-plan-body");
  clear(body);
  const top = element("div", null, "scan-plan-top");
  top.append(
    element(
      "span",
      "Local plan: " + words(plan.verdict),
      planBadgeClass(plan.verdict),
    ),
  );
  if (response.ai)
    top.append(
      element(
        "span",
        "AI review: " + words(response.ai.verdict),
        planBadgeClass(response.ai.verdict),
      ),
    );
  body.append(top);
  if (response.ai) {
    const section = element("div", null, "scan-ai-plan");
    section.append(
      element("h3", "LLM preflight review · " + response.ai.model),
      element("p", response.ai.summary),
    );
    if (response.ai.recommendations?.length) {
      section.append(element("h4", "Recommendations"));
      const list = element("ul");
      for (const item of response.ai.recommendations)
        list.append(element("li", item));
      section.append(list);
    }
    if (response.ai.steps?.length) {
      section.append(element("h4", "Suggested steps"));
      const list = element("ol");
      for (const item of response.ai.steps) list.append(element("li", item));
      section.append(list);
    }
    body.append(section);
  } else if (response.ai_error) {
    body.append(
      element(
        "p",
        "AI review failed: " + response.ai_error + " The local plan is shown.",
        "notice warning",
      ),
    );
  }
  const facts = element("div", null, "scan-facts");
  for (const [label, value] of [
    ["Target", plan.target],
    ["Host", plan.host],
    ["Profile", words(plan.profile)],
    ["Estimated requests", plan.estimated_requests],
    ["TCP ports", plan.port_count],
    ["Content paths", plan.content_path_count],
  ]) {
    const item = element("div", null, "scan-fact");
    item.append(
      element("small", label, "scan-fact-label"),
      element("strong", value, "scan-fact-value"),
    );
    facts.append(item);
  }
  body.append(facts);
  body.append(element("h4", "Modules"));
  const modules = element("div", null, "scope-chips");
  for (const module of plan.modules || [])
    modules.append(element("span", module, "scope-chip"));
  body.append(modules);
  if ((plan.tools || []).length) {
    body.append(element("h4", "External tools"));
    const tools = element("div", null, "scope-chips");
    for (const tool of plan.tools || [])
      tools.append(element("span", tool, "scope-chip"));
    body.append(tools);
  }
  body.append(element("h4", "Notes"));
  const notes = element("ul", null, "scan-plan-notes");
  for (const note of plan.notes) notes.append(element("li", note));
  body.append(notes);
  if (response.ai?.verdict === "hold") {
    body.append(
      element(
        "p",
        "The model recommends holding. Confirm scope and authorization before starting.",
        "notice warning",
      ),
    );
  }
}
async function confirmScan() {
  if (!state.scanRequest) return;
  notice("scan-plan-error", "");
  byId("scan-plan-confirm").disabled = true;
  byId("scan-plan-confirm").textContent = "Starting scan…";
  try {
    const run = await jsonAPI("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...state.scanRequest, confirm: true }),
    });
    state.runID = run.id;
    state.run = run;
    byId("scan-plan-dialog").close();
    navigate("live");
    await refreshRuns();
    toast("Active scan started. Requests are now being sent.");
  } catch (error) {
    notice("scan-plan-error", error.message);
  } finally {
    byId("scan-plan-confirm").disabled = false;
    byId("scan-plan-confirm").textContent = "Authorize & start scan →";
  }
}
async function summarizeRun() {
  if (!state.runID) return;
  byId("summarize-run").disabled = true;
  try {
    const report = await jsonAPI("/api/ai/scan-summary", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm_send: true }),
    });
    setReport(report);
    toast("AI scan summary added.");
    await refreshRuns();
    navigate("overview");
  } catch (error) {
    notice("global-error", error.message);
  } finally {
    byId("summarize-run").disabled = false;
  }
}
function aiFormSettings() {
  return {
    enabled: byId("ai-enabled").checked,
    provider: byId("ai-provider").value,
    endpoint: byId("ai-endpoint").value.trim(),
    model: byId("ai-model").value.trim(),
    api_key: byId("ai-key").value,
    clear_key: byId("ai-clear-key").checked,
  };
}
function aiDraftChanged() {
  byId("ai-test-state").textContent = "Not tested";
  byId("ai-test-result").textContent =
    "Settings changed. Test this configuration before using it.";
  byId("ai-test-result")
    .closest(".connection-panel")
    .classList.remove("success", "failure");
}
async function testAIConnection(runModel) {
  const connection = byId("ai-test-connection"),
    model = byId("ai-test-model");
  connection.disabled = true;
  model.disabled = true;
  byId("ai-test-state").textContent = runModel
    ? "Testing model…"
    : "Connecting…";
  byId("ai-test-result").textContent = runModel
    ? "Sending one synthetic indicator. No project data is included."
    : "Checking endpoint, authentication and model discovery…";
  const panel = byId("ai-test-result").closest(".connection-panel");
  panel.classList.remove("success", "failure");
  try {
    const result = await jsonAPI("/api/ai/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ settings: aiFormSettings(), run_model: runModel }),
    });
    byId("ai-test-state").textContent = runModel
      ? "Model response passed"
      : "Connection passed";
    byId("ai-test-result").textContent =
      result.message + " (" + result.elapsed_ms + " ms)";
    panel.classList.add("success");
  } catch (error) {
    byId("ai-test-state").textContent = "Test failed";
    byId("ai-test-result").textContent = error.message;
    panel.classList.add("failure");
  } finally {
    connection.disabled = false;
    model.disabled = false;
  }
}
byId("analysis-mode").addEventListener("change", updateAnalysisMode);
byId("ai-provider").addEventListener("change", () => {
  const sdk = ["codex-sdk", "claude-sdk"].includes(byId("ai-provider").value);
  byId("ai-model").placeholder = sdk
    ? "default or a model available in your CLI"
    : "Installed or provider model name";
  if (sdk && !byId("ai-model").value) byId("ai-model").value = "default";
  aiDraftChanged();
});
for (const id of ["ai-endpoint", "ai-model", "ai-key"])
  byId(id).addEventListener("input", aiDraftChanged);
byId("ai-test-connection").addEventListener("click", () =>
  testAIConnection(false),
);
byId("ai-test-model").addEventListener("click", () => testAIConnection(true));

function updateAIProviderFields() {
  const provider = byId("ai-provider").value;
  const sdk = ["codex-sdk", "claude-sdk"].includes(provider);
  byId("ai-key-label").textContent = sdk ? "Bridge session key" : "API key";
  byId("ai-key-optional").textContent = sdk ? "required" : "optional";
  byId("ai-endpoint-label").textContent = sdk
    ? "Local bridge URL"
    : "Provider base URL";
  byId("ai-provider-help").textContent = sdk
    ? "Start the matching SDK bridge, then copy its endpoint and session_key here. The bridge session key is separate from your provider login. Connection testing does not enable AI."
    : "Enter your provider endpoint and model, then test the connection before enabling review.";
}
byId("ai-provider").addEventListener("change", updateAIProviderFields);

byId("ai-clear-key").addEventListener("change", aiDraftChanged);
