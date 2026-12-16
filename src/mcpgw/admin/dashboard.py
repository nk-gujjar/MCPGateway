"""Read-only Admin UI HTML generator following semantic tables & strict XSS hygiene."""

from __future__ import annotations

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>mcpgw Admin Dashboard</title>
  <style nonce="__NONCE__">
    :root {
      color-scheme: light dark;
      --bg: #0f172a;
      --card: #1e293b;
      --fg: #f8fafc;
      --muted: #94a3b8;
      --border: #334155;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --bad: #ef4444;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f8fafc;
        --card: #ffffff;
        --fg: #0f172a;
        --muted: #475569;
        --border: #cbd5e1;
        --accent: #0284c7;
        --ok: #15803d;
        --warn: #b45309;
        --bad: #b91c1c;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--fg);
      line-height: 1.5;
      padding: 1.25rem;
    }
    header, main { max-inline-size: 76rem; margin-inline: auto; }
    header {
      display: flex; flex-wrap: wrap; gap: 1rem;
      justify-content: space-between; align-items: center;
      margin-block-end: 1.5rem; padding-block-end: 1rem;
      border-block-end: 1px solid var(--border);
    }
    h1 { margin: 0; font-size: 1.35rem; }
    .controls { display: flex; gap: 0.5rem; align-items: center; }
    input[type="password"], button {
      font: inherit; padding: 0.45rem 0.7rem;
      border-radius: 0.375rem; border: 1px solid var(--border);
      background: var(--card); color: var(--fg);
    }
    button { background: var(--accent); color: #fff; border-color: transparent; cursor: pointer; }
    .cards {
      display: grid; gap: 0.75rem;
      grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
      margin-block-end: 1.5rem;
    }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 0.5rem; padding: 0.9rem;
    }
    .card-label { font-size: 0.8rem; color: var(--muted); }
    .card-value { font-size: 1.4rem; font-weight: 600; margin-block-start: 0.25rem; }
    section { margin-block-end: 1.5rem; }
    h2 { font-size: 1.05rem; margin-block: 0 0.5rem; }
    .table-wrapper {
      overflow: auto; max-inline-size: 100%; max-block-size: 24rem;
      border: 1px solid var(--border); border-radius: 0.5rem;
      background: var(--card); container-type: inline-size;
    }
    table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.875rem; }
    thead th {
      position: sticky; inset-block-start: 0; z-index: 1;
      background: var(--card); border-block-end: 1px solid var(--border);
      text-align: left; padding: 0.6rem 0.75rem; color: var(--muted);
    }
    tbody td, tbody th {
      padding: 0.55rem 0.75rem; border-block-end: 1px solid var(--border);
      text-align: left; font-weight: 400;
    }
    @container (width < 560px) {
      table, thead, tbody, tr, th, td { display: block; }
      thead { display: none; }
      tr { border-block-end: 2px solid var(--border); padding-block: 0.4rem; }
    }
    .status-note { font-size: 0.85rem; color: var(--muted); margin-block-end: 0.75rem; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>mcpgw Control Plane</h1>
      <div class="status-note" id="metaLine">Waiting for data...</div>
    </div>
    <div class="controls">
      <input id="tokenInput" type="password" placeholder="Optional Bearer token"
             aria-label="Bearer token">
      <button id="reloadPolicyBtn" type="button">Reload Policy</button>
      <button id="refreshBtn" type="button">Refresh</button>
    </div>
  </header>
  <main>
    <div class="cards" aria-label="Gateway summary metrics">
      <div class="card">
        <div class="card-label">Mode</div>
        <div class="card-value" id="mMode">-</div>
      </div>
      <div class="card">
        <div class="card-label">Upstreams</div>
        <div class="card-value" id="mServers">-</div>
      </div>
      <div class="card">
        <div class="card-label">Quarantined Tools</div>
        <div class="card-value" id="mQuarantined">-</div>
      </div>
      <div class="card">
        <div class="card-label">Pending Approvals</div>
        <div class="card-value" id="mApprovals">-</div>
      </div>
    </div>
    <section>
      <h2 id="healthHeading">Server Health &amp; Circuit Breakers</h2>
      <div tabindex="0" role="region" aria-labelledby="healthHeading" class="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Alias</th><th>Transport</th><th>Trust Tier</th><th>Circuit</th><th>Failures</th>
            </tr>
          </thead>
          <tbody id="healthBody"></tbody>
        </table>
      </div>
    </section>
    <section>
      <h2 id="pinsHeading">Tool Pins &amp; Quarantine Queue</h2>
      <div tabindex="0" role="region" aria-labelledby="pinsHeading" class="table-wrapper">
        <table>
          <thead>
            <tr><th>Tool</th><th>Status</th><th>Severity</th><th>Approved By</th></tr>
          </thead>
          <tbody id="pinsBody"></tbody>
        </table>
      </div>
    </section>
    <section>
      <h2 id="approvalsHeading">Approvals</h2>
      <div tabindex="0" role="region" aria-labelledby="approvalsHeading" class="table-wrapper">
        <table>
          <thead>
            <tr><th>ID</th><th>Identity</th><th>Tool</th><th>Status</th><th>Scope</th><th>Action</th></tr>
          </thead>
          <tbody id="approvalsBody"></tbody>
        </table>
      </div>
    </section>
    <section>
      <h2 id="decisionsHeading">Recent Decisions</h2>
      <div tabindex="0" role="region" aria-labelledby="decisionsHeading" class="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Seq</th><th>Identity</th><th>Target</th>
              <th>Binding</th><th>Decision</th><th>Reason</th>
            </tr>
          </thead>
          <tbody id="decisionsBody"></tbody>
        </table>
      </div>
    </section>
  </main>
  <script nonce="__NONCE__">
    const tokenInput = document.getElementById("tokenInput");
    const refreshBtn = document.getElementById("refreshBtn");
    const reloadPolicyBtn = document.getElementById("reloadPolicyBtn");
    const metaLine = document.getElementById("metaLine");

    function authHeaders() {
      const headers = {};
      const tok = tokenInput.value.trim();
      if (tok) headers["Authorization"] = "Bearer " + tok;
      return headers;
    }

    function renderRows(tbodyId, rows, colKeys) {
      const tbody = document.getElementById(tbodyId);
      tbody.replaceChildren();
      for (const item of rows) {
        const tr = document.createElement("tr");
        colKeys.forEach((key, idx) => {
          const cell = document.createElement(idx === 0 ? "th" : "td");
          const val = item[key];
          cell.textContent = val === null || val === undefined ? "-" : String(val);
          tr.appendChild(cell);
        });
        tbody.appendChild(tr);
      }
    }

    async function decideApproval(id, action, scope) {
      const headers = authHeaders();
      headers["Content-Type"] = "application/json";
      try {
        const resp = await fetch("/admin/api/approvals/" + encodeURIComponent(id) + "/" + action, {
          method: "POST",
          headers,
          body: JSON.stringify({ scope: scope || "call" }),
        });
        if (!resp.ok) {
          metaLine.textContent = "Approval action failed (" + resp.status + ")";
          return;
        }
        await loadDashboard();
      } catch (err) {
        metaLine.textContent = "Approval action failed";
      }
    }

    function renderApprovals(rows) {
      const tbody = document.getElementById("approvalsBody");
      tbody.replaceChildren();
      for (const item of rows) {
        const tr = document.createElement("tr");
        ["id", "identity", "exposed", "status", "scope"].forEach((key, idx) => {
          const cell = document.createElement(idx === 0 ? "th" : "td");
          const val = item[key];
          cell.textContent = val === null || val === undefined ? "-" : String(val);
          tr.appendChild(cell);
        });
        const actionCell = document.createElement("td");
        if (item.status === "pending") {
          const approveBtn = document.createElement("button");
          approveBtn.type = "button";
          approveBtn.textContent = "Approve";
          approveBtn.addEventListener("click", () => decideApproval(item.id, "approve", "call"));
          const denyBtn = document.createElement("button");
          denyBtn.type = "button";
          denyBtn.textContent = "Deny";
          denyBtn.addEventListener("click", () => decideApproval(item.id, "deny", "call"));
          actionCell.appendChild(approveBtn);
          actionCell.appendChild(document.createTextNode(" "));
          actionCell.appendChild(denyBtn);
        } else {
          actionCell.textContent = item.decided_by ? "by " + item.decided_by : "-";
        }
        tr.appendChild(actionCell);
        tbody.appendChild(tr);
      }
    }

    async function reloadPolicy() {
      try {
        const resp = await fetch("/admin/api/policy/reload", {
          method: "POST",
          headers: authHeaders(),
        });
        if (!resp.ok) {
          metaLine.textContent = "Policy reload failed (" + resp.status + ")";
          return;
        }
        const data = await resp.json();
        metaLine.textContent = "Reloaded policy version " + data.policy_version;
        await loadDashboard();
      } catch (err) {
        metaLine.textContent = "Policy reload failed";
      }
    }

    async function loadDashboard() {
      try {
        const resp = await fetch("/admin/api/overview", { headers: authHeaders() });
        if (!resp.ok) {
          metaLine.textContent = "Authentication or API error (" + resp.status + ")";
          return;
        }
        const data = await resp.json();
        metaLine.textContent = (
          "Version " + data.version + " | Mode: " + data.mode +
          " | Updated " + new Date().toISOString()
        );
        document.getElementById("mMode").textContent = data.mode;
        document.getElementById("mServers").textContent = String(data.health.length);
        document.getElementById("mQuarantined").textContent = String(data.quarantined_count);
        document.getElementById("mApprovals").textContent = String(data.pending_approvals_count);
        renderRows(
          "healthBody", data.health,
          ["alias", "transport", "trust_tier", "circuit_state", "recent_failures"]
        );
        renderRows(
          "pinsBody", data.pins,
          ["exposed", "status", "last_finding_severity", "approved_by"]
        );
        renderApprovals(data.approvals);
        renderRows(
          "decisionsBody", data.decisions,
          ["seq", "identity", "target", "binding", "decision", "reason"]
        );
      } catch (err) {
        metaLine.textContent = "Failed to fetch dashboard state";
      }
    }

    refreshBtn.addEventListener("click", loadDashboard);
    reloadPolicyBtn.addEventListener("click", reloadPolicy);
    loadDashboard();
  </script>
</body>
</html>
"""


def render_admin_dashboard_html(*, nonce: str) -> str:
    """Return read-only Admin Dashboard HTML with per-response CSP nonce."""
    return _HTML_TEMPLATE.replace("__NONCE__", nonce)
