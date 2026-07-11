/* AI IDS Flask Dashboard — Interactive client */

const REFRESH_MS = window.DASHBOARD_CONFIG?.refreshInterval || 5000;

const SEVERITY_COLORS = {
  Critical: "#f43f5e",
  High: "#fb923c",
  Medium: "#facc15",
  Low: "#4ade80",
  Info: "#94a3b8",
};

const CHART_COLORS = [
  "#22d3ee", "#818cf8", "#f472b6", "#fb923c",
  "#a78bfa", "#4ade80", "#facc15", "#f87171",
];

let charts = {};

// ── Utilities ──────────────────────────────────────────

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  const icon = type === "success" ? "check-circle" : type === "error" ? "circle-xmark" : "info-circle";
  toast.innerHTML = `<i class="fa-solid fa-${icon}"></i> ${message}`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

function animateValue(el, newVal) {
  const current = parseInt(el.textContent) || 0;
  if (current !== newVal) {
    el.textContent = newVal;
    el.classList.add("updated");
    setTimeout(() => el.classList.remove("updated"), 400);
  }
}

function updateClock() {
  document.getElementById("clock").textContent = new Date().toLocaleTimeString();
}

function updateThreatMeter(critical, high, total) {
  const levelEl = document.getElementById("threat-level");
  const fillEl = document.getElementById("threat-fill");
  let level = "LOW";
  let pct = 10;
  let color = "var(--low)";

  if (critical > 0) {
    level = "CRITICAL"; pct = 95; color = "var(--critical)";
  } else if (high > 0) {
    level = "HIGH"; pct = 70; color = "var(--high)";
  } else if (total > 5) {
    level = "MEDIUM"; pct = 45; color = "var(--medium)";
  } else if (total > 0) {
    level = "LOW"; pct = 25; color = "var(--accent)";
  }

  levelEl.textContent = level;
  levelEl.className = `level-${level.toLowerCase()}`;
  fillEl.style.width = `${pct}%`;
  fillEl.style.background = `linear-gradient(90deg, ${color}, var(--accent))`;
}

function showClearModal() {
  document.getElementById("clear-modal").classList.add("active");
}
function hideClearModal() {
  document.getElementById("clear-modal").classList.remove("active");
}

// ── Charts ─────────────────────────────────────────────

function chartDefaults() {
  Chart.defaults.color = "#94a3b8";
  Chart.defaults.borderColor = "rgba(34, 211, 238, 0.06)";
  Chart.defaults.font.family = "'Inter', sans-serif";
}

function createDoughnut(id, labels, values) {
  const ctx = document.getElementById(id);
  if (!ctx) return;
  if (charts[id]) charts[id].destroy();

  const hasData = labels.length > 0;
  charts[id] = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: hasData ? labels : ["No data"],
      datasets: [{
        data: hasData ? values : [1],
        backgroundColor: hasData ? CHART_COLORS.slice(0, labels.length) : ["#1a2235"],
        borderWidth: 2,
        borderColor: "rgba(6,9,18,0.8)",
        hoverOffset: 10,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "68%",
      plugins: {
        legend: {
          position: "right",
          labels: { boxWidth: 10, padding: 10, font: { size: 10 } },
        },
      },
    },
  });
}

function createBar(id, labels, values, horizontal = false) {
  const ctx = document.getElementById(id);
  if (!ctx) return;
  if (charts[id]) charts[id].destroy();

  const hasData = labels.length > 0;
  const colors = values.map((_, i) =>
    id === "chart-severity"
      ? (SEVERITY_COLORS[labels[i]] || CHART_COLORS[i % CHART_COLORS.length])
      : CHART_COLORS[i % CHART_COLORS.length]
  );

  charts[id] = new Chart(ctx, {
    type: "bar",
    data: {
      labels: hasData ? labels : ["No data"],
      datasets: [{
        data: hasData ? values : [0],
        backgroundColor: hasData ? colors : ["#1a2235"],
        borderRadius: 8,
        borderSkipped: false,
      }],
    },
    options: {
      indexAxis: horizontal ? "y" : "x",
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: !horizontal, color: "rgba(34,211,238,0.04)" }, ticks: { font: { size: 9 } } },
        y: { grid: { color: "rgba(34,211,238,0.04)" }, ticks: { font: { size: 9 } }, beginAtZero: true },
      },
    },
  });
}

function createLine(id, labels, values) {
  const ctx = document.getElementById(id);
  if (!ctx) return;
  if (charts[id]) charts[id].destroy();

  const hasData = labels.length > 0;
  charts[id] = new Chart(ctx, {
    type: "line",
    data: {
      labels: hasData ? labels : ["--"],
      datasets: [{
        data: hasData ? values : [0],
        borderColor: "#22d3ee",
        backgroundColor: (context) => {
          const { ctx: c } = context.chart;
          const grad = c.createLinearGradient(0, 0, 0, 200);
          grad.addColorStop(0, "rgba(34, 211, 238, 0.25)");
          grad.addColorStop(1, "rgba(34, 211, 238, 0)");
          return grad;
        },
        fill: true,
        tension: 0.42,
        pointRadius: 4,
        pointHoverRadius: 6,
        pointBackgroundColor: "#22d3ee",
        pointBorderColor: "#060912",
        pointBorderWidth: 2,
        borderWidth: 2.5,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { font: { size: 9 }, maxRotation: 45 } },
        y: { grid: { color: "rgba(34,211,238,0.05)" }, beginAtZero: true, ticks: { stepSize: 1, font: { size: 9 } } },
      },
    },
  });
}

// ── API ────────────────────────────────────────────────

async function fetchJSON(url, options) {
  const res = await fetch(url, options);
  return res.json();
}

async function loadInterfaces() {
  try {
    const data = await fetchJSON("/api/interfaces");
    const select = document.getElementById("interface-select");
    select.innerHTML = "";
    const choices = data.interfaces.length ? data.interfaces : [{ value: "auto", label: "auto" }];
    choices.forEach((item) => {
      const opt = document.createElement("option");
      opt.value = item.value || item;
      opt.textContent = item.label || item;
      if (opt.value === data.default) opt.selected = true;
      select.appendChild(opt);
    });
  } catch {
    document.getElementById("interface-select").innerHTML = '<option value="auto">auto</option>';
  }
}

async function loadStats() {
  const data = await fetchJSON("/api/stats");
  animateValue(document.getElementById("stat-total"), data.total_alerts);
  animateValue(document.getElementById("stat-critical"), data.critical);
  animateValue(document.getElementById("stat-high"), data.high);
  animateValue(document.getElementById("stat-blocked"), data.blocked_ips);
  document.getElementById("packets-count").textContent = data.packets_captured || 0;
  updateThreatMeter(data.critical, data.high, data.total_alerts);

  const dot = document.getElementById("status-dot");
  const statusText = document.getElementById("engine-status-text");
  if (data.engine_running) {
    dot.className = "status-dot running";
    statusText.textContent = `Running`;
  } else {
    dot.className = "status-dot stopped";
    statusText.textContent = "Stopped";
  }
}

async function loadCharts() {
  const data = await fetchJSON("/api/charts");
  createDoughnut("chart-attacks", data.attacks.labels, data.attacks.values);
  createBar("chart-severity", data.severity.labels, data.severity.values);
  createLine("chart-timeline", data.timeline.labels, data.timeline.values);
  createBar("chart-sources", data.sources.labels, data.sources.values, true);
  createBar("chart-confidence", data.confidence.labels, data.confidence.values);
}

const EMPTY_ROW = `<tr><td colspan="7" class="empty-row">
  <i class="fa-solid fa-shield"></i>
  <span>No threats detected — system monitoring</span>
</td></tr>`;

async function loadAlerts() {
  const data = await fetchJSON("/api/alerts?limit=50");
  const tbody = document.getElementById("alerts-tbody");
  document.getElementById("alert-count-badge").textContent = `${data.alerts.length} alerts`;

  if (!data.alerts.length) {
    tbody.innerHTML = EMPTY_ROW;
    return;
  }

  tbody.innerHTML = data.alerts.map((a) => {
    const conf = (parseFloat(a.confidence) * 100).toFixed(1);
    const confColor = parseFloat(a.confidence) > 0.9 ? "#f43f5e"
      : parseFloat(a.confidence) > 0.8 ? "#fb923c"
      : parseFloat(a.confidence) > 0.7 ? "#facc15" : "#4ade80";
    const ts = a.timestamp ? new Date(a.timestamp).toLocaleString() : "—";
    return `<tr>
      <td>${ts}</td>
      <td>${a.src_ip}</td>
      <td>${a.dst_ip}</td>
      <td><span class="attack-tag">${a.attack_type}</span></td>
      <td><span class="severity-badge severity-${a.severity}">${a.severity}</span></td>
      <td>
        <div class="confidence-bar">
          <div class="confidence-track"><div class="confidence-fill" style="width:${conf}%;background:${confColor}"></div></div>
          <span>${conf}%</span>
        </div>
      </td>
      <td class="${a.blocked ? "blocked-yes" : "blocked-no"}">${a.blocked ? '<i class="fa-solid fa-ban"></i> Yes' : "No"}</td>
    </tr>`;
  }).join("");
}

async function loadBlocked() {
  const data = await fetchJSON("/api/blocked");
  const list = document.getElementById("blocked-list");
  if (!data.blocked_ips.length) {
    list.innerHTML = '<li class="empty-state">No blocked IPs</li>';
    return;
  }
  list.innerHTML = data.blocked_ips.map((ip) =>
    `<li><span>${ip}</span><button class="btn-unblock" onclick="unblockIP('${ip}')">Unblock</button></li>`
  ).join("");
}

async function refreshAll() {
  try {
    await Promise.all([loadStats(), loadCharts(), loadAlerts(), loadBlocked()]);
  } catch (err) {
    console.error("Refresh failed:", err);
  }
}

// ── Controls ───────────────────────────────────────────

async function startEngine() {
  const iface = document.getElementById("interface-select").value;
  try {
    const res = await fetchJSON("/api/control/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ interface: iface }),
    });
    showToast(res.message, "success");
  } catch {
    showToast("Failed to send start command", "error");
  }
}

async function stopEngine() {
  try {
    const res = await fetchJSON("/api/control/stop", { method: "POST" });
    showToast(res.message, "info");
  } catch {
    showToast("Failed to send stop command", "error");
  }
}

async function clearDashboard() {
  try {
    const res = await fetchJSON("/api/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alerts: true, blocked: true }),
    });
    hideClearModal();
    showToast(`Cleared ${res.alerts_removed} alerts and ${res.blocked_removed} blocked IPs`, "success");
    refreshAll();
  } catch {
    hideClearModal();
    showToast("Failed to clear dashboard", "error");
  }
}

async function unblockIP(ip) {
  try {
    await fetchJSON("/api/blocked/unblock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip }),
    });
    showToast(`Unblocked ${ip}`, "success");
    loadBlocked();
    loadStats();
  } catch {
    showToast(`Failed to unblock ${ip}`, "error");
  }
}

// ── Init ───────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  chartDefaults();
  loadInterfaces();
  refreshAll();

  document.getElementById("btn-start").addEventListener("click", startEngine);
  document.getElementById("btn-stop").addEventListener("click", stopEngine);
  document.getElementById("btn-clear").addEventListener("click", showClearModal);
  document.getElementById("btn-clear-table").addEventListener("click", showClearModal);
  document.getElementById("modal-cancel").addEventListener("click", hideClearModal);
  document.getElementById("modal-confirm").addEventListener("click", clearDashboard);
  document.getElementById("clear-modal").addEventListener("click", (e) => {
    if (e.target.id === "clear-modal") hideClearModal();
  });

  setInterval(refreshAll, REFRESH_MS);
  setInterval(updateClock, 1000);
  updateClock();
});

window.unblockIP = unblockIP;
