// Chart.js setup. Charts are created once, then updated with new data on
// every refresh (cheaper than rebuilding them, and no flicker).
//
// Chart.js is loaded as a classic script (vendor/chart.umd.min.js) and
// exposes the global `Chart`.

const css = getComputedStyle(document.documentElement);
const color = (name) => css.getPropertyValue(name).trim();

const COLORS = {
  ink: color("--ink"),
  ink2: color("--ink-2"),
  rule: color("--rule"),
  panel: color("--panel"),
  success: color("--series-success"),
  failed: color("--series-failed"),
  invalid: color("--series-invalid"),
  severity: {
    Low: color("--sev-low"),
    Medium: color("--sev-medium"),
    High: color("--sev-high"),
    Critical: color("--sev-critical"),
  },
};

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const charts = {};

function setDefaults() {
  Chart.defaults.font.family = color("--font-ui");
  Chart.defaults.font.size = 12;
  Chart.defaults.color = COLORS.ink2;
  Chart.defaults.borderColor = COLORS.rule;
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.animation = reduceMotion ? false : { duration: 400 };
  Chart.defaults.plugins.legend.labels.boxWidth = 12;
  Chart.defaults.plugins.legend.labels.boxHeight = 12;
  Chart.defaults.plugins.tooltip.backgroundColor = COLORS.ink;
  Chart.defaults.plugins.tooltip.padding = 10;
}

// '2026-12-01T09:00:00Z' -> '1 Dec 09:00', '2026-12-01' -> '1 Dec'
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export function periodLabel(period) {
  const [datePart, timePart] = period.split("T");
  const [, month, day] = datePart.split("-");
  const label = `${Number(day)} ${MONTHS[Number(month) - 1]}`;
  return timePart ? `${label} ${timePart.slice(0, 5)}` : label;
}

const quietGrid = { color: COLORS.rule, drawTicks: false };
const integerTicks = { precision: 0, padding: 6 };

export function initCharts({ onIpSelected }) {
  setDefaults();

  charts.severity = new Chart(document.getElementById("severity-chart"), {
    type: "bar",
    data: {
      labels: ["Critical", "High", "Medium", "Low"],
      datasets: [{
        label: "Alerts",
        data: [0, 0, 0, 0],
        backgroundColor: ["Critical", "High", "Medium", "Low"].map((s) => COLORS.severity[s]),
        borderRadius: 4,
        barThickness: 18,
      }],
    },
    options: {
      indexAxis: "y",
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, grid: quietGrid, ticks: integerTicks, border: { display: false } },
        y: { grid: { display: false }, ticks: { color: COLORS.ink } },
      },
    },
  });

  charts.ips = new Chart(document.getElementById("ips-chart"), {
    type: "bar",
    data: {
      labels: [],
      datasets: [
        { label: "Failed passwords", data: [], backgroundColor: COLORS.failed },
        { label: "Invalid usernames", data: [], backgroundColor: COLORS.invalid },
      ].map((dataset) => ({
        ...dataset,
        borderColor: COLORS.panel,
        borderWidth: 1,
        borderRadius: 4,
        borderSkipped: false,
        barThickness: 16,
      })),
    },
    options: {
      indexAxis: "y",
      plugins: {
        legend: { position: "bottom" },
        tooltip: {
          callbacks: {
            footer: (items) => {
              const row = charts.ips.$rows?.[items[0].dataIndex];
              if (!row) return "";
              return row.alerts ? `${row.alerts} alert(s), highest: ${row.max_severity}` : "No alerts";
            },
          },
        },
      },
      scales: {
        x: { stacked: true, beginAtZero: true, grid: quietGrid, ticks: integerTicks, border: { display: false } },
        y: { stacked: true, grid: { display: false }, ticks: { color: COLORS.ink, font: { family: color("--font-data") } } },
      },
      onClick: (_event, elements) => {
        if (elements.length) onIpSelected(charts.ips.data.labels[elements[0].index]);
      },
      onHover: (event, elements) => {
        event.native.target.style.cursor = elements.length ? "pointer" : "default";
      },
    },
  });

  const timeAxis = {
    grid: { display: false },
    ticks: { maxRotation: 0, autoSkip: true, autoSkipPadding: 16 },
  };

  charts.failed = new Chart(document.getElementById("failed-chart"), {
    type: "line",
    data: {
      labels: [],
      datasets: [{
        label: "Failed logins",
        data: [],
        borderColor: COLORS.failed,
        backgroundColor: COLORS.failed + "22",
        borderWidth: 2,
        fill: true,
        tension: 0,          // straight segments: counts per period are discrete
        pointRadius: 3,
        pointBackgroundColor: COLORS.failed,
        pointHoverRadius: 5,
        pointHitRadius: 12,
      }],
    },
    options: {
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { display: false } },
      scales: {
        x: timeAxis,
        y: { beginAtZero: true, grid: quietGrid, ticks: integerTicks, border: { display: false } },
      },
    },
  });

  charts.ratio = new Chart(document.getElementById("ratio-chart"), {
    type: "bar",
    data: {
      labels: [],
      datasets: [
        { label: "Successful", data: [], backgroundColor: COLORS.success },
        { label: "Failed", data: [], backgroundColor: COLORS.failed },
      ].map((dataset) => ({ ...dataset, borderRadius: 4, borderColor: COLORS.panel, borderWidth: 1, maxBarThickness: 18 })),
    },
    options: {
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { position: "top", align: "end" } },
      scales: {
        x: timeAxis,
        y: { beginAtZero: true, grid: quietGrid, ticks: integerTicks, border: { display: false } },
      },
    },
  });
}

export function updateSeverityChart(distribution) {
  const counts = Object.fromEntries(distribution.map((row) => [row.severity, row.count]));
  charts.severity.data.datasets[0].data = charts.severity.data.labels.map((s) => counts[s] ?? 0);
  charts.severity.update();
}

export function updateIpsChart(rows) {
  charts.ips.$rows = rows;
  charts.ips.data.labels = rows.map((row) => row.ip);
  charts.ips.data.datasets[0].data = rows.map((row) => row.failed_logins);
  charts.ips.data.datasets[1].data = rows.map((row) => row.invalid_users);
  charts.ips.update();
}

export function updateFailedChart(result) {
  charts.failed.data.labels = result.points.map((p) => periodLabel(p.period));
  charts.failed.data.datasets[0].data = result.points.map((p) => p.count);
  charts.failed.update();
}

export function updateRatioChart(result) {
  charts.ratio.data.labels = result.points.map((p) => periodLabel(p.period));
  charts.ratio.data.datasets[0].data = result.points.map((p) => p.success);
  charts.ratio.data.datasets[1].data = result.points.map((p) => p.failed);
  charts.ratio.update();
}
