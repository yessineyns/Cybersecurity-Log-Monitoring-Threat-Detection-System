// Dashboard page logic: load data from the API and render it.
//
// Security note: log content is attacker-controlled (anyone can try to log
// in as "<script>..."). Every value is inserted as text with el()/append(),
// never with innerHTML, so the browser cannot interpret it as HTML.

import { api } from "./api.js";
import {
  initCharts,
  updateFailedChart,
  updateIpsChart,
  updateRatioChart,
  updateSeverityChart,
} from "./charts.js";

const EVENT_PAGE_SIZE = 25;
const ALERT_PAGE_SIZE = 8;
const REFRESH_MS = 30_000;

const RULE_NAMES = {
  brute_force: "Brute-force attack",
  invalid_user: "Invalid usernames",
  success_after_failures: "Login after failures",
  root_login: "Direct root login",
};

const EVENT_NAMES = {
  ssh_login_success: "SSH login",
  ssh_login_failed: "SSH login failed",
  ssh_invalid_user: "SSH invalid user",
  ssh_max_auth_exceeded: "SSH too many attempts",
  auth_failure: "Authentication failure",
  sudo_command: "sudo command",
  sudo_auth_failure: "sudo wrong password",
  su_success: "su",
  su_failure: "su failed",
  session_opened: "Session opened",
  session_closed: "Session closed",
  user_created: "User created",
  password_changed: "Password changed",
  user_added_to_group: "Added to group",
  pkexec_command: "pkexec command",
};

const state = {
  alertOffset: 0,
  alertSeverity: "",
  eventOffset: 0,
  refreshTimer: null,
  totalEvents: 0,
};

// --- DOM helpers -------------------------------------------------------------

const $ = (id) => document.getElementById(id);

// Create an element. Strings in `children` become text nodes (safe).
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

const formatNumber = (value) => Number(value ?? 0).toLocaleString("en-US");
// '2026-12-01T09:00:01Z' -> '2026-12-01 09:00:01'
const formatTime = (iso) => (iso ? iso.replace("T", " ").replace("Z", "") : "–");

function severityBadge(severity) {
  return el("span", { class: `severity severity-${severity}` }, severity);
}

function showError(message) {
  const banner = $("error-banner");
  if (message) {
    banner.textContent = message;
    banner.hidden = false;
  } else {
    banner.hidden = true;
  }
}

// --- Overview -------------------------------------------------------------------

async function loadStats() {
  const stats = await api.stats();
  state.totalEvents = stats.total_events;
  $("kpi-events").textContent = formatNumber(stats.total_events);
  $("kpi-success").textContent = formatNumber(stats.successful_logins);
  $("kpi-failed").textContent = formatNumber(stats.failed_logins);
  $("kpi-threats").textContent = formatNumber(stats.threats_detected);
  $("kpi-alerts").textContent = formatNumber(stats.total_alerts);
  $("data-range").textContent = stats.first_event
    ? `Events from ${formatTime(stats.first_event)} to ${formatTime(stats.last_event)} UTC`
    : "No events stored yet";
}

// --- Alerts ----------------------------------------------------------------------

async function loadAlerts() {
  const page = await api.alerts({
    severity: state.alertSeverity,
    limit: ALERT_PAGE_SIZE,
    offset: state.alertOffset,
  });
  const list = $("alert-list");
  list.replaceChildren();

  if (page.items.length === 0) {
    const message = state.alertSeverity
      ? `No ${state.alertSeverity} alerts.`
      : "No alerts. Nothing has crossed a detection threshold.";
    list.append(el("li", { class: "empty" }, message));
  }

  for (const alert of page.items) {
    const button = el(
      "button",
      {
        type: "button",
        class: `alert-button severity-${alert.severity}`,
        onclick: () => openAlert(alert.id),
        "aria-label": `${alert.severity} ${RULE_NAMES[alert.rule] ?? alert.rule} from ${alert.source_ip ?? "unknown IP"}. Show details`,
      },
      severityBadge(alert.severity),
      el("span", {},
        el("span", { class: "alert-rule" }, RULE_NAMES[alert.rule] ?? alert.rule),
        " from ",
        el("span", { class: "alert-ip" }, alert.source_ip ?? "unknown IP"),
      ),
      el("span", { class: "alert-meta" }, formatTime(alert.last_seen)),
      el("span", { class: "alert-desc" }, alert.description),
    );
    list.append(el("li", { class: "alert-item" }, button));
  }

  renderPager($("alert-pager"), page, ALERT_PAGE_SIZE, (offset) => {
    state.alertOffset = offset;
    loadAlerts().catch((error) => showError(error.message));
  });
}

async function openAlert(id) {
  let alert;
  try {
    alert = await api.alert(id);
  } catch (error) {
    showError(error.message);
    return;
  }
  const facts = [
    ["Severity", severityBadge(alert.severity)],
    ["Rule", `${RULE_NAMES[alert.rule] ?? alert.rule} (${alert.rule})`],
    ["Source IP", el("span", { class: "mono" }, alert.source_ip ?? "–")],
    ["Username", alert.username ?? "several / unknown"],
    ["First seen", `${formatTime(alert.first_seen)} UTC`],
    ["Last seen", `${formatTime(alert.last_seen)} UTC`],
    ["Events counted", formatNumber(alert.event_count)],
  ];

  const body = $("dialog-body");
  body.replaceChildren(
    el("h2", { class: "dialog-title", id: "dialog-title" },
      `${RULE_NAMES[alert.rule] ?? alert.rule} from ${alert.source_ip ?? "unknown IP"}`),
    el("p", {}, alert.description),
    el("dl", { class: "dialog-facts" }, facts.map(([term, value]) => [el("dt", {}, term), el("dd", {}, value)])),
    el("h3", {}, `Log lines that triggered this alert (${alert.events.length})`),
    el("div", { class: "evidence" },
      alert.events.length
        ? alert.events.map((event) => el("code", { class: "raw-line" }, event.raw))
        : el("p", { class: "muted" }, "The original log lines are no longer stored.")),
    alert.source_ip
      ? el("div", { class: "dialog-actions" },
          el("button", {
            type: "button",
            class: "button",
            onclick: () => {
              $("alert-dialog").close();
              filterEventsByIp(alert.source_ip);
            },
          }, "Show all events from this IP"))
      : null,
  );
  $("alert-dialog").showModal();
}

// --- Charts ---------------------------------------------------------------------

async function loadCharts() {
  const [severity, ips, failed, ratio] = await Promise.all([
    api.severityDistribution(),
    api.topIps(8),
    api.failedOverTime(),
    api.successVsFailed(),
  ]);
  updateSeverityChart(severity);
  updateIpsChart(ips);
  updateFailedChart(failed);
  updateRatioChart(ratio);
}

// --- Events -------------------------------------------------------------------------

function readEventFilters() {
  const data = new FormData($("event-filters"));
  const filters = {};
  for (const [key, value] of data.entries()) {
    const trimmed = String(value).trim();
    if (trimmed) filters[key] = trimmed;
  }
  return filters;
}

async function loadEvents() {
  const countLabel = $("event-count");
  let page;
  try {
    page = await api.events({ ...readEventFilters(), limit: EVENT_PAGE_SIZE, offset: state.eventOffset });
  } catch (error) {
    if (error.status === 422) {
      // invalid filter value: explain it next to the table, not as an outage
      countLabel.textContent = `Check the filters: ${error.message}`;
      $("event-rows").replaceChildren();
      $("event-pager").replaceChildren();
      return;
    }
    throw error;
  }

  countLabel.textContent = `${formatNumber(page.total)} matching`;
  const rows = $("event-rows");
  rows.replaceChildren();

  if (page.items.length === 0) {
    const message = state.totalEvents === 0
      ? "No events stored yet. Import a log with: python -m logmonitor ingest samples/auth_sample.log"
      : "No events match these filters.";
    rows.append(el("tr", {}, el("td", { colspan: 6, class: "empty" }, message)));
  }

  for (const event of page.items) {
    const row = el("tr", { class: "event-row", tabindex: 0, "aria-expanded": "false", title: "Show the raw log line" },
      el("td", { class: "time" }, formatTime(event.timestamp)),
      el("td", {}, EVENT_NAMES[event.event_type] ?? event.event_type),
      el("td", { class: `result-${event.result}` }, event.result),
      el("td", {}, event.username ?? "–"),
      el("td", { class: "mono" }, event.source_ip ?? "–"),
      el("td", { class: "details" }, event.details ?? ""),
    );
    if (event.repeat_count > 1) {
      row.lastChild.append(`${event.details ? "; " : ""}repeated ${event.repeat_count} times`);
    }
    const toggle = () => toggleRawLine(row, event.raw);
    row.addEventListener("click", toggle);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });
    rows.append(row);
  }

  renderPager($("event-pager"), page, EVENT_PAGE_SIZE, (offset) => {
    state.eventOffset = offset;
    loadEvents().catch((error) => showError(error.message));
  });
}

function toggleRawLine(row, raw) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("raw-row")) {
    next.remove();
    row.setAttribute("aria-expanded", "false");
    return;
  }
  row.after(el("tr", { class: "raw-row" }, el("td", { colspan: 6 }, el("code", { class: "raw-line" }, raw))));
  row.setAttribute("aria-expanded", "true");
}

function filterEventsByIp(ip) {
  const form = $("event-filters");
  form.elements.ip.value = ip;
  state.eventOffset = 0;
  loadEvents().catch((error) => showError(error.message));
  $("events-heading").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadEventTypes() {
  const select = $("event-filters").elements.event_type;
  const current = select.value;
  const types = await api.eventTypes();
  select.replaceChildren(el("option", { value: "" }, "All types"));
  for (const type of types) {
    select.append(el("option", { value: type }, EVENT_NAMES[type] ?? type));
  }
  select.value = types.includes(current) ? current : "";
}

// --- Paging -------------------------------------------------------------------------

function renderPager(container, page, pageSize, goTo) {
  container.replaceChildren();
  if (page.total <= pageSize && page.offset === 0) return;
  const first = page.total ? page.offset + 1 : 0;
  const last = Math.min(page.offset + page.items.length, page.total);
  container.append(
    el("span", {}, `${first}–${last} of ${formatNumber(page.total)}`),
    el("button", {
      type: "button", class: "button", disabled: page.offset === 0 ? "" : null,
      onclick: () => goTo(Math.max(0, page.offset - pageSize)),
    }, "Previous"),
    el("button", {
      type: "button", class: "button", disabled: last >= page.total ? "" : null,
      onclick: () => goTo(page.offset + pageSize),
    }, "Next"),
  );
}

// --- Refresh ----------------------------------------------------------------------------

async function refreshAll() {
  const results = await Promise.allSettled([
    loadStats().then(loadEvents), // events need totalEvents for the empty message
    loadAlerts(),
    loadCharts(),
    loadEventTypes(),
  ]);
  const failure = results.find((result) => result.status === "rejected");
  showError(failure ? failure.reason.message : null);
}

function setAutoRefresh(enabled) {
  clearInterval(state.refreshTimer);
  state.refreshTimer = enabled ? setInterval(refreshAll, REFRESH_MS) : null;
}

function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

// --- Start ------------------------------------------------------------------------------

function start() {
  if (typeof Chart === "undefined") {
    showError("Chart.js failed to load (frontend/vendor/chart.umd.min.js). Charts are disabled.");
    return;
  }

  initCharts({ onIpSelected: filterEventsByIp });

  const form = $("event-filters");
  const reloadEvents = () => {
    state.eventOffset = 0;
    loadEvents().catch((error) => showError(error.message));
  };
  form.addEventListener("input", debounce(reloadEvents, 300));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    reloadEvents();
  });
  form.addEventListener("reset", () => setTimeout(reloadEvents, 0)); // after fields clear

  $("alert-severity").addEventListener("change", (e) => {
    state.alertSeverity = e.target.value;
    state.alertOffset = 0;
    loadAlerts().catch((error) => showError(error.message));
  });

  $("refresh-button").addEventListener("click", refreshAll);
  $("auto-refresh").addEventListener("change", (e) => setAutoRefresh(e.target.checked));

  refreshAll();
  setAutoRefresh($("auto-refresh").checked);
}

start();
