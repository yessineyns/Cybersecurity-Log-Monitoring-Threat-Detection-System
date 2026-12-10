// Small wrapper around fetch() for the FastAPI backend.

export class ApiError extends Error {
  constructor(message, status = null) {
    super(message);
    this.status = status;
  }
}

// GET a JSON endpoint. Empty parameters are left out of the query string.
export async function getJSON(path, params = {}) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== "" && value !== null && value !== undefined) {
      query.append(key, value);
    }
  }
  const url = query.toString() ? `${path}?${query}` : path;

  let response;
  try {
    response = await fetch(url, { headers: { Accept: "application/json" } });
  } catch {
    throw new ApiError("Can't reach the API. Start it with: python -m logmonitor serve");
  }

  if (!response.ok) {
    let message = `The API answered ${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (body.detail) message = formatDetail(body.detail);
    } catch {
      // body was not JSON: keep the generic message
    }
    throw new ApiError(message, response.status);
  }
  return response.json();
}

// FastAPI validation errors (422) come as a list of {loc, msg}.
function formatDetail(detail) {
  if (Array.isArray(detail)) {
    return detail
      .map((item) => `${item.loc ? item.loc[item.loc.length - 1] : "value"}: ${item.msg}`)
      .join("; ");
  }
  return String(detail);
}

export const api = {
  stats: () => getJSON("/api/stats"),
  events: (filters) => getJSON("/api/events", filters),
  eventTypes: () => getJSON("/api/event-types"),
  alerts: (filters) => getJSON("/api/alerts", filters),
  alert: (id) => getJSON(`/api/alerts/${encodeURIComponent(id)}`),
  failedOverTime: () => getJSON("/api/charts/failed-over-time"),
  successVsFailed: () => getJSON("/api/charts/success-vs-failed"),
  severityDistribution: () => getJSON("/api/charts/severity-distribution"),
  topIps: (limit = 8) => getJSON("/api/charts/top-ips", { limit }),
};
