function buildQuery(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === "") return;
    query.set(key, String(value));
  });
  const text = query.toString();
  return text ? `?${text}` : "";
}

async function request(apiBaseUrl, path, { signal, headers } = {}) {
  const response = await fetch(`${apiBaseUrl.replace(/\/$/, "")}${path}`, {
    method: "GET",
    headers: {
      Accept: "application/json",
      ...(headers || {}),
    },
    signal,
    credentials: "include",
  });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      detail = body.detail || body.error || detail;
    } catch {
      // ignore parse errors
    }
    const error = new Error(detail);
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return null;
  return response.json();
}

export function createIncidentService(apiBaseUrl, options = {}) {
  return {
    listIncidents(params = {}, requestOptions = {}) {
      return request(apiBaseUrl, `${buildQuery(params)}`, {
        ...requestOptions,
        headers: { ...options.headers, ...requestOptions.headers },
      });
    },
    getIncident(incidentId, requestOptions = {}) {
      return request(apiBaseUrl, `/${encodeURIComponent(incidentId)}`, {
        ...requestOptions,
        headers: { ...options.headers, ...requestOptions.headers },
      });
    },
    getIncidentStatus(incidentId, requestOptions = {}) {
      return request(
        apiBaseUrl,
        `/${encodeURIComponent(incidentId)}/status`,
        {
          ...requestOptions,
          headers: { ...options.headers, ...requestOptions.headers },
        }
      );
    },
  };
}

export async function listIncidents(apiBaseUrl, params = {}, requestOptions = {}) {
  return createIncidentService(apiBaseUrl).listIncidents(params, requestOptions);
}

export async function getIncident(apiBaseUrl, incidentId, requestOptions = {}) {
  return createIncidentService(apiBaseUrl).getIncident(incidentId, requestOptions);
}

export async function getIncidentStatus(apiBaseUrl, incidentId, requestOptions = {}) {
  return createIncidentService(apiBaseUrl).getIncidentStatus(incidentId, requestOptions);
}
