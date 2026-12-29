export const AUTH_API_BASE = window.EIMS_API_BASE || "http://localhost:8000";

export async function postAuth(path, payload) {
  const res = await fetch(`${AUTH_API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || "Request failed.");
  }
  return data;
}