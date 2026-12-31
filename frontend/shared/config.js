const isLocal =
  window.location.hostname === "localhost" ||
  window.location.hostname === "127.0.0.1";

export const AUTH_API_BASE =
  window.EIMS_API_BASE ||
  (isLocal ? "http://localhost:8000" : "https://eims-auth-api.onrender.com");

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