import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

const params = new URLSearchParams(window.location.search);
const token = params.get("token") || "";
const email = params.get("email") || "nadia.rahman@example.com";
document.getElementById("forEmail").textContent = `For ${email}`;

const pwInput = document.getElementById("newPassword");
const repInput = document.getElementById("repeatPassword");

function updateChecklist() {
  const p = pwInput.value;
  const r = repInput.value;
  document.getElementById("chkLen").classList.toggle("pass", p.length >= 12);
  document.getElementById("chkCommon").classList.toggle("pass", p.length > 0 && !p.toLowerCase().includes("password"));
  document.getElementById("chkHist").classList.toggle("pass", p.length >= 12);
  const matchEl = document.getElementById("chkMatch");
  if (p && p === r) {
    matchEl.textContent = "✓ Both entries match";
    matchEl.classList.add("pass");
  } else {
    matchEl.textContent = "– Both entries match";
    matchEl.classList.remove("pass");
  }
}

pwInput.addEventListener("input", updateChecklist);
repInput.addEventListener("input", updateChecklist);

document.getElementById("resetForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.className = "msg-err";
  statusEl.textContent = "";

  try {
    const res = await postAuth("/api/auth/password/reset", {
      token,
      email,
      new_password: pwInput.value,
      repeat_password: repInput.value,
    });
    localStorage.removeItem("eims_session_token");
    statusEl.className = "msg-ok";
    statusEl.textContent = `${res.message} Redirecting to sign in...`;
    setTimeout(() => { window.location.href = "../1_login_password/index.html"; }, 1200);
  } catch (err) {
    statusEl.textContent = err.message;
  }
});