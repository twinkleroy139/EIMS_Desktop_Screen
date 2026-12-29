import { renderBrandPanel } from "../shared/brand_panel.js";
import { AUTH_API_BASE, postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

const params = new URLSearchParams(window.location.search);
const inviteToken = params.get("token") || "";
const emailEl = document.getElementById("email");

if (inviteToken) {
  fetch(`${AUTH_API_BASE}/api/auth/activate/info?invite_token=${encodeURIComponent(inviteToken)}`)
    .then((r) => (r.ok ? r.json() : null))
    .then((info) => {
      if (info && info.ok) {
        document.getElementById("welcomeTitle").textContent = `Welcome, ${info.first_name}`;
        document.getElementById("inviteSub").textContent =
          `${info.inviter_name} created an account for you. Choose a password to start using it.`;
        emailEl.value = info.email;
      }
    })
    .catch(() => {});
}

const pwEl = document.getElementById("password");
const repEl = document.getElementById("repeatPassword");

function syncChecks() {
  document.getElementById("chkLen").classList.toggle("pass", pwEl.value.length >= 12);
  document.getElementById("chkCommon").classList.toggle("pass", pwEl.value.length > 0 && !pwEl.value.toLowerCase().includes("password"));
  const m = document.getElementById("chkMatch");
  if (pwEl.value && pwEl.value === repEl.value) {
    m.textContent = "✓ Both entries match";
    m.classList.add("pass");
  } else {
    m.textContent = "– Both entries match";
    m.classList.remove("pass");
  }
}

pwEl.addEventListener("input", syncChecks);
repEl.addEventListener("input", syncChecks);

document.getElementById("activateForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.textContent = "";

  try {
    const res = await postAuth("/api/auth/activate/complete", {
      invite_token: inviteToken,
      email: emailEl.value.trim(),
      password: pwEl.value,
      repeat_password: repEl.value,
    });
    sessionStorage.setItem("eims_mfa_setup_token", res.mfa_setup_token);
    window.location.href = "../6_mfa_setup/index.html";
  } catch (err) {
    statusEl.textContent = err.message;
  }
});