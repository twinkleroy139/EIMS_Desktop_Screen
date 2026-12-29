import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.textContent = "";

  const email = document.getElementById("email").value.trim();
  const password = document.getElementById("password").value;

  try {
    const res = await postAuth("/api/auth/login/password", { email, password });
    sessionStorage.setItem("eims_mfa_email", email);
    sessionStorage.setItem("eims_mfa_challenge", res.mfa_challenge_token);

    if (res.next_step === "mfa_setup") {
      sessionStorage.setItem("eims_mfa_setup_token", res.mfa_challenge_token);
      window.location.href = "../6_mfa_setup/index.html";
    } else {
      window.location.href = "../2_login_mfa/index.html";
    }
  } catch (err) {
    statusEl.textContent = err.message;
  }
});