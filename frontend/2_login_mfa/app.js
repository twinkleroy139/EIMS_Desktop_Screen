import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

const email = sessionStorage.getItem("eims_mfa_email") || "nadia.rahman@example.com";
const challengeToken = sessionStorage.getItem("eims_mfa_challenge") || "";
document.getElementById("mfaSub").textContent = `Enter the 6-digit code from your authenticator app for ${email}.`;

let useRecovery = false;
const boxes = [...document.querySelectorAll(".otp-box")];

boxes.forEach((box, idx) => {
  box.addEventListener("input", () => {
    if (box.value && idx < boxes.length - 1) boxes[idx + 1].focus();
  });
  box.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !box.value && idx > 0) boxes[idx - 1].focus();
  });
});

document.getElementById("toggleRecovery").addEventListener("click", (e) => {
  useRecovery = !useRecovery;
  e.target.textContent = useRecovery ? "Use authenticator code instead" : "Use a recovery code instead";
  document.getElementById("mfaSub").textContent = useRecovery
    ? `Enter a single-use recovery code for ${email}.`
    : `Enter the 6-digit code from your authenticator app for ${email}.`;
});

document.getElementById("mfaForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.textContent = "";
  const code = boxes.map((b) => b.value.trim()).join("");

  try {
    const res = await postAuth("/api/auth/login/mfa", {
      mfa_challenge_token: challengeToken,
      code,
      use_recovery_code: useRecovery,
    });
    localStorage.setItem("eims_session_token", res.session_token);
    localStorage.setItem("eims_user", JSON.stringify(res.user));
    window.location.href = "../3_Dashboard_and_Reports/index.html";
  } catch (err) {
    statusEl.textContent = err.message;
  }
});