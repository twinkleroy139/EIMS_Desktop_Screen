import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

let pendingSetupToken = "";
const setupToken = sessionStorage.getItem("eims_mfa_setup_token") || "";
const boxes = [...document.querySelectorAll(".otp-box")];

boxes.forEach((box, idx) => {
  box.addEventListener("input", () => {
    if (box.value && idx < boxes.length - 1) boxes[idx + 1].focus();
  });
  box.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !box.value && idx > 0) boxes[idx - 1].focus();
  });
});

async function initEnrollment() {
  if (!setupToken) return;
  try {
    const data = await postAuth("/api/auth/mfa/setup/init", { mfa_setup_token: setupToken });
    pendingSetupToken = data.pending_setup_token;
    document.getElementById("qrBox").innerHTML = `<img src="${data.qr_data_url}" alt="Authenticator QR" />`;
    document.getElementById("manualKey").textContent = data.manual_key;
  } catch (err) {
    document.getElementById("statusMsg").textContent = err.message;
  }
}

initEnrollment();

document.getElementById("mfaSetupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.className = "msg-err";
  statusEl.textContent = "";

  const code = boxes.map((b) => b.value.trim()).join("");
  try {
    const res = await postAuth("/api/auth/mfa/setup/confirm", {
      mfa_setup_token: pendingSetupToken,
      code,
    });
    localStorage.setItem("eims_session_token", res.session_token);
    statusEl.className = "msg-ok";
    statusEl.textContent = res.message;

    const codesHtml = res.recovery_codes.map((c) => `<div>${c}</div>`).join("");
    document.getElementById("recoveryBox").innerHTML = `
      <div class="callout-box">
        <strong>10 Recovery Codes (save somewhere safe):</strong>
        <div class="recovery-grid">${codesHtml}</div>
        <button class="btn-primary" style="margin-top:14px;" id="goDash">Continue</button>
      </div>
    `;
    document.getElementById("goDash").addEventListener("click", () => {
      window.location.href = "../3_Dashboard_and_Reports/index.html";
    });
  } catch (err) {
    statusEl.textContent = err.message;
  }
});