import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

const pwEl = document.getElementById("password");
const repEl = document.getElementById("repeatPassword");
const statusEl = document.getElementById("statusMsg");
const stepRegister = document.getElementById("stepRegister");
const stepVerify = document.getElementById("stepVerify");

let registeredEmail = "";

function syncChecklist() {
  document.getElementById("chkLen").classList.toggle("pass", pwEl.value.length >= 12);
  document.getElementById("chkCommon").classList.toggle(
    "pass",
    pwEl.value.length > 0 && !pwEl.value.toLowerCase().includes("password")
  );
  const matchEl = document.getElementById("chkMatch");
  if (pwEl.value && pwEl.value === repEl.value) {
    matchEl.textContent = "✓ Both entries match";
    matchEl.classList.add("pass");
  } else {
    matchEl.textContent = "– Both entries match";
    matchEl.classList.remove("pass");
  }
}

pwEl.addEventListener("input", syncChecklist);
repEl.addEventListener("input", syncChecklist);

const boxes = [...document.querySelectorAll(".otp-box")];
boxes.forEach((box, idx) => {
  box.addEventListener("input", () => {
    if (box.value && idx < boxes.length - 1) boxes[idx + 1].focus();
  });
  box.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !box.value && idx > 0) boxes[idx - 1].focus();
  });
});

document.getElementById("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  statusEl.className = "msg-err";
  statusEl.textContent = "";

  registeredEmail = document.getElementById("email").value.trim();
  try {
    const res = await postAuth("/api/auth/register/start", {
      full_name: document.getElementById("fullName").value.trim(),
      email: registeredEmail,
      employee_code: document.getElementById("employeeCode").value.trim(),
      password: pwEl.value,
      repeat_password: repEl.value,
    });
    stepRegister.style.display = "none";
    stepVerify.style.display = "block";
    document.getElementById("verifySub").textContent =
      `Enter the 6-digit verification code sent to ${registeredEmail}.`;
    statusEl.className = "msg-ok";
    statusEl.textContent = res.message;
  } catch (err) {
    statusEl.textContent = err.message;
  }
});

document.getElementById("backRegister").addEventListener("click", () => {
  stepVerify.style.display = "none";
  stepRegister.style.display = "block";
  statusEl.textContent = "";
});

document.getElementById("verifyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  statusEl.className = "msg-err";
  statusEl.textContent = "";

  const code = boxes.map((b) => b.value.trim()).join("");
  try {
    const res = await postAuth("/api/auth/register/verify", {
      email: registeredEmail,
      code,
    });
    sessionStorage.setItem("eims_mfa_email", registeredEmail);
    statusEl.className = "msg-ok";
    statusEl.textContent = `${res.message}`;
    setTimeout(() => {
      window.location.href = "../1_login_password/index.html";
    }, 1000);
  } catch (err) {
    statusEl.textContent = err.message;
  }
});