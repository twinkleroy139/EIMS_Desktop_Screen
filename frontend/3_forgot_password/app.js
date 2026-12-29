import { renderBrandPanel } from "../shared/brand_panel.js";
import { postAuth } from "../shared/config.js";

renderBrandPanel("brandPane");

document.getElementById("forgotForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("statusMsg");
  statusEl.className = "msg-ok";
  statusEl.textContent = "";

  const email = document.getElementById("email").value.trim();
  try {
    const res = await postAuth("/api/auth/password/forgot", { email });
    statusEl.textContent = res.message;
  } catch (err) {
    statusEl.className = "msg-err";
    statusEl.textContent = err.message;
  }
});