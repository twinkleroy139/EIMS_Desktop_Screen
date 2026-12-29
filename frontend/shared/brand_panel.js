export function renderBrandPanel(containerId) {
  const el = document.getElementById(containerId);
  if (!el) return;
  el.innerHTML = `
    <div class="brand-top">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <rect x="4" y="2" width="16" height="20" rx="3"/>
        <circle cx="12" cy="11" r="2.5"/>
        <path d="M7.5 17.5c1-2 8-2 9 0"/>
      </svg>
      <span>EIMS</span>
    </div>

    <div class="badge-stage">
      <div class="emp-badge">
        <div class="emp-avatar">AH</div>
        <div>
          <div class="emp-code">EMP-1001</div>
          <div class="emp-name">Amelia Hart</div>
          <div class="emp-role">Senior Agent, Support</div>
        </div>
      </div>
      <h1 class="brand-headline">One code. The whole employee record.</h1>
    </div>

    <div class="brand-footer">Design mockup with fictional data</div>
  `;
}