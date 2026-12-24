document.addEventListener("DOMContentLoaded", () => {
  const menu = document.getElementById("menu-btn"), sb = document.getElementById("sidebar");
  if (menu && sb) menu.addEventListener("click", () => sb.classList.toggle("open"));

  document.querySelectorAll("form[data-confirm]").forEach(f =>
    f.addEventListener("submit", e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

  document.querySelectorAll("form[data-loading]").forEach(f =>
    f.addEventListener("submit", () => {
      const b = f.querySelector("button"), sp = f.querySelector(".spinner");
      if (sp) sp.hidden = false;
      if (b) setTimeout(() => { b.disabled = true; }, 0);
    }));

  setTimeout(() => document.querySelectorAll(".alert-success,.alert-info").forEach(a => a.remove()), 6000);

  const holder = document.getElementById("chart-data");
  if (!holder) return;
  const wait = () => window.Chart ? draw() : setTimeout(wait, 100);
  const draw = () => {
    const s = JSON.parse(holder.dataset.stats);
    const levels = ["Low", "Medium", "High", "Critical"];  // JSON keys arrive sorted by name; colours follow this order
    Chart.defaults.color = "#8a96c4"; Chart.defaults.borderColor = "#1f2b57";
    new Chart(document.getElementById("chart-threat"), { type: "doughnut",
      data: { labels: ["Phishing", "Legitimate", "Official website"], datasets: [{ data: [s.phishing, s.legitimate, s.official], backgroundColor: ["#ef4444", "#22c55e", "#38bdf8"], borderWidth: 0 }] },
      options: { maintainAspectRatio: false } });
    new Chart(document.getElementById("chart-risk"), { type: "bar",
      data: { labels: levels, datasets: [{ label: "Investigations", data: levels.map(l => s.risk_levels[l] || 0), backgroundColor: ["#22c55e", "#f59e0b", "#f97316", "#ef4444"] }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
    new Chart(document.getElementById("chart-activity"), { type: "line",
      data: { labels: s.activity.labels.map(d => d.slice(5)), datasets: [{ label: "Investigations", data: s.activity.values, borderColor: "#22d3ee", backgroundColor: "rgba(34,211,238,.15)", fill: true, tension: .3 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
  };
  wait();
});
