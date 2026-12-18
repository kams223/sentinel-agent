const status = document.getElementById("status");
const detail = document.getElementById("detail");
const refresh = document.getElementById("refresh");
const card = document.querySelector(".status-card");

async function updateStatus() {
  if (refresh.disabled) return;
  refresh.disabled = true;
  try {
    const invoke = window.__TAURI__?.core?.invoke;
    if (!invoke) throw new Error("Open the Sentinel desktop app to connect.");
    const daemon = await invoke("get_daemon_status");
    status.textContent = "Daemon connected";
    detail.textContent = daemon.mode === "active_defense" ? "Active defense" : "Audit only";
    card.dataset.tone = "online";
  } catch (error) {
    status.textContent = "Daemon unavailable";
    detail.textContent = error instanceof Error ? error.message : String(error);
    card.dataset.tone = "offline";
  } finally {
    refresh.disabled = false;
  }
}

refresh.addEventListener("click", updateStatus);
window.addEventListener("focus", updateStatus);
window.setInterval(updateStatus, 10000);
updateStatus();
