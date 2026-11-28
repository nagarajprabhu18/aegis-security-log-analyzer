const $ = id => document.getElementById(id);
const uploadForm = $("uploadForm");
const logFile = $("logFile");
const dropzone = $("dropzone");
let latestSummary = null;

logFile.addEventListener("change", () => {
  $("selectedFile").textContent = logFile.files[0] ? `${logFile.files[0].name} · ${(logFile.files[0].size/1024).toFixed(1)} KB` : "No file selected";
});
["dragenter","dragover"].forEach(evt => dropzone.addEventListener(evt, e => {e.preventDefault();dropzone.classList.add("dragover")}));
["dragleave","drop"].forEach(evt => dropzone.addEventListener(evt, e => {e.preventDefault();dropzone.classList.remove("dragover")}));
dropzone.addEventListener("drop", e => {
  if (e.dataTransfer.files.length) {
    logFile.files = e.dataTransfer.files;
    logFile.dispatchEvent(new Event("change"));
  }
});

function esc(s) {
  return String(s ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function shortTime(s) {
  if (!s) return "—";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? s : d.toLocaleString();
}
async function refreshDashboard() {
  const [summaryRes, eventRes] = await Promise.all([
    fetch("/api/summary"), fetch(`/api/events?limit=12&type=${encodeURIComponent($("eventFilter").value)}`)
  ]);
  if (!summaryRes.ok || !eventRes.ok) throw new Error("Could not load dashboard data.");
  const data = await summaryRes.json();
  const eventData = await eventRes.json();
  latestSummary = data;
  $("totalEvents").textContent = data.total_events;
  $("highSeverity").textContent = data.high_severity;
  $("failedLogins").textContent = data.failed_logins;
  $("successfulLogins").textContent = data.successful_logins;
  $("eventRows").innerHTML = eventData.events.length ? eventData.events.map(e => `
    <tr><td>${esc(e.event_type.replaceAll("_"," "))}</td>
    <td><span class="severity ${esc(e.severity)}">${esc(e.severity)}</span></td>
    <td>${esc(e.username)}</td><td>${esc(e.source_ip)}</td><td>${esc(shortTime(e.event_time))}</td></tr>`).join("") :
    '<tr><td colspan="5" class="empty">No matching events. Import a log file or change the filter.</td></tr>';
  $("eventCount").textContent = `${eventData.events.length} events shown`;
  renderIPs(data.top_failed_ips || []);
}
function renderIPs(items) {
  const max = Math.max(1, ...items.map(x => x.attempts));
  $("ipList").innerHTML = items.length ? items.map(x => `
    <div class="ip-item"><div class="ip-row"><span>${esc(x.source_ip)}</span><b>${x.attempts} failures</b></div>
    <div class="bar-track"><div class="bar-fill" style="width:${Math.max(4, x.attempts/max*100)}%"></div></div></div>`).join("") :
    '<div class="empty-ip">No source IP activity yet.</div>';
}
uploadForm.addEventListener("submit", async e => {
  e.preventDefault();
  const file = logFile.files[0];
  if (!file) return;
  $("uploadBtn").disabled = true;
  $("uploadBtn").querySelector("span").textContent = "Analyzing log…";
  $("uploadFeedback").textContent = "";
  try {
    const body = new FormData(); body.append("file", file);
    const res = await fetch("/api/ingest", {method:"POST", body});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Ingestion failed.");
    $("uploadFeedback").textContent = `${data.message} ${data.new_events_saved} new events saved · ${data.ignored_lines} unrecognized lines ignored · ${data.duplicate_events} duplicates skipped.`;
    await refreshDashboard();
  } catch(err) {
    $("uploadFeedback").textContent = `Error: ${err.message}`;
    $("uploadFeedback").style.color = "#ff8c9b";
  } finally {
    $("uploadBtn").disabled = false;
    $("uploadBtn").querySelector("span").textContent = "Analyze log file";
  }
});
$("eventFilter").addEventListener("change", () => refreshDashboard().catch(e => console.error(e)));
$("refreshBtn").addEventListener("click", () => refreshDashboard().catch(e => alert(e.message)));
$("loadSample").addEventListener("click", async () => {
  try {
    const res = await fetch("/api/sample", {method:"POST"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Could not load sample.");
    $("uploadFeedback").style.color = "#5cddb0";
    $("uploadFeedback").textContent = `Sample loaded: ${data.new_events_saved} new events saved.`;
    await refreshDashboard();
  } catch(e) { alert(e.message); }
});
$("clearData").addEventListener("click", async () => {
  if (!confirm("Delete all imported events from the local SQLite database? This cannot be undone.")) return;
  const res = await fetch("/api/clear", {method:"POST"});
  const data = await res.json();
  $("uploadFeedback").style.color = "#5cddb0";
  $("uploadFeedback").textContent = data.message;
  await refreshDashboard();
});
refreshDashboard().catch(e => console.error(e));
