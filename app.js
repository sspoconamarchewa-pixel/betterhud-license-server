const tokenInput = document.getElementById("adminToken");
const generateResult = document.getElementById("generateResult");
const lookupResult = document.getElementById("lookupResult");
const licensesTable = document.getElementById("licensesTable");
const logsList = document.getElementById("logsList");

tokenInput.value = localStorage.getItem("adminToken") || "";

document.getElementById("saveToken").addEventListener("click", () => {
  localStorage.setItem("adminToken", tokenInput.value.trim());
});

document.getElementById("generateBtn").addEventListener("click", async () => {
  const result = await api("/api/generate", {
    method: "POST",
    body: JSON.stringify({
      clientName: document.getElementById("clientName").value,
      hwid: document.getElementById("hwid").value
    })
  });
  generateResult.textContent = JSON.stringify(result, null, 2);
  refreshLicenses();
});

document.getElementById("lookupBtn").addEventListener("click", () => lookupLicense());
document.getElementById("blockBtn").addEventListener("click", () => mutateLicense("/api/block"));
document.getElementById("unblockBtn").addEventListener("click", () => mutateLicense("/api/unblock"));
document.getElementById("refreshLicenses").addEventListener("click", refreshLicenses);
document.getElementById("refreshLogs").addEventListener("click", refreshLogs);

refreshLicenses();
refreshLogs();

async function lookupLicense() {
  const key = document.getElementById("lookupKey").value.trim();
  if (!key) {
    return;
  }
  const result = await api(`/api/status/${encodeURIComponent(key)}`);
  lookupResult.textContent = JSON.stringify(result, null, 2);
}

async function mutateLicense(endpoint) {
  const key = document.getElementById("lookupKey").value.trim();
  if (!key) {
    return;
  }
  const result = await api(endpoint, {
    method: "POST",
    body: JSON.stringify({ licenseKey: key })
  });
  lookupResult.textContent = JSON.stringify(result, null, 2);
  refreshLicenses();
  refreshLogs();
}

async function refreshLicenses() {
  const result = await api("/api/licenses");
  licensesTable.innerHTML = "";
  for (const license of result.licenses || []) {
    const row = document.createElement("tr");
    const status = license.expired ? "EXPIRED" : (license.blocked ? "BLOCKED" : (license.used ? "ACTIVE" : "NEW"));
    row.innerHTML = `
      <td>${license.key}</td>
      <td class="${license.expired || license.blocked ? "status-blocked" : (license.used ? "status-active" : "status-pending")}">${status}</td>
      <td>${license.hwid || "-"}</td>
      <td>${license.clientName || "-"}</td>
      <td>${license.usedAt || "-"}</td>
      <td>${license.expiredAt || license.blockedAt || "-"}</td>
    `;
    licensesTable.appendChild(row);
  }
}

async function refreshLogs() {
  const result = await api("/api/logs");
  logsList.innerHTML = "";
  for (const entry of result.logs || []) {
    const el = document.createElement("div");
    el.className = "log-item";
    el.textContent = `[${entry.created}] ${entry.type} | ${entry.licenseKey || "-"} | ${entry.hwid || "-"} | ${entry.message}`;
    logsList.appendChild(el);
  }
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "x-admin-token": tokenInput.value.trim(),
      ...(options.headers || {})
    }
  });
  return response.json();
}
