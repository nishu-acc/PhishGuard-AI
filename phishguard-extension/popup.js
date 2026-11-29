const API_BASE = "http://localhost:5000";
const DASHBOARD_URL = "http://localhost:5173";

// DOM references
const loadingEl = document.getElementById("loading");
const errorEl = document.getElementById("error");
const resultsEl = document.getElementById("results");
const errorMsg = document.getElementById("error-message");
const retryBtn = document.getElementById("retry-btn");
const scanBtn = document.getElementById("scan-btn");
const copyReportBtn = document.getElementById("copy-report-btn");
const copyToast = document.getElementById("copy-toast");
const dashboardBtn = document.getElementById("open-dashboard-btn");
const clearHistoryBtn = document.getElementById("clear-history-btn");
const statusDot = document.getElementById("status-dot");
const statusText = document.getElementById("status-text");

let lastScanResult = null;
let lastScannedURL = "";

// ===== Entry Point =====
document.addEventListener("DOMContentLoaded", () => {
  setupTabs();
  checkBackendStatus();
  scanCurrentTab();
});

retryBtn.addEventListener("click", scanCurrentTab);
scanBtn.addEventListener("click", scanCurrentTab);
copyReportBtn.addEventListener("click", copyReport);
dashboardBtn.addEventListener("click", () => chrome.tabs.create({ url: DASHBOARD_URL }));
clearHistoryBtn.addEventListener("click", clearHistory);

// ===== Tab Navigation =====
function setupTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      const tabId = btn.getAttribute("data-tab");
      document.getElementById(tabId).classList.add("active");
      if (tabId === "history-tab") loadHistory();
      if (tabId === "analytics-tab") loadAnalytics();
    });
  });
}

// ===== Backend Status =====
async function checkBackendStatus() {
  try {
    const res = await fetch(`${API_BASE}/api/health`, { signal: AbortSignal.timeout(3000) });
    if (res.ok) {
      statusDot.className = "status-dot online";
      statusText.textContent = "Backend connected • AI models loaded";
    } else { setOffline(); }
  } catch { setOffline(); }
}

function setOffline() {
  statusDot.className = "status-dot offline";
  statusText.textContent = "Backend offline • Start python app.py";
}

// ===== Core Scan =====
function scanCurrentTab() {
  showLoading();
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs || !tabs.length) { showError("Could not detect the current tab."); return; }
    const url = tabs[0].url;
    if (!url || url.startsWith("chrome://") || url.startsWith("chrome-extension://") || url.startsWith("about:") || url.startsWith("edge://")) {
      showError("Cannot scan browser internal pages.");
      return;
    }
    analyzeURL(url);
  });
}

async function analyzeURL(url) {
  try {
    const response = await fetch(`${API_BASE}/api/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response.ok) throw new Error(`Server returned ${response.status}`);
    const data = await response.json();
    lastScanResult = data;
    lastScannedURL = url;
    showResults(url, data);
    statusDot.className = "status-dot online";
    statusText.textContent = "Backend connected • AI models loaded";

    // Load DOM audit for this domain
    loadDOMAudit(url);
  } catch (err) {
    showError("Could not connect to PhishGuard backend. Make sure the server is running.");
    setOffline();
  }
}

// ===== UI States =====
function showLoading() {
  loadingEl.classList.remove("hidden");
  errorEl.classList.add("hidden");
  resultsEl.classList.add("hidden");
}

function showError(msg) {
  loadingEl.classList.add("hidden");
  errorEl.classList.remove("hidden");
  resultsEl.classList.add("hidden");
  errorMsg.textContent = msg;
}

function showResults(url, data) {
  loadingEl.classList.add("hidden");
  errorEl.classList.add("hidden");
  resultsEl.classList.remove("hidden");

  const score = data.risk_score || 0;
  const riskLevel = getRiskLevel(score);
  const colors = { LOW: "#22c55e", MEDIUM: "#facc15", HIGH: "#f97316", CRITICAL: "#ef4444" };
  const color = colors[riskLevel];

  // Score Ring
  const scoreNumber = document.getElementById("score-number");
  const scoreRing = document.getElementById("score-ring");
  const circumference = 2 * Math.PI * 52;
  scoreRing.style.strokeDasharray = circumference;
  scoreRing.style.strokeDashoffset = circumference;
  setTimeout(() => { scoreRing.style.strokeDashoffset = circumference - (score / 100) * circumference; }, 100);
  scoreRing.style.stroke = color;
  scoreNumber.style.color = color;
  animateNumber(scoreNumber, 0, score, 1000);

  // Badge
  const badge = document.getElementById("risk-badge");
  badge.textContent = riskLevel;
  badge.className = "risk-badge " + (riskLevel === "LOW" ? "safe" : riskLevel.toLowerCase());

  // Verdict
  const verdicts = {
    LOW: "This website appears safe. No threats detected.",
    MEDIUM: "Some suspicious indicators found. Browse with caution.",
    HIGH: "Multiple threats detected! This site is likely unsafe.",
    CRITICAL: "DANGER! Very likely a phishing/scam website!",
  };
  document.getElementById("risk-verdict").textContent = verdicts[riskLevel];
  document.getElementById("scanned-url").textContent = url;

  // Flags
  const flagsSection = document.getElementById("flags-section");
  const flagsList = document.getElementById("flags-list");
  flagsList.innerHTML = "";
  if (data.flags && data.flags.length > 0) {
    flagsSection.classList.remove("hidden");
    data.flags.forEach((flag) => {
      const severity = (flag.severity || "high").toLowerCase();
      const icons = { high: "🔴", medium: "🟡", low: "🔵" };
      const el = document.createElement("div");
      el.className = `flag-item severity-${severity}`;
      el.innerHTML = `<span class="flag-icon">${icons[severity] || "🔴"}</span>
        <div class="flag-details">
          <span class="flag-category">${escapeHtml(flag.category || "Threat")}</span>
          <span class="flag-description">${escapeHtml(flag.description || "")}</span>
        </div>`;
      flagsList.appendChild(el);
    });
  } else { flagsSection.classList.add("hidden"); }

  // Checks
  const checksList = document.getElementById("checks-list");
  checksList.innerHTML = "";
  const checks = [
    { name: "Typosquatting", key: "is_typosquat", detail: data.closest_legitimate ? `Mimics ${data.closest_legitimate}` : null },
    { name: "Homoglyph Attack", key: "has_homoglyphs" },
    { name: "Suspicious Keywords", key: "suspicious_keywords" },
    { name: "Excessive Subdomains", key: "excessive_subdomains" },
    { name: "Suspicious TLD", key: "suspicious_tld" },
    { name: "IP as Domain", key: "ip_as_domain" },
    { name: "Long URL Obfuscation", key: "url_length_suspicious" },
    { name: "@ Symbol in URL", key: "has_at_symbol" },
    { name: "Non-standard Port", key: "port_suspicious" },
  ];
  checks.forEach((check) => {
    const isFail = data[check.key] === true;
    const el = document.createElement("div");
    el.className = "check-item";
    el.innerHTML = `<span class="check-name">${check.name}</span>
      <span class="check-status ${isFail ? "fail" : "pass"}">${isFail ? (check.detail || "DETECTED") : "CLEAN"}</span>`;
    checksList.appendChild(el);
  });

  // Live Webpage Analysis Graph
  const webAnalysisSection = document.getElementById("web-analysis-section");
  if (data.live_webpage_analysis && data.live_webpage_analysis.success) {
    webAnalysisSection.classList.remove("hidden");
    const lwa = data.live_webpage_analysis;
    const nlpScore = lwa.nlp_breakdown?.urgency_dimensions?.manipulation_score || 0;
    const brandScore = lwa.nlp_breakdown?.brand_body_mismatch?.risk_score || 0;
    const credScore = lwa.nlp_breakdown?.credential_request?.risk_score || 0;
    const liveScore = lwa.live_risk_score || 0;
    
    setTimeout(() => {
      document.getElementById("graph-nlp").style.width = `${nlpScore}%`;
      document.getElementById("graph-brand").style.width = `${brandScore}%`;
      document.getElementById("graph-cred").style.width = `${credScore}%`;
      document.getElementById("graph-live").style.width = `${liveScore}%`;
    }, 100);
    
    animateNumber(document.getElementById("score-nlp"), 0, nlpScore, 800);
    animateNumber(document.getElementById("score-brand"), 0, brandScore, 800);
    animateNumber(document.getElementById("score-cred"), 0, credScore, 800);
    animateNumber(document.getElementById("score-live"), 0, liveScore, 800);
  } else {
    if(webAnalysisSection) webAnalysisSection.classList.add("hidden");
  }
}

// ===== DOM Audit Display =====
function loadDOMAudit(url) {
  const section = document.getElementById("dom-audit-section");
  const list = document.getElementById("dom-audit-list");
  list.innerHTML = "";

  try {
    const hostname = new URL(url).hostname;
    chrome.storage.local.get(["dom_audit_results"], (result) => {
      const audits = result.dom_audit_results || {};
      const audit = audits[hostname];
      if (!audit || !audit.threats || audit.threats.length === 0) {
        section.classList.add("hidden");
        return;
      }

      section.classList.remove("hidden");
      audit.threats.forEach((t) => {
        const el = document.createElement("div");
        el.className = "dom-audit-item";
        el.innerHTML = `<span class="dom-audit-icon">🔬</span>
          <div class="dom-audit-text"><strong>${escapeHtml(t.type)}</strong><br>${escapeHtml(t.detail)}</div>`;
        list.appendChild(el);
      });
    });
  } catch { section.classList.add("hidden"); }
}

// ===== Copy Report =====
function copyReport() {
  if (!lastScanResult || !lastScannedURL) return;
  const data = lastScanResult;
  const score = data.risk_score || 0;
  const level = getRiskLevel(score);
  const flagLines = (data.flags || []).map((f) => `  • [${(f.severity || "HIGH").toUpperCase()}] ${f.category}: ${f.description}`).join("\n");
  const checks = [
    ["Typosquatting", data.is_typosquat], ["Homoglyph Attack", data.has_homoglyphs],
    ["Suspicious Keywords", data.suspicious_keywords], ["Excessive Subdomains", data.excessive_subdomains],
    ["Suspicious TLD", data.suspicious_tld], ["IP as Domain", data.ip_as_domain],
    ["Long URL", data.url_length_suspicious], ["@ Symbol", data.has_at_symbol],
    ["Non-standard Port", data.port_suspicious],
  ];
  const checkLines = checks.map(([name, val]) => `  ${val ? "❌" : "✅"} ${name}: ${val ? "DETECTED" : "CLEAN"}`).join("\n");

  const report = `
═══════════════════════════════════════
      PHISHGUARD AI — SCAN REPORT
═══════════════════════════════════════

🔗 URL: ${lastScannedURL}
📅 Date: ${new Date().toLocaleString()}

📊 RISK ASSESSMENT
   Score: ${score} / 100
   Level: ${level}
${data.closest_legitimate ? `   ⚠️ Typosquat Target: ${data.closest_legitimate}` : ""}

${flagLines ? `🚨 THREATS DETECTED\n${flagLines}` : "✅ No specific threats flagged."}

🔍 DETAILED CHECKS
${checkLines}

═══════════════════════════════════════
Generated by PhishGuard AI v4.0
ML Ensemble + DistilBERT + NLP + DOM Audit
═══════════════════════════════════════`.trim();

  navigator.clipboard.writeText(report).then(() => {
    copyToast.classList.remove("hidden");
    setTimeout(() => copyToast.classList.add("hidden"), 2200);
  });
}

// ===== History =====
function loadHistory() {
  chrome.storage.local.get(["scan_history"], (result) => {
    const history = result.scan_history || [];
    const listEl = document.getElementById("history-list");
    listEl.innerHTML = "";
    if (history.length === 0) {
      listEl.innerHTML = `<div class="empty-history"><span>📭</span><p>No scans yet. Browse websites to build history.</p></div>`;
      return;
    }
    history.slice(0, 50).forEach((item, index) => {
      const level = (item.risk_level || "LOW").toLowerCase();
      const badgeClass = level === "low" ? "safe" : level;
      const el = document.createElement("div");
      el.className = "history-item";
      el.style.animationDelay = `${index * 0.04}s`;
      el.innerHTML = `
        <div class="history-score ${badgeClass}">${item.risk_score}</div>
        <div class="history-info">
          <div class="history-url" title="${escapeHtml(item.url)}">${escapeHtml(extractDomain(item.url))}</div>
          <div class="history-meta">
            <span class="history-level ${badgeClass}">${(item.risk_level || "LOW").toUpperCase()}</span>
            <span class="history-time">${getTimeAgo(item.timestamp)}</span>
            ${item.is_typosquat ? '<span class="history-level critical">TYPOSQUAT</span>' : ""}
          </div>
        </div>`;
      listEl.appendChild(el);
    });
  });
}

function clearHistory() {
  chrome.storage.local.set({ scan_history: [], dom_audit_results: {} }, loadHistory);
}

// ===== Analytics =====
function loadAnalytics() {
  chrome.storage.local.get(["scan_history", "dom_audit_results"], (result) => {
    const history = result.scan_history || [];
    const domAudits = result.dom_audit_results || {};

    // Stats
    const total = history.length;
    const safe = history.filter((h) => (h.risk_score || 0) < 25).length;
    const threats = history.filter((h) => (h.risk_score || 0) >= 50).length;

    document.getElementById("stat-total").textContent = total;
    document.getElementById("stat-safe").textContent = safe;
    document.getElementById("stat-threats").textContent = threats;

    // Safety score
    const safetyPercent = total > 0 ? Math.round((safe / total) * 100) : 0;
    const safetyBar = document.getElementById("safety-bar");
    const safetyPercentEl = document.getElementById("safety-percent");
    safetyPercentEl.textContent = `${safetyPercent}%`;
    safetyPercentEl.style.color = safetyPercent >= 80 ? "#22c55e" : safetyPercent >= 50 ? "#facc15" : "#ef4444";
    setTimeout(() => { safetyBar.style.width = `${safetyPercent}%`; }, 100);

    // Risk distribution
    const counts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    history.forEach((h) => { counts[h.risk_level || "LOW"]++; });

    const maxCount = Math.max(...Object.values(counts), 1);
    ["low", "medium", "high", "critical"].forEach((level) => {
      const count = counts[level.toUpperCase()];
      document.getElementById(`bar-${level}`).style.width = `${(count / maxCount) * 100}%`;
      document.getElementById(`count-${level}`).textContent = count;
    });

    // Top threats
    const threatCounts = {};
    history.forEach((h) => {
      (h.flags || []).forEach((f) => {
        threatCounts[f] = (threatCounts[f] || 0) + 1;
      });
    });

    const topThreatsEl = document.getElementById("top-threats");
    const sortedThreats = Object.entries(threatCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);

    if (sortedThreats.length === 0) {
      topThreatsEl.innerHTML = `<p class="empty-text">No threats encountered yet. Stay safe! 🎉</p>`;
    } else {
      topThreatsEl.innerHTML = sortedThreats
        .map(([name, count]) => `<div class="threat-item"><span class="threat-name">${escapeHtml(name)}</span><span class="threat-count">${count}×</span></div>`)
        .join("");
    }

    // DOM Audit Summary
    const domSummaryEl = document.getElementById("dom-summary");
    const auditEntries = Object.entries(domAudits);
    const sitesWithThreats = auditEntries.filter(([_, v]) => v.threats && v.threats.length > 0).length;
    const totalDomThreats = auditEntries.reduce((sum, [_, v]) => sum + (v.threats ? v.threats.length : 0), 0);

    if (auditEntries.length === 0) {
      domSummaryEl.innerHTML = `<p class="empty-text">No DOM audits recorded yet.</p>`;
    } else {
      domSummaryEl.innerHTML = `
        <div class="dom-stat-item"><span>Sites Audited</span><span class="dom-stat-val">${auditEntries.length}</span></div>
        <div class="dom-stat-item"><span>Sites with DOM Threats</span><span class="dom-stat-val">${sitesWithThreats}</span></div>
        <div class="dom-stat-item"><span>Total DOM Threats Found</span><span class="dom-stat-val">${totalDomThreats}</span></div>
        <div class="dom-stat-item"><span>Hidden Iframes Detected</span><span class="dom-stat-val">${countDomThreatType(domAudits, "Hidden iframe")}</span></div>
        <div class="dom-stat-item"><span>External Credential Forms</span><span class="dom-stat-val">${countDomThreatType(domAudits, "External credential form")}</span></div>`;
    }
  });
}

function countDomThreatType(audits, type) {
  let count = 0;
  Object.values(audits).forEach((a) => {
    (a.threats || []).forEach((t) => { if (t.type === type) count++; });
  });
  return count;
}

// ===== Utilities =====
function getRiskLevel(s) { return s < 25 ? "LOW" : s < 50 ? "MEDIUM" : s < 75 ? "HIGH" : "CRITICAL"; }

function animateNumber(el, start, end, duration) {
  const t0 = performance.now();
  (function update(t) {
    const p = Math.min((t - t0) / duration, 1);
    el.textContent = Math.round(start + (end - start) * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(update);
  })(t0);
}

function escapeHtml(s) { const d = document.createElement("div"); d.textContent = s; return d.innerHTML; }
function extractDomain(u) { try { return new URL(u).hostname; } catch { return u; } }

function getTimeAgo(ts) {
  if (!ts) return "";
  const d = (Date.now() - new Date(ts)) / 1000;
  if (d < 60) return "Just now";
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  if (d < 604800) return `${Math.floor(d / 86400)}d ago`;
  return new Date(ts).toLocaleDateString();
}
