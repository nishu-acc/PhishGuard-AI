/**
 * PhishGuard AI — Background Service Worker v4.0
 * Features: Auto-scan, badge, notifications, right-click context menu, message routing.
 */

const API_BASE = "http://localhost:5000";

// ===== Right-Click Context Menu =====
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "phishguard-scan-link",
    title: "🛡️ Scan this link with PhishGuard",
    contexts: ["link"],
  });

  chrome.contextMenus.create({
    id: "phishguard-scan-page",
    title: "🛡️ Scan this page with PhishGuard",
    contexts: ["page"],
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "phishguard-scan-link" && info.linkUrl) {
    scanAndNotify(info.linkUrl, tab.id);
  }
  if (info.menuItemId === "phishguard-scan-page" && tab.url) {
    scanAndNotify(tab.url, tab.id);
  }
});

async function scanAndNotify(url, tabId) {
  try {
    const response = await fetch(`${API_BASE}/api/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) throw new Error("API error");

    const data = await response.json();
    const score = data.risk_score || 0;
    const level = getRiskLevel(score);
    const flags = (data.flags || []).map((f) => f.description).join(", ") || "None";

    // Send result to the content script on the page to show inline
    chrome.tabs.sendMessage(tabId, {
      type: "PHISHGUARD_CONTEXT_RESULT",
      url,
      score,
      level,
      flags: data.flags || [],
      data,
    });

    // Also show a notification
    const emoji = score < 25 ? "✅" : score < 50 ? "⚠️" : "🚨";
    chrome.notifications.create(`pg-ctx-${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: `${emoji} PhishGuard: ${level} Risk (${score}/100)`,
      message: `${url}\n\nFlags: ${flags}`,
      priority: score >= 50 ? 2 : 1,
    });

    saveToHistory(url, data);
  } catch (err) {
    chrome.notifications.create(`pg-err-${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "PhishGuard: Scan Failed",
      message: "Could not connect to backend. Make sure python app.py is running.",
      priority: 1,
    });
  }
}

// ===== Auto-scan on tab update =====
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (!tab.url) return;

  if (
    tab.url.startsWith("chrome://") ||
    tab.url.startsWith("chrome-extension://") ||
    tab.url.startsWith("about:") ||
    tab.url.startsWith("edge://") ||
    tab.url.startsWith("file://")
  ) {
    chrome.action.setBadgeText({ text: "", tabId });
    return;
  }

  scanURL(tab.url, tabId);
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    if (tab.url && !tab.url.startsWith("chrome://") && !tab.url.startsWith("about:")) {
      scanURL(tab.url, activeInfo.tabId);
    }
  } catch (e) {}
});

// ===== Message handler for page_scanner requests =====
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "PHISHGUARD_SCAN_URL") {
    fetch(`${API_BASE}/api/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: msg.url }),
    })
      .then((r) => r.json())
      .then((data) => sendResponse({ success: true, data }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true; // async response
  }

  if (msg.type === "PHISHGUARD_GET_ANALYTICS") {
    chrome.storage.local.get(["scan_history"], (result) => {
      sendResponse({ history: result.scan_history || [] });
    });
    return true;
  }
});

// ===== Core scan =====
async function scanURL(url, tabId) {
  try {
    const response = await fetch(`${API_BASE}/api/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) {
      setBadge(tabId, "?", "#71717a");
      return;
    }

    const data = await response.json();
    const score = data.risk_score || 0;

    if (score < 25) {
      setBadge(tabId, "✓", "#22c55e");
    } else if (score < 50) {
      setBadge(tabId, score.toString(), "#facc15");
    } else if (score < 75) {
      setBadge(tabId, score.toString(), "#f97316");
    } else {
      setBadge(tabId, score.toString(), "#ef4444");
    }

    saveToHistory(url, data);

    if (score >= 50) {
      sendDangerNotification(url, score, data);
    }

    // Send result to page scanner content script for page-level warnings
    try {
      chrome.tabs.sendMessage(tabId, {
        type: "PHISHGUARD_PAGE_RESULT",
        score,
        level: getRiskLevel(score),
        flags: data.flags || [],
      });
    } catch (e) {}
  } catch (err) {
    setBadge(tabId, "off", "#52525b");
  }
}

function setBadge(tabId, text, color) {
  chrome.action.setBadgeText({ text, tabId });
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeTextColor({ color: "#ffffff", tabId });
}

function sendDangerNotification(url, score, data) {
  const riskLevel = score >= 75 ? "CRITICAL" : "HIGH";
  const flags = (data.flags || []).map((f) => f.category).join(", ") || "Suspicious patterns";

  const domain = new URL(url).hostname;
  chrome.storage.local.get(["notified_domains"], (result) => {
    const notified = result.notified_domains || {};
    const now = Date.now();
    if (notified[domain] && now - notified[domain] < 5 * 60 * 1000) return;

    notified[domain] = now;
    chrome.storage.local.set({ notified_domains: notified });

    chrome.notifications.create(`phishguard-${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: `⚠️ PhishGuard: ${riskLevel} Risk Detected!`,
      message: `${url}\n\nRisk Score: ${score}/100\nThreats: ${flags}`,
      priority: 2,
    });
  });
}

function saveToHistory(url, data) {
  chrome.storage.local.get(["scan_history"], (result) => {
    const history = result.scan_history || [];

    history.unshift({
      url,
      risk_score: data.risk_score || 0,
      risk_level: getRiskLevel(data.risk_score || 0),
      flags: (data.flags || []).map((f) => f.category),
      is_typosquat: data.is_typosquat || false,
      closest_legitimate: data.closest_legitimate || null,
      timestamp: new Date().toISOString(),
    });

    chrome.storage.local.set({ scan_history: history.slice(0, 200) });
  });
}

function getRiskLevel(score) {
  if (score < 25) return "LOW";
  if (score < 50) return "MEDIUM";
  if (score < 75) return "HIGH";
  return "CRITICAL";
}
