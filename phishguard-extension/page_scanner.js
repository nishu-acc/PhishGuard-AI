/**
 * PhishGuard AI — Page Scanner v4.0
 * Runs on EVERY website. Provides:
 *   1. Link Hover X-Ray — tooltip on any link showing risk before clicking
 *   2. Form Submission Guardian — warns before entering passwords on suspicious sites
 *   3. Live DOM Security Audit — detects hidden iframes, external form targets, obfuscated redirects
 *   4. Danger Banner — shows a warning bar at the top when a page is HIGH/CRITICAL risk
 */

// ===== Configuration =====
const SCAN_CACHE = new Map(); // Cache link scan results to avoid re-scanning
const TOOLTIP_DELAY = 400; // ms before tooltip appears on hover
let hoverTimer = null;
let activeTooltip = null;
let pageScanResult = null; // Result from background auto-scan

// ===== 1. LINK HOVER X-RAY =====
// Shows a floating risk tooltip when hovering over any <a> link

document.addEventListener("mouseover", (e) => {
  const link = e.target.closest("a[href]");
  if (!link) return;

  const href = link.href;
  if (!href || href.startsWith("javascript:") || href.startsWith("#") || href.startsWith("mailto:")) return;

  clearTimeout(hoverTimer);
  hoverTimer = setTimeout(() => {
    showLinkTooltip(link, href);
  }, TOOLTIP_DELAY);
});

document.addEventListener("mouseout", (e) => {
  const link = e.target.closest("a[href]");
  if (link) {
    clearTimeout(hoverTimer);
    removeTooltip();
  }
});

async function showLinkTooltip(linkEl, url) {
  // Check cache first
  if (SCAN_CACHE.has(url)) {
    renderTooltip(linkEl, SCAN_CACHE.get(url));
    return;
  }

  // Show a "scanning..." tooltip while waiting
  renderTooltip(linkEl, { loading: true });

  try {
    const response = await new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(
        { type: "PHISHGUARD_SCAN_URL", url },
        (res) => {
          if (chrome.runtime.lastError) {
            reject(chrome.runtime.lastError);
          } else {
            resolve(res);
          }
        }
      );
    });

    if (response && response.success) {
      const data = response.data;
      const result = {
        score: data.risk_score || 0,
        level: getRiskLevel(data.risk_score || 0),
        flags: data.flags || [],
        is_typosquat: data.is_typosquat || false,
        closest_legitimate: data.closest_legitimate || null,
      };
      SCAN_CACHE.set(url, result);
      renderTooltip(linkEl, result);
    }
  } catch (err) {
    // Silently fail — don't bother user
    removeTooltip();
  }
}

function renderTooltip(linkEl, data) {
  removeTooltip();

  const tooltip = document.createElement("div");
  tooltip.className = "pg-xray-tooltip";
  tooltip.id = "pg-xray-tooltip";

  if (data.loading) {
    tooltip.innerHTML = `
      <div class="pg-xray-header loading">
        <div class="pg-xray-spinner"></div>
        <span>Scanning link...</span>
      </div>`;
  } else {
    const colors = { LOW: "#22c55e", MEDIUM: "#facc15", HIGH: "#f97316", CRITICAL: "#ef4444" };
    const emojis = { LOW: "✅", MEDIUM: "⚠️", HIGH: "🔶", CRITICAL: "🚨" };
    const color = colors[data.level] || "#22c55e";
    const emoji = emojis[data.level] || "✅";

    let flagsHtml = "";
    if (data.flags.length > 0) {
      flagsHtml = data.flags
        .slice(0, 3)
        .map((f) => `<div class="pg-xray-flag">• ${escapeHtml(f.description || f.category)}</div>`)
        .join("");
    }

    let typoWarning = "";
    if (data.is_typosquat && data.closest_legitimate) {
      typoWarning = `<div class="pg-xray-typo">⚠️ Mimics <strong>${escapeHtml(data.closest_legitimate)}</strong></div>`;
    }

    tooltip.innerHTML = `
      <div class="pg-xray-header" style="border-left: 3px solid ${color};">
        <span class="pg-xray-emoji">${emoji}</span>
        <span class="pg-xray-score" style="color: ${color};">${data.score}/100</span>
        <span class="pg-xray-level" style="color: ${color};">${data.level}</span>
      </div>
      ${typoWarning}
      ${flagsHtml}
      <div class="pg-xray-footer">PhishGuard AI X-Ray</div>`;
  }

  // Position near the link
  const rect = linkEl.getBoundingClientRect();
  tooltip.style.top = `${window.scrollY + rect.bottom + 6}px`;
  tooltip.style.left = `${window.scrollX + rect.left}px`;

  document.body.appendChild(tooltip);
  activeTooltip = tooltip;

  // Reposition if off-screen
  requestAnimationFrame(() => {
    const tooltipRect = tooltip.getBoundingClientRect();
    if (tooltipRect.right > window.innerWidth - 10) {
      tooltip.style.left = `${window.innerWidth - tooltipRect.width - 10}px`;
    }
    if (tooltipRect.bottom > window.innerHeight - 10) {
      tooltip.style.top = `${window.scrollY + rect.top - tooltipRect.height - 6}px`;
    }
  });
}

function removeTooltip() {
  const existing = document.getElementById("pg-xray-tooltip");
  if (existing) existing.remove();
  activeTooltip = null;
}

// ===== 2. FORM SUBMISSION GUARDIAN =====
// Detects password fields and warns if the page domain is suspicious

function initFormGuardian() {
  // Watch for password fields being focused
  document.addEventListener(
    "focusin",
    (e) => {
      if (e.target.type === "password") {
        checkFormSafety(e.target);
      }
    },
    true
  );

  // Intercept form submissions
  document.addEventListener(
    "submit",
    (e) => {
      const form = e.target;
      const hasPassword = form.querySelector('input[type="password"]');
      if (!hasPassword) return;

      const action = form.action || window.location.href;
      const actionDomain = getDomain(action);
      const pageDomain = getDomain(window.location.href);

      // Warn if form submits to a DIFFERENT domain (credential exfiltration)
      if (actionDomain && pageDomain && actionDomain !== pageDomain) {
        e.preventDefault();
        showFormWarning(
          form,
          `⚠️ This form sends your password to a DIFFERENT domain!\n\nPage: ${pageDomain}\nForm target: ${actionDomain}\n\nThis is a common phishing technique. Proceed anyway?`,
          () => {
            form.submit();
          }
        );
      }
    },
    true
  );
}

function checkFormSafety(passwordField) {
  // If the page has already been flagged as dangerous, show warning
  if (pageScanResult && pageScanResult.score >= 50) {
    showPasswordWarning(passwordField);
  }

  // Check if the form action goes to an external domain
  const form = passwordField.closest("form");
  if (form && form.action) {
    const formDomain = getDomain(form.action);
    const pageDomain = getDomain(window.location.href);
    if (formDomain && pageDomain && formDomain !== pageDomain) {
      showPasswordWarning(passwordField);
    }
  }
}

function showPasswordWarning(passwordField) {
  // Don't show duplicate warnings
  if (document.getElementById("pg-password-warn")) return;

  const warn = document.createElement("div");
  warn.id = "pg-password-warn";
  warn.className = "pg-password-warning";
  warn.innerHTML = `
    <span class="pg-pw-icon">🛡️</span>
    <div class="pg-pw-text">
      <strong>PhishGuard Warning:</strong> Be careful entering your password here.
      This page has suspicious indicators.
    </div>
    <button class="pg-pw-dismiss" id="pg-pw-dismiss">✕</button>
  `;

  passwordField.parentNode.insertBefore(warn, passwordField);

  document.getElementById("pg-pw-dismiss").addEventListener("click", () => {
    warn.remove();
  });
}

function showFormWarning(form, message, onProceed) {
  const proceed = confirm(message);
  if (proceed) onProceed();
}

// ===== 3. LIVE DOM SECURITY AUDIT =====
// Scans the page for hidden threats in the DOM

function runDOMAudit() {
  const threats = [];

  // Check for hidden iframes (often used for clickjacking or credential theft)
  const iframes = document.querySelectorAll("iframe");
  iframes.forEach((iframe) => {
    const style = window.getComputedStyle(iframe);
    const isHidden =
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.opacity === "0" ||
      (parseInt(style.width) <= 1 && parseInt(style.height) <= 1);

    if (isHidden && iframe.src) {
      threats.push({
        type: "Hidden iframe",
        severity: "high",
        detail: `Hidden iframe loading: ${iframe.src.substring(0, 80)}`,
        element: iframe,
      });
    }
  });

  // Check for forms submitting to external domains
  const forms = document.querySelectorAll("form[action]");
  const pageDomain = getDomain(window.location.href);
  forms.forEach((form) => {
    const actionDomain = getDomain(form.action);
    if (actionDomain && pageDomain && actionDomain !== pageDomain) {
      const hasPassword = form.querySelector('input[type="password"]');
      threats.push({
        type: hasPassword ? "External credential form" : "External form submission",
        severity: hasPassword ? "critical" : "medium",
        detail: `Form submits to: ${actionDomain}`,
        element: form,
      });
    }
  });

  // Check for data: or javascript: links (obfuscation techniques)
  const suspiciousLinks = document.querySelectorAll('a[href^="data:"], a[href^="javascript:"]');
  if (suspiciousLinks.length > 0) {
    threats.push({
      type: "Obfuscated links",
      severity: "medium",
      detail: `${suspiciousLinks.length} link(s) use data: or javascript: protocol`,
    });
  }

  // Check for meta refresh redirects
  const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
  if (metaRefresh) {
    const content = metaRefresh.getAttribute("content") || "";
    if (content.toLowerCase().includes("url=")) {
      threats.push({
        type: "Auto-redirect",
        severity: "high",
        detail: `Page auto-redirects via meta refresh: ${content.substring(0, 60)}`,
      });
    }
  }

  // Check for base tag hijacking
  const baseTag = document.querySelector("base[href]");
  if (baseTag) {
    const baseDomain = getDomain(baseTag.href);
    if (baseDomain && baseDomain !== pageDomain) {
      threats.push({
        type: "Base tag hijack",
        severity: "critical",
        detail: `<base> tag redirects all links to: ${baseDomain}`,
      });
    }
  }

  // Store results for the popup analytics
  chrome.storage.local.get(["dom_audit_results"], (result) => {
    const audits = result.dom_audit_results || {};
    audits[window.location.hostname] = {
      threats,
      timestamp: new Date().toISOString(),
      url: window.location.href,
    };
    chrome.storage.local.set({ dom_audit_results: audits });
  });

  return threats;
}

// ===== 4. DANGER BANNER =====
// Shows a warning banner at the top of the page for HIGH/CRITICAL sites

function showDangerBanner(score, level, flags) {
  if (document.getElementById("pg-danger-banner")) return;
  if (score < 50) return;

  const colors = { HIGH: "#f97316", CRITICAL: "#ef4444" };
  const color = colors[level] || "#f97316";

  const banner = document.createElement("div");
  banner.id = "pg-danger-banner";
  banner.className = "pg-danger-banner";
  banner.style.background = `linear-gradient(90deg, ${color}dd, ${color}aa)`;

  const flagText = flags.map((f) => f.category || f.description).join(" • ") || "Suspicious patterns detected";

  banner.innerHTML = `
    <div class="pg-banner-content">
      <span class="pg-banner-icon">🛡️</span>
      <div class="pg-banner-text">
        <strong>PhishGuard AI: ${level} RISK (${score}/100)</strong>
        <span>${escapeHtml(flagText)}</span>
      </div>
      <button class="pg-banner-close" id="pg-banner-close">✕</button>
    </div>
  `;

  document.body.prepend(banner);
  document.body.style.marginTop = "48px";

  document.getElementById("pg-banner-close").addEventListener("click", () => {
    banner.remove();
    document.body.style.marginTop = "";
  });
}

// ===== Message Listeners =====
chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "PHISHGUARD_PAGE_RESULT") {
    pageScanResult = msg;
    if (msg.score >= 50) {
      showDangerBanner(msg.score, msg.level, msg.flags);
    }

    // Run DOM audit after we know the page risk
    const domThreats = runDOMAudit();
    if (domThreats.length > 0 && msg.score < 50) {
      // Even if URL looks safe, DOM has threats — show a softer warning
      showDangerBanner(
        Math.max(msg.score, 50),
        "HIGH",
        domThreats.map((t) => ({ category: t.type, description: t.detail }))
      );
    }
  }

  if (msg.type === "PHISHGUARD_CONTEXT_RESULT") {
    // Show an inline result card for right-click scans
    showContextResultCard(msg);
  }
});

function showContextResultCard(msg) {
  // Remove any existing card
  const existing = document.getElementById("pg-context-card");
  if (existing) existing.remove();

  const colors = { LOW: "#22c55e", MEDIUM: "#facc15", HIGH: "#f97316", CRITICAL: "#ef4444" };
  const color = colors[msg.level] || "#22c55e";

  const card = document.createElement("div");
  card.id = "pg-context-card";
  card.className = "pg-context-card";

  const flagsHtml = (msg.flags || [])
    .slice(0, 4)
    .map((f) => `<div class="pg-ctx-flag">• ${escapeHtml(f.description || f.category)}</div>`)
    .join("");

  card.innerHTML = `
    <div class="pg-ctx-header">
      <span class="pg-ctx-shield">🛡️</span>
      <span class="pg-ctx-title">PhishGuard AI Scan</span>
      <button class="pg-ctx-close" id="pg-ctx-close">✕</button>
    </div>
    <div class="pg-ctx-body">
      <div class="pg-ctx-score" style="color: ${color}; border-color: ${color};">
        ${msg.score}<span class="pg-ctx-of">/100</span>
      </div>
      <div class="pg-ctx-level" style="color: ${color};">${msg.level}</div>
      <div class="pg-ctx-url">${escapeHtml(msg.url)}</div>
      ${flagsHtml}
    </div>
  `;

  document.body.appendChild(card);

  document.getElementById("pg-ctx-close").addEventListener("click", () => card.remove());

  // Auto-remove after 8 seconds
  setTimeout(() => {
    if (card.parentNode) card.remove();
  }, 8000);
}

// ===== Init =====
function init() {
  initFormGuardian();
  // Run DOM audit after page fully loads
  setTimeout(() => runDOMAudit(), 2000);
}

// ===== Utilities =====
function getRiskLevel(score) {
  if (score < 25) return "LOW";
  if (score < 50) return "MEDIUM";
  if (score < 75) return "HIGH";
  return "CRITICAL";
}

function getDomain(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str || "";
  return div.innerHTML;
}

// Start
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
