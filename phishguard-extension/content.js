/**
 * PhishGuard AI — Content Script
 * Injects a "Scan with PhishGuard" button into Gmail and Outlook webmail.
 * When clicked, it extracts the email body and sends it to the backend for analysis.
 */

const API_BASE = "http://localhost:5000";

// Track what we've already injected into to avoid duplicates
const injectedEmails = new WeakSet();

// ===== Main Observer =====
// Gmail and Outlook load emails dynamically, so we use MutationObserver to detect new emails.

function startObserving() {
  const observer = new MutationObserver(() => {
    injectScanButtons();
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });

  // Also run once immediately
  setTimeout(injectScanButtons, 2000);
}

// ===== Detect Email Platform =====

function getPlatform() {
  if (window.location.hostname.includes("mail.google.com")) return "gmail";
  if (window.location.hostname.includes("outlook.live.com")) return "outlook";
  if (window.location.hostname.includes("outlook.office.com")) return "outlook";
  return null;
}

// ===== Inject Scan Buttons =====

function injectScanButtons() {
  const platform = getPlatform();
  if (!platform) return;

  if (platform === "gmail") {
    injectGmail();
  } else if (platform === "outlook") {
    injectOutlook();
  }
}

// ----- Gmail -----
function injectGmail() {
  // Gmail email view: look for the toolbar area above an open email
  // The email body is inside elements with class "a3s" or "ii gt"
  const emailBodies = document.querySelectorAll(".a3s.aiL, .a3s");

  emailBodies.forEach((emailBody) => {
    if (injectedEmails.has(emailBody)) return;
    injectedEmails.add(emailBody);

    // Find the toolbar/action bar for this email (traverse up to find the right container)
    // Gmail structure: the toolbar is typically a sibling or ancestor
    const emailContainer = emailBody.closest(".gs");
    if (!emailContainer) return;

    // Look for the action bar (kv class or similar)
    let toolbar = emailContainer.querySelector(".gH .gE");
    if (!toolbar) {
      // Fallback: find any header area inside this email thread
      toolbar = emailContainer.querySelector(".ha");
    }

    if (!toolbar) {
      // Last resort: inject right above the email body
      const btn = createScanButton(emailBody);
      emailBody.parentNode.insertBefore(btn, emailBody);
      return;
    }

    // Check if we already injected here
    if (toolbar.querySelector(".phishguard-scan-btn")) return;

    const btn = createScanButton(emailBody);
    toolbar.appendChild(btn);
  });
}

// ----- Outlook -----
function injectOutlook() {
  // Outlook web: email body is in div[role="document"] or .ReadingPaneContents
  const emailBodies = document.querySelectorAll(
    '[role="document"] .wide-content-host, [aria-label="Message body"]'
  );

  emailBodies.forEach((emailBody) => {
    if (injectedEmails.has(emailBody)) return;
    injectedEmails.add(emailBody);

    // Insert button above the email body
    const btn = createScanButton(emailBody);
    emailBody.parentNode.insertBefore(btn, emailBody);
  });
}

// ===== Create the Scan Button =====

function createScanButton(emailBodyEl) {
  const btn = document.createElement("button");
  btn.className = "phishguard-scan-btn";
  btn.innerHTML = `<span class="pg-icon">🛡️</span> Scan with PhishGuard`;

  btn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();

    const emailText = emailBodyEl.innerText || emailBodyEl.textContent || "";
    if (emailText.trim().length < 5) {
      alert("PhishGuard: Could not extract email content.");
      return;
    }

    btn.classList.add("scanning");
    btn.innerHTML = `<span class="pg-icon">⏳</span> Scanning...`;

    analyzeEmail(emailText.trim(), btn);
  });

  return btn;
}

// ===== Analyze Email via Backend =====

async function analyzeEmail(text, btn) {
  try {
    const response = await fetch(`${API_BASE}/api/analyze/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, subject: "" }),
    });

    if (!response.ok) throw new Error(`Server error ${response.status}`);

    const data = await response.json();
    showResultsPanel(data);
  } catch (err) {
    console.error("PhishGuard scan failed:", err);
    alert(
      "PhishGuard: Could not connect to the backend.\nMake sure the server is running on localhost:5000"
    );
  } finally {
    btn.classList.remove("scanning");
    btn.innerHTML = `<span class="pg-icon">🛡️</span> Scan with PhishGuard`;
  }
}

// ===== Show Results Overlay Panel =====

function showResultsPanel(data) {
  // Remove any existing panel
  removeResultsPanel();

  const nlp = data.nlp_analysis || {};
  const sentiment = data.sentiment_analysis || {};
  const urls = data.url_analysis || [];
  const compositeScore = data.composite_risk_score ?? nlp.risk_score ?? 0;
  const riskLevel = data.risk_level || nlp.risk_level || "LOW";

  const colors = { LOW: "#22c55e", MEDIUM: "#facc15", HIGH: "#f97316", CRITICAL: "#ef4444" };
  const badgeClass = riskLevel === "LOW" ? "safe" : riskLevel.toLowerCase();
  const color = colors[riskLevel] || "#22c55e";

  const verdicts = {
    LOW: "This email appears safe. No significant threats detected.",
    MEDIUM: "Some suspicious patterns found. Read carefully before acting.",
    HIGH: "Multiple phishing indicators detected! Do NOT click any links.",
    CRITICAL: "DANGER! This is very likely a phishing/scam email!",
  };

  // Circumference for SVG ring (r=45)
  const circumference = 2 * Math.PI * 45;
  const offset = circumference - (compositeScore / 100) * circumference;

  // Build flags HTML
  let flagsHTML = "";
  const allFlags = [...(nlp.flags || [])];
  if (allFlags.length > 0) {
    flagsHTML = `
      <div class="pg-flags-section">
        <div class="pg-section-title">🚨 Threats Detected</div>
        ${allFlags
          .map((f) => {
            const sev = (f.severity || "high").toLowerCase();
            const sevClass = sev === "medium" ? "sev-medium" : sev === "low" ? "sev-low" : "";
            const icons = { high: "🔴", medium: "🟡", low: "🔵" };
            return `
            <div class="pg-flag-item ${sevClass}">
              <span class="pg-flag-icon">${icons[sev] || "🔴"}</span>
              <div class="pg-flag-info">
                <span class="pg-flag-cat">${escapeHtml(f.category || "Threat")}</span>
                <span class="pg-flag-desc">${escapeHtml(f.description || "")}</span>
                ${f.evidence ? `<span class="pg-flag-evidence">Evidence: ${escapeHtml(f.evidence)}</span>` : ""}
              </div>
            </div>`;
          })
          .join("")}
      </div>`;
  }

  // Build psychological triggers HTML
  const triggers = sentiment.triggers_found || {};
  const activeTrigs = Object.entries(triggers)
    .filter(([_, v]) => v && v.length > 0)
    .map(([k]) => k.toUpperCase());

  let triggersHTML = "";
  if (activeTrigs.length > 0) {
    triggersHTML = `
      <div class="pg-triggers-section">
        <div class="pg-section-title">🧠 Psychological Triggers</div>
        <div class="pg-trigger-pills">
          ${activeTrigs.map((t) => `<span class="pg-trigger-pill">${escapeHtml(t)}</span>`).join("")}
        </div>
      </div>`;
  }

  // Build embedded URLs section
  let urlsHTML = "";
  if (urls.length > 0) {
    urlsHTML = `
      <div class="pg-urls-section">
        <div class="pg-section-title">🔗 Embedded URLs Analyzed (${urls.length})</div>
        ${urls
          .slice(0, 5)
          .map(
            (u) => `
          <div class="pg-url-item" title="Risk: ${u.risk_score || 0}/100">
            ${escapeHtml(u.closest_legitimate ? `⚠️ Mimics ${u.closest_legitimate} — ` : "")}Risk ${u.risk_score || 0}/100
          </div>`
          )
          .join("")}
      </div>`;
  }

  // Build scores breakdown
  const sklearnProb = nlp.sklearn_probability ?? 0;
  const transformerProb = nlp.transformer_probability ?? 0;
  const manipScore = sentiment.manipulation_score ?? 0;

  const scoresHTML = `
    <div class="pg-scores-section">
      <div class="pg-section-title">📊 Model Breakdown</div>
      <div class="pg-score-bar">
        <span class="pg-score-bar-label">ML Ensemble (sklearn)</span>
        <span class="pg-score-bar-val" style="color:${color}">${(sklearnProb * 100).toFixed(1)}%</span>
      </div>
      <div class="pg-score-bar">
        <span class="pg-score-bar-label">Transformer (DistilBERT)</span>
        <span class="pg-score-bar-val" style="color:${color}">${(transformerProb * 100).toFixed(1)}%</span>
      </div>
      <div class="pg-score-bar">
        <span class="pg-score-bar-label">Manipulation Score</span>
        <span class="pg-score-bar-val" style="color:${color}">${(manipScore * 100).toFixed(1)}%</span>
      </div>
    </div>`;

  // Create overlay + panel
  const overlay = document.createElement("div");
  overlay.className = "phishguard-overlay";
  overlay.id = "phishguard-overlay";
  overlay.addEventListener("click", removeResultsPanel);

  const panel = document.createElement("div");
  panel.className = "phishguard-panel";
  panel.id = "phishguard-panel";
  panel.addEventListener("click", (e) => e.stopPropagation());

  panel.innerHTML = `
    <div class="pg-panel-header">
      <div class="pg-panel-title">
        <span class="pg-shield">🛡️</span>
        PhishGuard AI Scan Results
      </div>
      <button class="pg-close-btn" id="pg-close-btn">✕</button>
    </div>
    <div class="pg-panel-body">
      <!-- Score Section -->
      <div class="pg-score-section">
        <div class="pg-score-ring-wrap">
          <svg viewBox="0 0 100 100">
            <circle class="pg-bg-ring" cx="50" cy="50" r="45" />
            <circle class="pg-score-ring" id="pg-ring" cx="50" cy="50" r="45"
              style="stroke-dasharray:${circumference}; stroke-dashoffset:${circumference}; stroke:${color};" />
          </svg>
          <div class="pg-score-number-wrap">
            <div class="pg-score-num" id="pg-score-num" style="color:${color}">0</div>
            <div class="pg-score-of">/ 100</div>
          </div>
        </div>
        <div class="pg-risk-details">
          <span class="pg-risk-badge ${badgeClass}">${riskLevel}</span>
          <p class="pg-verdict">${verdicts[riskLevel]}</p>
        </div>
      </div>

      ${triggersHTML}
      ${flagsHTML}
      ${urlsHTML}
      ${scoresHTML}
    </div>
  `;

  document.body.appendChild(overlay);
  document.body.appendChild(panel);

  // Close button
  document.getElementById("pg-close-btn").addEventListener("click", removeResultsPanel);

  // Animate the ring and number
  setTimeout(() => {
    const ring = document.getElementById("pg-ring");
    if (ring) ring.style.strokeDashoffset = offset;

    const numEl = document.getElementById("pg-score-num");
    if (numEl) animateNumber(numEl, 0, compositeScore, 900);
  }, 150);
}

function removeResultsPanel() {
  const overlay = document.getElementById("phishguard-overlay");
  const panel = document.getElementById("phishguard-panel");
  if (overlay) overlay.remove();
  if (panel) panel.remove();
}

// ===== Utilities =====

function animateNumber(el, start, end, duration) {
  const startTime = performance.now();
  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + (end - start) * eased);
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str || "";
  return div.innerHTML;
}

// ===== Start =====
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startObserving);
} else {
  startObserving();
}
