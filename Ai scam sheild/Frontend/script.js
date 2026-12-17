// ---------- CONFIG ----------
const API_BASE = "http://localhost:5000";

// ---------- FILE UPLOAD UI ----------
const audioInput = document.getElementById("audio-input");
const fileNameDisplay = document.getElementById("file-name-display");
const uploadArea = document.getElementById("upload-area");

if (audioInput) {
  audioInput.addEventListener("change", () => {
    const file = audioInput.files[0];
    if (file) {
      fileNameDisplay.textContent = `✓ ${file.name}`;
      uploadArea.classList.add("has-file");
    } else {
      fileNameDisplay.textContent = "";
      uploadArea.classList.remove("has-file");
    }
  });
}

// ---------- SCANNING TEXT ANIMATION ----------
const scanningPhrases = [
  "Checking URL format...",
  "Analyzing URL structure...",
  "Checking for suspicious hostname patterns...",
  "Looking for URL shorteners and encoded domains...",
  "Reviewing suspicious URL paths...",
  "Generating an AI-assisted assessment...",
];
let scanningInterval = null;

function startScanningAnimation() {
  const el = document.getElementById("scanning-text");
  if (!el) return;
  let i = 0;
  el.textContent = scanningPhrases[0];
  scanningInterval = setInterval(() => {
    i = (i + 1) % scanningPhrases.length;
    el.textContent = scanningPhrases[i];
  }, 1800);
}

function stopScanningAnimation() {
  clearInterval(scanningInterval);
}

// ---------- TAB SWITCHING ----------
const tabButtons = document.querySelectorAll(".tab-btn");
const tabContents = document.querySelectorAll(".tab-content");

tabButtons.forEach(btn => {
  btn.addEventListener("click", () => {
    tabButtons.forEach(b => b.classList.remove("active"));
    tabContents.forEach(c => c.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.tab).classList.add("active");
    hideResults();
    hideError();
  });
});

// ---------- ELEMENTS ----------
const linkForm = document.getElementById("link-form");
const voiceForm = document.getElementById("voice-form");
const loadingEl = document.getElementById("loading");
const resultsEl = document.getElementById("results");
const errorBox = document.getElementById("error-box");
const scanAgainBtn = document.getElementById("scan-again-btn");
const riskBarFill = document.getElementById("risk-bar-fill");

const riskCircle = document.getElementById("risk-score-circle");
const riskValue = document.getElementById("risk-score-value");
const riskLabel = document.getElementById("risk-label");
const reasonsList = document.getElementById("reasons-list");
const transcriptBox = document.getElementById("transcript-box");
const transcriptText = document.getElementById("transcript-text");

// ---------- LINK CHECK ----------
linkForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = document.getElementById("url-input").value.trim();
  if (!url) return;

  showLoading();
  try {
    const res = await fetch(`${API_BASE}/check-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });

    const data = await readApiResponse(res);
    renderResult(data);
  } catch (err) {
    showError(`Could not check this link. ${err.message}`);
  } finally {
    hideLoading();
  }
});

// ---------- VOICE CHECK ----------
voiceForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById("audio-input");
  const file = fileInput.files[0];
  if (!file) return;

  showLoading();
  try {
    const formData = new FormData();
    formData.append("audio", file);

    const res = await fetch(`${API_BASE}/check-voice`, {
      method: "POST",
      body: formData
    });

    const data = await readApiResponse(res);
    renderResult(data, true);
  } catch (err) {
    showError(`Could not analyze this call. ${err.message}`);
  } finally {
    hideLoading();
  }
});

// ---------- RENDER RESULT ----------
// Expected backend response shape:
// { risk_score: 0-100, reasons: ["reason 1", "reason 2", ...], transcript: "optional, for voice only" }
function renderResult(data, isVoice = false) {
  hideError();

  const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
  riskValue.textContent = score;

  riskCircle.classList.remove("safe", "warn", "danger");
  riskBarFill.classList.remove("safe", "warn", "danger");
  // Animate bar fill
  setTimeout(() => { riskBarFill.style.width = score + "%"; }, 100);

  if (score < 30) {
    riskCircle.classList.add("safe");
    riskBarFill.classList.add("safe");
    riskLabel.textContent = "✅ No obvious URL red flags";
  } else if (score < 70) {
    riskCircle.classList.add("warn");
    riskBarFill.classList.add("warn");
    riskLabel.textContent = "⚠️ Suspicious — proceed carefully";
  } else {
    riskCircle.classList.add("danger");
    riskBarFill.classList.add("danger");
    riskLabel.textContent = "🚨 High risk — likely a scam";
  }

  reasonsList.innerHTML = "";
  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  if (reasons.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No specific red flags returned.";
    reasonsList.appendChild(li);
  } else {
    reasons.forEach(r => {
      const li = document.createElement("li");
      li.textContent = r;
      reasonsList.appendChild(li);
    });
  }

  if (isVoice && data.transcript) {
    transcriptText.textContent = data.transcript;
    transcriptBox.classList.remove("hidden");
  } else {
    transcriptBox.classList.add("hidden");
  }

  resultsEl.classList.remove("hidden");
}

// ---------- SCAN AGAIN ----------
scanAgainBtn.addEventListener("click", () => {
  hideResults();
  linkForm.reset();
  voiceForm.reset();
  if (fileNameDisplay) fileNameDisplay.textContent = "";
  if (uploadArea) uploadArea.classList.remove("has-file");
  if (riskBarFill) riskBarFill.style.width = "0%";
});

// ---------- HELPERS ----------
async function readApiResponse(res) {
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `Server returned ${res.status}`);
  }
  return data;
}

function showLoading() {
  loadingEl.classList.remove("hidden");
  resultsEl.classList.add("hidden");
  hideError();
  startScanningAnimation();
}
function hideLoading() {
  loadingEl.classList.add("hidden");
  stopScanningAnimation();
}
function hideResults() {
  resultsEl.classList.add("hidden");
}
function showError(msg) {
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}
function hideError() {
  errorBox.classList.add("hidden");
  errorBox.textContent = "";
}
