// MotionShield v1 app. Secret isolation rules enforced here:
// - No network requests. No analytics. No logging of PIN, taps or coordinates.
// - Only a salted PBKDF2 hash (+ decoy count) is stored, on this device only.
// - Entry arrays are wiped after every attempt, tab-hide and reset.
const {
  PIN_LENGTH, secureRandomInt, shuffledDigits, decoyPattern, totalTaps,
  extractReal, removeOffset, candidatesScreenAndTouch, candidatesHandOnly,
  lockoutDelayMs, isValidPin, constantTimeEqual,
} = globalThis.MotionShieldCore;

const STORE_KEY = "motionshield.v1";
const PBKDF2_ITERATIONS = 150_000;
const $ = (id) => document.getElementById(id);

const state = {
  phase: "setup1",        // setup1 | setup2 | login | granted
  mode: "shield",         // standard | shield (login only)
  decoys: 4,
  offset: 0,
  layout: shuffledDigits(),
  taps: [],               // digits tapped this entry (wiped after use)
  firstPin: null,         // enrollment only, wiped after confirm
  failures: 0,
  lockedUntil: 0,
  busy: false,
};

// ---------- storage (hash only, never the PIN) ----------
const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function loadStore() {
  try { return JSON.parse(localStorage.getItem(STORE_KEY)); } catch { return null; }
}
function saveStore(obj) { localStorage.setItem(STORE_KEY, JSON.stringify(obj)); }

async function hashPin(digits, salt) {
  const key = await crypto.subtle.importKey(
    "raw", new Uint8Array(digits), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key, 256);
  return new Uint8Array(bits);
}

// ---------- entry session ----------
function expectedTaps() {
  if (state.phase === "login" && state.mode === "shield") return totalTaps(state.decoys);
  return PIN_LENGTH;
}

function newSession() {
  state.taps.length = 0;
  state.layout = shuffledDigits();
  state.offset = secureRandomInt(10);
  renderPad();
  renderDots();
  renderChallenge();
}

function patternText(decoys) {
  return decoyPattern(decoys).map((r) => (r ? "Real" : "Decoy")).join(" · ");
}

function renderChallenge() {
  const el = $("challengeText");
  if (state.phase === "setup1") el.textContent = "Choose a 6-digit demo PIN";
  else if (state.phase === "setup2") el.textContent = "Enter the same PIN again";
  else if (state.phase === "granted") el.textContent = "";
  else if (state.mode === "shield") {
    el.innerHTML = `Session shift <b>+${state.offset}</b> — tap
      (your digit + ${state.offset}) mod 10, with decoys mixed in`;
  } else el.textContent = "Enter your PIN on the shuffled pad";
}

function renderDots() {
  const dots = $("dots");
  dots.innerHTML = "";
  for (let i = 0; i < expectedTaps(); i++) {
    const d = document.createElement("span");
    d.className = "dot" + (i < state.taps.length ? " filled" : "");
    dots.appendChild(d);
  }
}

// Keypad: 3 columns. Positions 0-8 = digits, 9 = clear, 10 = last digit,
// 11 = backspace. Layout order is the shuffled digit order.
function renderPad() {
  const pad = $("pad");
  pad.innerHTML = "";
  for (let pos = 0; pos < 12; pos++) {
    const btn = document.createElement("button");
    btn.className = "key";
    btn.type = "button";
    if (pos === 9) {
      btn.classList.add("util"); btn.textContent = "Clear";
      btn.setAttribute("aria-label", "Clear entry");
      btn.addEventListener("click", () => { state.taps.length = 0; renderDots(); setStatus(""); });
    } else if (pos === 11) {
      btn.classList.add("util"); btn.textContent = "⌫";
      btn.setAttribute("aria-label", "Delete last tap");
      btn.addEventListener("click", () => { state.taps.pop(); renderDots(); });
    } else {
      const digit = state.layout[pos === 10 ? 9 : pos];
      const span = document.createElement("span");
      span.className = "digit";
      span.textContent = digit;
      btn.appendChild(span);
      btn.setAttribute("aria-label", `Digit ${digit}`);
      btn.addEventListener("click", () => onDigit(digit));
    }
    pad.appendChild(btn);
  }
}

// Blank every label while a finger/mouse is down, so a frame captured at
// the moment of touch contains no digits and identical feedback per key.
for (const padId of ["pad", "simPad"]) {
  const pad = $(padId);
  pad.addEventListener("pointerdown", () => pad.classList.add("blanked"));
  const unblank = () => setTimeout(() => pad.classList.remove("blanked"), 150);
  pad.addEventListener("pointerup", unblank);
  pad.addEventListener("pointercancel", unblank);
  pad.addEventListener("contextmenu", (e) => e.preventDefault());
}

function setStatus(msg, cls = "") {
  const el = $("status");
  el.textContent = msg;
  el.className = "status " + cls;
}

async function onDigit(digit) {
  if (state.busy || state.phase === "granted") return;
  if (Date.now() < state.lockedUntil) {
    setStatus(`Locked. Try again in ${Math.ceil((state.lockedUntil - Date.now()) / 1000)}s.`, "warn");
    return;
  }
  state.taps.push(digit);
  try { globalThis.MotionShieldNative?.haptic?.(); } catch { /* optional */ }
  renderDots();
  if (state.taps.length < expectedTaps()) {
    if ($("reshuffleToggle").checked) { state.layout = shuffledDigits(); renderPad(); }
    return;
  }
  state.busy = true;
  const entered = state.taps.slice();
  state.taps.length = 0;
  // Uniform response timing: success and failure take the same jittered
  // time, so response speed leaks nothing.
  const jitter = new Promise((r) => setTimeout(r, 600 + secureRandomInt(400)));
  try {
    if (state.phase === "setup1") await finishSetup1(entered);
    else if (state.phase === "setup2") await finishSetup2(entered);
    else await finishLogin(entered);
    await jitter;
  } catch (err) {
    setStatus("This browser context cannot run the secure verifier " +
      "(needs HTTPS, localhost, or a local file). Nothing was stored.", "bad");
    newSession();
  } finally {
    entered.length = 0;
    state.busy = false;
  }
}

async function finishSetup1(entered) {
  if (!isValidPin(entered)) return;
  state.firstPin = entered.slice();
  state.phase = "setup2";
  setStatus("Now confirm it — note the pad has reshuffled.", "muted");
  newSession();
}

async function finishSetup2(entered) {
  const match = state.firstPin && entered.every((d, i) => d === state.firstPin[i]);
  if (!match) {
    state.firstPin = null;
    state.phase = "setup1";
    setStatus("PINs did not match. Start again.", "bad");
    newSession();
    return;
  }
  state.decoys = Number($("decoySelect").value);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPin(state.firstPin, salt);
  state.firstPin = null;
  saveStore({ salt: b64(salt), hash: b64(hash), decoys: state.decoys, failures: 0, lockedUntil: 0 });
  enterLoginPhase();
  setStatus(`✅ PIN set. Memorise your Shield+ pattern: ${patternText(state.decoys)}`, "ok");
}

async function finishLogin(entered) {
  const store = loadStore();
  if (!store) { setStatus("No PIN stored. Reset and set up again.", "bad"); return; }
  const realTapped = state.mode === "shield" ? extractReal(entered, state.decoys) : entered;
  const pin = state.mode === "shield" ? removeOffset(realTapped, state.offset) : realTapped;
  const candidate = await hashPin(pin, unb64(store.salt));
  pin.length = 0;
  if (constantTimeEqual(candidate, unb64(store.hash))) {
    state.failures = 0; state.lockedUntil = 0;
    saveStore({ ...store, failures: 0, lockedUntil: 0 });
    state.phase = "granted";
    $("successPanel").classList.remove("hidden");
    $("patternReveal").textContent = "";
    setStatus("");
    renderChallenge(); renderDots();
  } else {
    state.failures += 1;
    const delay = lockoutDelayMs(state.failures);
    state.lockedUntil = delay ? Date.now() + delay : 0;
    saveStore({ ...store, failures: state.failures, lockedUntil: state.lockedUntil });
    setStatus(delay
      ? `❌ Wrong entry. Locked for ${delay / 1000}s after ${state.failures} failures.`
      : `❌ Wrong entry (${state.failures} failure${state.failures > 1 ? "s" : ""}). New session, new layout.`, "bad");
    newSession(); // fresh layout + fresh offset after every attempt
  }
}

function enterLoginPhase() {
  const store = loadStore();
  if (store) {
    state.decoys = store.decoys;
    state.failures = store.failures || 0;
    state.lockedUntil = store.lockedUntil || 0;
  }
  state.phase = "login";
  $("entryTitle").textContent = "Unlock with MotionShield";
  $("entryHelp").textContent =
    `Shield+ = ${totalTaps(state.decoys)} taps (${PIN_LENGTH} real + ${state.decoys} decoys). ` +
    "Decoy positions are never marked on screen — count them from memory.";
  $("setupOptions").classList.add("hidden");
  $("modePicker").classList.remove("hidden");
  $("resetBtn").classList.remove("hidden");
  $("successPanel").classList.add("hidden");
  updateModeButtons();
  updateMeters();
  newSession();
}

function updateModeButtons() {
  $("modeStandard").setAttribute("aria-pressed", String(state.mode === "standard"));
  $("modeShield").setAttribute("aria-pressed", String(state.mode === "shield"));
}
$("modeStandard").addEventListener("click", () => { state.mode = "standard"; updateModeButtons(); updateMeters(); newSession(); });
$("modeShield").addEventListener("click", () => { state.mode = "shield"; updateModeButtons(); updateMeters(); newSession(); });
$("reshuffleToggle").addEventListener("change", updateMeters);
$("decoySelect").addEventListener("change", () => {
  $("patternHelp").textContent =
    `Your Shield+ tap pattern will be: ${patternText(Number($("decoySelect").value))}. ` +
    "At decoy positions tap any digit — it is discarded. Memorise the pattern; it is never shown during entry.";
});
$("decoySelect").dispatchEvent(new Event("change"));

$("lockAgainBtn").addEventListener("click", () => { enterLoginPhase(); setStatus("Locked. New session.", "muted"); });
$("showPatternBtn").addEventListener("click", () => {
  $("patternReveal").textContent = `Your pattern: ${patternText(state.decoys)}`;
});
$("resetBtn").addEventListener("click", () => {
  if (!confirm("Delete the stored PIN hash from this device?")) return;
  localStorage.removeItem(STORE_KEY);
  localStorage.removeItem("motionshield.passkey");
  location.reload();
});

// Hide-screen: wipe entry, re-randomize, cover the UI.
function hideScreen() {
  state.taps.length = 0;
  if (state.phase !== "granted") newSession();
  $("pauseOverlay").classList.remove("hidden");
}
$("hideBtn").addEventListener("click", hideScreen);
$("pauseOverlay").addEventListener("click", () => $("pauseOverlay").classList.add("hidden"));
document.addEventListener("visibilitychange", () => { if (document.hidden) hideScreen(); });
window.addEventListener("pagehide", () => { state.taps.length = 0; });

// Desktop keyboard entry (note: keyboard telemetry is a different threat).
document.addEventListener("keydown", (e) => {
  if (/^[0-9]$/.test(e.key)) onDigit(Number(e.key));
  else if (e.key === "Backspace") { state.taps.pop(); renderDots(); }
});

// ---------- leakage meter ----------
function meterRow(label, candidates) {
  const pct = Math.max(1.5, (Math.log10(candidates) / PIN_LENGTH) * 100);
  const cls = candidates <= 1 ? "fill-bad" : candidates < 1000 ? "fill-mid" : "fill-good";
  return `<div class="meter-row"><div class="lbl"><span>${label}</span>
    <b>${candidates.toLocaleString("en-IN")} possible PINs</b></div>
    <div class="bar"><div class="${cls}" style="width:${pct}%"></div></div></div>`;
}
function updateMeters() {
  const shield = state.mode === "shield";
  const reshuffle = $("reshuffleToggle").checked;
  const handOnly = candidatesHandOnly({
    fixedPad: false, reshuffleEachTap: reshuffle, distinctPositions: PIN_LENGTH,
  });
  const screenTouch = candidatesScreenAndTouch({ shieldPlus: shield, decoys: state.decoys });
  $("meters").innerHTML =
    meterRow("🎥 Hand camera only (never sees screen)", handOnly) +
    meterRow("📍 Touch coordinates logged (no labels)", handOnly) +
    meterRow("🖥️ Screen + touch recording", screenTouch);
  $("meterNote").textContent = shield
    ? `Shield+: even a full screen recording leaves ${screenTouch} candidate PINs, ` +
      "and replaying the tapped sequence fails because the next session shift differs. " +
      "Lockout caps guessing. Repeated recordings still narrow it down — passkeys end the problem."
    : "Shuffled pad: hand-only and coordinate attacks learn nothing, but a screen + touch " +
      "recording reveals the PIN exactly (1 candidate). Switch to Shield+ for that attacker.";
}

// ---------- attacker-view simulator (fake digits, nothing secret) ----------
const sim = { kind: "shuffled", layout: shuffledDigits(), positions: [] };
function renderSimPad() {
  const pad = $("simPad");
  pad.innerHTML = "";
  const layout = sim.kind === "fixed" ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 0] : sim.layout;
  for (let pos = 0; pos < 12; pos++) {
    const btn = document.createElement("button");
    btn.className = "key"; btn.type = "button";
    if (pos === 9 || pos === 11) { btn.classList.add("util"); btn.textContent = "·"; btn.disabled = true; }
    else {
      const digit = layout[pos === 10 ? 9 : pos];
      const span = document.createElement("span");
      span.className = "digit"; span.textContent = digit;
      btn.appendChild(span);
      btn.addEventListener("click", () => simTap(pos));
    }
    pad.appendChild(btn);
  }
}
function simTap(pos) {
  if (sim.positions.length >= PIN_LENGTH) return;
  sim.positions.push(pos + 1); // attacker sees grid position 1-12 only
  if (sim.kind === "shuffled") sim.layout = shuffledDigits();
  renderSimPad();
  $("simLog").textContent = `Attacker log (positions only): ${sim.positions.join(" → ")}`;
  if (sim.positions.length === PIN_LENGTH) {
    const distinct = new Set(sim.positions).size;
    const candidates = sim.kind === "fixed"
      ? candidatesHandOnly({ fixedPad: true, reshuffleEachTap: false, distinctPositions: distinct })
      : candidatesHandOnly({ fixedPad: false, reshuffleEachTap: true, distinctPositions: distinct });
    $("simVerdict").innerHTML = sim.kind === "fixed"
      ? `<span class="bad"><b>Fixed pad: PIN fully revealed.</b></span> Positions map 1-to-1 to digits — 1 possible PIN.`
      : `<span class="ok"><b>MotionShield: nothing learned.</b></span> The layout changed after every tap, so these positions fit all ${candidates.toLocaleString("en-IN")} PINs equally well.`;
  }
}
document.querySelectorAll(".sim-mode").forEach((btn) =>
  btn.addEventListener("click", () => {
    sim.kind = btn.dataset.sim;
    document.querySelectorAll(".sim-mode").forEach((b) =>
      b.setAttribute("aria-pressed", String(b === btn)));
    simReset();
  }));
function simReset() {
  sim.positions = []; sim.layout = shuffledDigits();
  $("simLog").textContent = "Attacker log: —";
  $("simVerdict").textContent = "";
  renderSimPad();
}
$("simReset").addEventListener("click", simReset);

// ---------- passkey (WebAuthn) demo ----------
function passkeyStatus(msg, cls = "") {
  const el = $("passkeyStatus");
  el.textContent = msg; el.className = "status " + cls;
}
async function initPasskey() {
  const supported = "PublicKeyCredential" in window && !!navigator.credentials;
  if (!supported) {
    $("passkeySupport").innerHTML =
      '<span class="warn">Passkeys are not available in this browser/context.</span> ' +
      "They need a secure context (HTTPS or localhost) and a supported device.";
    return;
  }
  let platform = false;
  try { platform = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch { /* ignore */ }
  $("passkeySupport").innerHTML = platform
    ? '<span class="ok">✅ This device has a platform authenticator</span> (fingerprint / face / device PIN).'
    : "WebAuthn is present, but no built-in platform authenticator was reported. A security key may still work.";
  $("passkeyRegister").disabled = false;
  if (localStorage.getItem("motionshield.passkey")) $("passkeyAuth").classList.remove("hidden");
}
$("passkeyRegister").addEventListener("click", async () => {
  try {
    const userId = crypto.getRandomValues(new Uint8Array(16));
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: "MotionShield Demo" },
        user: { id: userId, name: "demo@motionshield.local", displayName: "MotionShield Demo User" },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },   // ES256
          { type: "public-key", alg: -257 }, // RS256
        ],
        authenticatorSelection: { userVerification: "preferred", residentKey: "preferred" },
        timeout: 60_000,
        attestation: "none",
      },
    });
    localStorage.setItem("motionshield.passkey", b64(new Uint8Array(cred.rawId)));
    $("passkeyAuth").classList.remove("hidden");
    passkeyStatus("✅ Demo passkey registered on this device. No password exists to infer.", "ok");
  } catch (err) {
    passkeyStatus(`Passkey registration did not complete (${err.name}). ` +
      "Common causes: page not on HTTPS/localhost, or prompt cancelled.", "warn");
  }
});
$("passkeyAuth").addEventListener("click", async () => {
  try {
    const id = localStorage.getItem("motionshield.passkey");
    await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: id ? [{ type: "public-key", id: unb64(id) }] : [],
        userVerification: "preferred",
        timeout: 60_000,
      },
    });
    passkeyStatus("✅ Passkey verified locally. In production the server verifies this signature.", "ok");
  } catch (err) {
    passkeyStatus(`Passkey verification did not complete (${err.name}).`, "warn");
  }
});

// ---------- native Android shell + PWA ----------
if (globalThis.MotionShieldNative?.isSecureScreen?.()) {
  const badge = $("nativeBadge");
  badge.textContent = "📱 Android secure screen ON — screenshots & recording blocked by the OS, no internet permission";
  badge.classList.remove("hidden");
}
// Installable/offline when served over HTTPS (e.g. GitHub Pages).
// Skipped inside the Android WebView, which already bundles everything.
if ("serviceWorker" in navigator && location.protocol === "https:" &&
    location.hostname !== "appassets.androidplatform.net") {
  navigator.serviceWorker.register("sw.js").catch(() => { /* offline install is optional */ });
}

// ---------- boot ----------
if (loadStore()) enterLoginPhase();
else {
  $("entryHelp").textContent =
    "Your PIN is entered on a shuffled pad, hashed on this device, and never sent anywhere.";
  updateMeters();
  newSession();
}
simReset();
initPasskey();
