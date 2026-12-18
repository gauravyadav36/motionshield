// MotionShield core logic — pure, testable, no DOM, no storage, no network.
// Principle: your movement must not reveal your password.
(() => {

const PIN_LENGTH = 6;

/** Cryptographically secure integer in [0, max). Rejection sampling, no modulo bias. */
function secureRandomInt(max) {
  if (!Number.isInteger(max) || max <= 0) throw new RangeError("max must be a positive integer");
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let x;
  do {
    globalThis.crypto.getRandomValues(buf);
    x = buf[0];
  } while (x >= limit);
  return x % max;
}

/** Fisher–Yates shuffle of digits 0–9. `rand(max)` is injectable for tests. */
function shuffledDigits(rand = secureRandomInt) {
  const digits = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
  for (let i = digits.length - 1; i > 0; i--) {
    const j = rand(i + 1);
    [digits[i], digits[j]] = [digits[j], digits[i]];
  }
  return digits;
}

/**
 * Decoy patterns. `true` = a real PIN digit, `false` = a decoy tap the
 * verifier discards. The user memorises the pattern; it is never shown
 * during entry, and every tap looks identical on screen.
 *   2 decoys: R R D R R D R R        (8 taps)
 *   4 decoys: R D R D R D R D R R    (10 taps)
 */
function decoyPattern(decoys) {
  if (decoys === 0) return [true, true, true, true, true, true];
  if (decoys === 2) return [true, true, false, true, true, false, true, true];
  if (decoys === 4) return [true, false, true, false, true, false, true, false, true, true];
  throw new RangeError("decoys must be 0, 2 or 4");
}

function totalTaps(decoys) {
  return decoyPattern(decoys).length;
}

/** Keep only the real-position taps from a full entry sequence. */
function extractReal(taps, decoys) {
  const pattern = decoyPattern(decoys);
  if (taps.length !== pattern.length) {
    throw new RangeError(`expected ${pattern.length} taps, got ${taps.length}`);
  }
  return taps.filter((_, i) => pattern[i]);
}

/** Session offset: the digit you tap is (real digit + offset) mod 10. */
function applyOffset(digits, offset) {
  return digits.map((d) => (d + offset) % 10);
}

function removeOffset(digits, offset) {
  return digits.map((d) => (d - offset + 10) % 10);
}

function combination(n, k) {
  if (k < 0 || k > n) return 0;
  k = Math.min(k, n - k);
  let result = 1;
  for (let i = 0; i < k; i++) result = (result * (n - i)) / (i + 1);
  return Math.round(result);
}

/**
 * How many PINs remain possible for an attacker who saw BOTH screen and taps.
 * - Fixed or merely shuffled pad: exactly 1. Shuffling does not help here.
 * - Shield+ (per-session offset + decoys): the attacker cannot tell which
 *   taps were decoys, so every choice of 6 real positions out of the total
 *   is a candidate PIN: C(8,6)=28 with 2 decoys, C(10,6)=210 with 4.
 *   The offset also stops simple replay: next session's offset differs, so
 *   re-entering the same tapped sequence fails; the attacker must guess
 *   which subsequence was real, and lockout caps those guesses.
 */
function candidatesScreenAndTouch({ shieldPlus, decoys }) {
  if (!shieldPlus) return 1;
  return combination(totalTaps(decoys), PIN_LENGTH);
}

/**
 * How many PINs remain possible for an attacker who saw ONLY hand movement
 * (tap coordinates), never the screen labels.
 * - Fixed pad: 1 (coordinates are the digits).
 * - Shuffled once per session: repeated coordinates reveal repeated digits,
 *   so only the equality pattern leaks. With g distinct positions tapped,
 *   candidates = P(10, g) = 10! / (10-g)!.
 * - Reshuffled after every tap: coordinates carry no digit information at
 *   all, so all 10^6 PINs remain possible.
 */
function candidatesHandOnly({ fixedPad, reshuffleEachTap, distinctPositions }) {
  if (fixedPad) return 1;
  if (reshuffleEachTap) return 10 ** PIN_LENGTH;
  let result = 1;
  for (let i = 0; i < distinctPositions; i++) result *= 10 - i;
  return result;
}

/** Exponential lockout after failed attempts: 0,0,0,0,30s,60s,120s,... capped at 15 min. */
function lockoutDelayMs(consecutiveFailures) {
  if (consecutiveFailures < 5) return 0;
  return Math.min(30_000 * 2 ** (consecutiveFailures - 5), 15 * 60_000);
}

function isValidPin(digits) {
  return (
    Array.isArray(digits) &&
    digits.length === PIN_LENGTH &&
    digits.every((d) => Number.isInteger(d) && d >= 0 && d <= 9)
  );
}

/** Constant-time equality for byte arrays (hash comparison). */
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Classic-script export so index.html also works opened as a local file
// (ES-module imports are blocked on file:// in mobile browsers).
const MotionShieldCore = {
  PIN_LENGTH, secureRandomInt, shuffledDigits, decoyPattern, totalTaps,
  extractReal, applyOffset, removeOffset, combination,
  candidatesScreenAndTouch, candidatesHandOnly, lockoutDelayMs,
  isValidPin, constantTimeEqual,
};
globalThis.MotionShieldCore = MotionShieldCore;
if (typeof module !== "undefined" && module.exports) module.exports = MotionShieldCore;
})();
