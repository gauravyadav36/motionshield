// MotionShield core tests — run: node --test tests/core.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const {
  secureRandomInt, shuffledDigits, decoyPattern, totalTaps, extractReal,
  applyOffset, removeOffset, combination, candidatesScreenAndTouch,
  candidatesHandOnly, lockoutDelayMs, isValidPin, constantTimeEqual,
} = createRequire(import.meta.url)("../motionshield-core.js");

test("shuffle is a permutation of 0-9", () => {
  for (let i = 0; i < 200; i++) {
    assert.deepEqual([...shuffledDigits()].sort((a, b) => a - b),
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  }
});

test("secureRandomInt stays in range", () => {
  for (let i = 0; i < 1000; i++) {
    const x = secureRandomInt(10);
    assert.ok(Number.isInteger(x) && x >= 0 && x < 10);
  }
});

test("decoy patterns have 6 real positions", () => {
  for (const d of [0, 2, 4]) {
    assert.equal(decoyPattern(d).filter(Boolean).length, 6);
    assert.equal(totalTaps(d), 6 + d);
  }
});

test("extractReal discards exactly the decoy taps", () => {
  // 2 decoys: R R D R R D R R
  assert.deepEqual(extractReal([1, 2, 9, 3, 4, 9, 5, 6], 2), [1, 2, 3, 4, 5, 6]);
  // 4 decoys: R D R D R D R D R R
  assert.deepEqual(extractReal([1, 9, 2, 9, 3, 9, 4, 9, 5, 6], 4), [1, 2, 3, 4, 5, 6]);
  assert.throws(() => extractReal([1, 2, 3], 2));
});

test("offset round-trips and changes the tapped sequence", () => {
  const pin = [1, 2, 3, 4, 5, 6];
  for (let offset = 0; offset < 10; offset++) {
    assert.deepEqual(removeOffset(applyOffset(pin, offset), offset), pin);
  }
  // Replay defence: last session's taps fail under a new offset.
  const lastSessionTaps = applyOffset(pin, 3);
  assert.notDeepEqual(removeOffset(lastSessionTaps, 7), pin);
});

test("full Shield+ entry verifies only with correct pattern + offset", () => {
  const pin = [4, 8, 1, 5, 1, 6];
  const offset = 7, decoys = 4;
  const realTapped = applyOffset(pin, offset);
  // Build the 10-tap sequence with random-looking decoys.
  const pattern = decoyPattern(decoys);
  let ri = 0;
  const sequence = pattern.map((real) => (real ? realTapped[ri++] : secureRandomInt(10)));
  assert.deepEqual(removeOffset(extractReal(sequence, decoys), offset), pin);
});

test("candidate counts match the threat model", () => {
  assert.equal(combination(8, 6), 28);
  assert.equal(combination(10, 6), 210);
  // Screen + touch: shuffled pad alone reveals the PIN.
  assert.equal(candidatesScreenAndTouch({ shieldPlus: false, decoys: 4 }), 1);
  assert.equal(candidatesScreenAndTouch({ shieldPlus: true, decoys: 2 }), 28);
  assert.equal(candidatesScreenAndTouch({ shieldPlus: true, decoys: 4 }), 210);
  // Hand only.
  assert.equal(candidatesHandOnly({ fixedPad: true, reshuffleEachTap: false, distinctPositions: 6 }), 1);
  assert.equal(candidatesHandOnly({ fixedPad: false, reshuffleEachTap: true, distinctPositions: 6 }), 1_000_000);
  // Session shuffle, all 6 positions distinct: P(10,6) = 151200.
  assert.equal(candidatesHandOnly({ fixedPad: false, reshuffleEachTap: false, distinctPositions: 6 }), 151_200);
  // Session shuffle, PIN like 111111 (1 distinct position): only 10 candidates.
  assert.equal(candidatesHandOnly({ fixedPad: false, reshuffleEachTap: false, distinctPositions: 1 }), 10);
});

test("lockout escalates after 5 failures and caps at 15 minutes", () => {
  assert.equal(lockoutDelayMs(4), 0);
  assert.equal(lockoutDelayMs(5), 30_000);
  assert.equal(lockoutDelayMs(6), 60_000);
  assert.equal(lockoutDelayMs(50), 15 * 60_000);
});

test("pin validation and constant-time compare", () => {
  assert.ok(isValidPin([0, 1, 2, 3, 4, 5]));
  assert.ok(!isValidPin([0, 1, 2, 3, 4]));
  assert.ok(!isValidPin([0, 1, 2, 3, 4, 10]));
  assert.ok(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])));
  assert.ok(!constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])));
  assert.ok(!constantTimeEqual(new Uint8Array([1]), new Uint8Array([1, 2])));
});
