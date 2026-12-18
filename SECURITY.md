# MotionShield — Threat Model & Security Notes

## Attackers considered

| Attacker | Sees | Fixed pad | Shuffled pad | Shield+ (offset + decoys) |
|---|---|---|---|---|
| Hand camera / motion AI | Hand movement, tap positions | PIN revealed (1 candidate) | Nothing if reshuffled per tap (1,000,000 candidates); equality pattern only if shuffled once per session | Same as shuffled |
| Touchscreen telemetry logger | Touch coordinates, timing | PIN revealed | Same as hand camera | Same as hand camera |
| Screen + touch recorder | Labels and taps together | PIN revealed | **PIN revealed** — shuffling does not help | 28 candidates (2 decoys) / 210 candidates (4 decoys); replay of the tapped sequence fails under a new session offset |
| Repeated screen + touch recorder | Many entries | PIN revealed | PIN revealed | Candidate sets intersect across sessions and narrow toward the real PIN — use passkeys |
| Storage thief | Stored verifier data | — | Salted PBKDF2 hash only; a 6-digit PIN is still brute-forceable offline, so production verifiers belong server-side with rate limiting | Same, plus the decoy pattern must be treated as verifier-side config, never displayed at entry |

Candidate counts are exact combinatorics, implemented and tested in
`motionshield-core.js` (`candidatesHandOnly`, `candidatesScreenAndTouch`).

## Why offset + decoys, and why both

- **Offset alone** stops coordinate replay but not inference: an observer
  who sees the offset and the taps computes the PIN directly, and the
  value `PIN + offset` they recover is an equivalent credential for the
  next session.
- **Decoys alone** hide which taps were real, but without an offset the
  whole recorded sequence can simply be replayed.
- **Together**: replay fails (new offset), and the attacker must guess
  which subsequence of taps was real — C(8,6)=28 or C(10,6)=210 options —
  while lockout caps online guesses (5 failures → 30s, doubling to 15min).

## Secret isolation rules (v1 implementation)

- Zero network requests; CSP `connect-src 'none'`, `form-action 'none'`.
- PIN, taps and coordinates are never logged, stored, or sent. Only a
  salted PBKDF2-SHA256 hash (150k iterations) and the decoy count persist,
  in `localStorage` on the user's device.
- Key labels blank while a finger/mouse is down; press feedback is
  identical for every key; dots reveal only tap count.
- Entry state is wiped and the session re-randomized on tab-hide,
  page-hide, manual hide, and after every attempt (success or failure).
- Success and failure responses use the same jittered timing.
- Hash comparison is constant-time; shuffle and offset use
  `crypto.getRandomValues` with rejection sampling (no modulo bias).

## Android shell

The native app (`android/`) sets `FLAG_SECURE` (OS blocks screenshots,
screen recording and Recents previews), requests no `INTERNET`
permission, disables backups and WebView debugging, locks navigation to
the bundled pages, and serves assets over a secure local origin via
`WebViewAssetLoader`. A minimal JS bridge exposes only
`isSecureScreen()`, `platform()` and a haptic tick — no secrets cross it
in either direction.

## Known limitations

1. **Multi-session observation.** Each Shield+ recording gives a candidate
   set containing the real PIN. Intersecting several sets shrinks it
   quickly. Decoy entry is a leakage reducer, not a proof. Passkeys
   (WebAuthn) remove the reusable secret entirely and are the recommended
   primary factor.
2. **Low PIN entropy.** Six digits is 20 bits. MotionShield protects the
   *entry channel*, not the secret's strength. Server-side verification,
   rate limiting and lockout are mandatory in production; the v1 local
   verifier is a demo.
3. **Compromised device.** Malware that reads memory, the DOM, or the
   verifier config (including the decoy pattern) defeats any entry UI.
   Android `FLAG_SECURE`, OS keystore and hardware-backed passkeys are
   the platform-level answers (roadmap).
4. **Accessibility trade-off.** Buttons carry `aria-label`s with their
   digit for screen readers. On a shared/observed device that is another
   channel; deployments should offer a private audio/haptic mode instead.
5. **Usability cost.** Shield+ requires mental `+k mod 10` arithmetic and
   counting decoy positions. That friction is the security mechanism;
   the shuffled-pad mode exists for lower-risk contexts.

## Reporting

This is a v1 research/demo project. Do not deploy it as the sole
authentication factor for real accounts. Issues and attack ideas are
welcome — especially ones that break the candidate-count claims above.
