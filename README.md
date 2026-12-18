# 🛡️ MotionShield

**Your movement ≠ your password.**

MotionShield defends against password inference through hand movements,
touchscreen telemetry, and screen observation. The central principle:

> Your hand movements must not reveal the password, even if an AI records
> and analyzes every movement.

## Try it

**Live demo / installable PWA:** https://gauravyadav36.github.io/motionshield/
Open it in Chrome on Android → ⋮ menu → **Add to Home screen / Install app**.
It works offline after the first load.

No build step, no dependencies, no network requests.

```bash
# any static server works, e.g.
python3 -m http.server 8000
# then open http://localhost:8000
```

Opening `index.html` directly also works for the PIN demo; passkeys need a
secure context (HTTPS or localhost). The same code runs on an Android
touchscreen, Windows, and desktop browsers — browser-first is the v1
platform, with Android/Windows wrappers as later steps.

> ⚠️ Demo only: use a throwaway PIN, never a real banking/phone PIN.

## How it works

```
User authentication
  → Randomized input mapping      (shuffled keypad, reshuffled every tap)
  → Private password entry        (session offset + decoy taps)
  → Independent authentication verifier
  → Access granted only after verification
```

### Three defenses

1. **Randomized input** — keypad positions change every session and after
   every tap, so movement coordinates never consistently correspond to
   digits. A hand-only camera or a touch-coordinate logger learns nothing:
   all 1,000,000 six-digit PINs remain possible.
2. **Movement decoupling (Shield+)** — each session shows a random shift
   `+k`. You tap `(real digit + k) mod 10`, mixing in decoy taps at
   memorised positions (2 decoys = 8 taps, 4 decoys = 10 taps). Every tap
   looks identical on screen; labels blank while your finger is down.
   Even a full screen + touch recording leaves **28** (2 decoys) or
   **210** (4 decoys) candidate PINs, and replaying the tapped sequence
   fails because the next session's shift is different.
3. **Secret isolation** — the PIN never enters logs, screenshots,
   analytics, or the network. The page makes zero network requests
   (enforced by CSP `connect-src 'none'`), stores only a salted PBKDF2
   hash on-device, wipes entry on tab-hide, uses uniform response timing,
   and locks out exponentially after 5 failures.

### Stronger: passkeys

For stronger protection, use passkeys (WebAuthn) instead of reusable
passwords wherever possible. A passkey signs a one-time challenge with a
device private key — there is no password for movement analysis to infer.
MotionShield includes a local passkey registration/verification demo;
production services must verify signatures server-side.

## Honest limitation

Randomizing a keypad alone cannot defeat an observer who can see both the
screen and your touches — that attacker reads the digits directly.
Shield+ raises that attacker's cost from 1 candidate PIN to 28–210 and
blocks replay, but watching many entries lets them intersect candidate
sets and narrow toward the real PIN. MotionShield reduces information
leakage; it does not claim to make passwords impossible to infer.
See [SECURITY.md](SECURITY.md) for the full threat model.

## What's in v1

- Shuffled keypad with per-tap reshuffle and label-blanking on touch
- Shield+ mode: per-session offset + 2/4 decoy taps, memorised pattern
- Leakage meter: candidate PINs remaining per attacker type
- Attacker-view simulator: fixed pad vs MotionShield, positions only
- Salted PBKDF2 verifier, constant-time compare, exponential lockout
- Hide-screen wipe + re-randomize on tab-hide
- WebAuthn passkey support check + local register/verify demo
- Pure, tested core logic (`motionshield-core.js`)

## Android

Two ways to run it on your phone:

1. **Install the PWA** — open the hosted page in Chrome on Android and
   choose "Add to Home screen". Works offline after first load.
2. **Native app** (`android/`) — adds what a browser cannot:
   `FLAG_SECURE` blocks screenshots/screen recording at OS level, and
   the app has **no internet permission at all**. GitHub Actions builds
   a debug APK on every push (Actions tab → `motionshield-debug-apk`
   artifact). See [android/README.md](android/README.md).

## Tests

```bash
node --test tests/core.test.mjs   # 9 tests, no dependencies
```

## Roadmap

- [x] Android wrapper (FLAG_SECURE screenshots-off, haptic feedback, no internet permission) + CI APK build
- [x] GitHub Pages demo + PWA install: https://gauravyadav36.github.io/motionshield/
- [ ] Server verifier reference implementation (pattern + hash server-side,
      rate limiting, WebAuthn signature verification)
- [ ] Windows wrapper
- [ ] Research: gaze/earbud private-channel entry, multi-session leakage bounds

## License

MIT
