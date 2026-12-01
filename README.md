# Accertify Device Intelligence / InAuth InBrowser — live payload red-team

Authorized **public-asset analysis** of Accertify's device-intelligence web sensor
(Amex-owned; the browser arm of InAuth InBrowser, the same stack behind
`InBrowserID`/`InPermID`). Live deployments observed (2026-12-01):
**tickets.thefair.com** (Washington State Fair) and **bodi.com** (BODi/Beachbody),
both emitting the full `cc.js → /s2` pipeline from `cdn-net.com`; more candidates
seen on urlscan (`viator.com`, `sportsbet.com.au`, `identity.ofx.com`,
`thefair.com`, `autotrader.com`, `grubhub.com`).

No customer data touched; telemetry observed and re-encoded locally; only normal
page loads to the collector.

## What we proved

1. **Read the payload** — the collector XORs the fingerprint JSON with a fixed
   4-byte key `[89, 231, 225, 55]`, base64s it, and posts it as the `_f` field
   of a hidden-iframe form POST to `/s2`. Decoded in full, on both deployments:
   a ~200-signal plaintext fingerprint (canvas prints + hashes, the full font
   probe list, WebGL vendor/renderer *incl. unmasked* `webgl-vendor-real`,
   UA-CH high-entropy, battery, WebRTC addresses + SDP, timezone/DST probes,
   `webdriver_detect`, `navigator.automationEnabled`, js-errors, …).
2. **Tamper with the payload, accepted** — rewrite signals before re-encoding
   with the same key: `webdriver_detect→false`, `navigator.automationEnabled→false`,
   `hardwareConcurrency 12→16`. Server accepted (`/s2` → 200).
3. **Partly client-asserted identity** — a **forged `_cc` cookie ships verbatim**
   inside the payload (`cookie-_cc`/`dom-local-tag` = our forged value) and the
   server returns 200. The `t` query param and HttpOnly `_cc-x` cookie are
   server-issued, so identity is *session-anchored but payload-asserted* —
   weaker than Fingerprint Pro's server-owned id, stronger than Sift's fully
   client UUID.
4. **The collector self-reports automation and ships anyway** — a headless run
   is flagged (`webdriver_detect: true`, `automationEnabled: true`) in its own
   plaintext, and it *still* submits; nothing server-side rejects the 
   self-incriminating payload, and the flags can be cleared client-side.

## Scripts (`scripts/`)

- `inauth-probe.mjs <url> <tag>` — find the sensor (window._cc pushes, cc.js, s2).
- `inauth-sniff.mjs <url> <tag>` — capture + decode the `_f` payload (XOR key).
- `inauth-tamper.mjs <url> <tag>` — rewrite signals, re-encode, confirm 200.
- `inauth-identity.mjs <url> <tag>` — forge `_cc` cookie, check verbatim ship + 200.

## Report

- `INAUTH_LIVE_MITM_2026_12_01.md` — wire format, encoding, payload catalog,
  tamper/identity proofs, sensor-behavior notes, honest boundary.

Requires `node` + `playwright` (+ chromium).

> Scope note. Public-asset analysis only — normal page loads, telemetry observed
> or re-encoded locally; no customer/prod data.