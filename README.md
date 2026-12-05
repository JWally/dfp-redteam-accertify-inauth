# Accertify Device Intelligence (InAuth InBrowser) — live payload red-team

Accertify's web sensor XORs its entire ~200-signal fingerprint with a **fixed 4-byte key** (`[89, 231, 225, 55]`) that ships in the collector, base64s it, and posts it as the `_f` field of a hidden-iframe form to `/s2`. We decoded it in full on two live merchants, rewrote `webdriver_detect`/`automationEnabled`/`hardwareConcurrency`, re-encoded with the same key, and the server returned **200** — the "encryption" is a transparency problem, not a proof. The sharpest surprise: a headless session **self-flags in plaintext** (`webdriver_detect: true`) and the collector submits anyway.

Authorized **public-asset analysis** of Accertify's device-intelligence web sensor (Amex-owned; the browser arm of InAuth InBrowser, the same stack behind `InBrowserID`/`InPermID`). Live deployments observed (2026-12-01): **tickets.thefair.com** (Washington State Fair) and **bodi.com** (BODi/Beachbody), both emitting the full `cc.js → /s2` pipeline from `cdn-net.com`; more candidates seen on urlscan (`viator.com`, `sportsbet.com.au`, `identity.ofx.com`, `thefair.com`, `autotrader.com`, `grubhub.com`).

No customer data touched; telemetry observed and re-encoded locally; only normal page loads to the collector.

## At a Glance

| | |
|---|---|
| **Read** | ✅ Full plaintext — fixed 4-byte XOR, no MAC/AEAD/challenge |
| **Tamper** | ✅ Rewrite signals, re-encode, `/s2` → 200 |
| **Mint** | 🟡 `_cc` cookie forgeable + ships verbatim; `t`/`_cc-x` server-issued |
| **Verdict** | ⚪ Not reachable — server-side InRisk/InBrowserID scoring graph is opaque |
| **Proof model** | Session-anchored but payload-asserted identity (between Sift and Fingerprint Pro) |
| **Reviewed grade** | — (no numeric grade recorded) |
| **Scope** | Web sensor only; mobile SDK internals not disassembled |
| **Atlas** | [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) · [Ecommerce Fraud & Risk dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/03-ecommerce-fraud-and-risk.md) · [Integration & API shapes](https://github.com/JWally/dfp-redteam-index/blob/main/guides/INTEGRATION_AND_API_SHAPES.md) · [Quirks & novelties](https://github.com/JWally/dfp-redteam-index/blob/main/guides/QUIRKS_AND_NOVELTIES.md) · [Proof models & crypto](https://github.com/JWally/dfp-redteam-index/blob/main/guides/PROOF_MODELS_AND_CRYPTO.md) |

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

## How It Works & Integrates

The merchant page bootstraps the sensor with a small `window._cc` push queue,
then the collector pulls `cc.js` from the CDN and drives a hidden-iframe form
POST to `/s2`:

```
window._cc.push(['ci', { sid, tid }]);   // client/session ids, per merchant
window._cc.push(['st', 500]);
window._cc.push(['sf', null]);
window._cc.push(['run', 'https://www.cdn-net.com']);

GET  https://www.cdn-net.com/cc.js?sid=<sid>&ts=<ts>&tid=<tid>
     -> Set-Cookie: _cc-x=<b64(uuid:ts)>; HttpOnly; Secure; SameSite=None (6mo)
POST https://www.cdn-net.com/s2?t=<token>&x=<seq>&sid=<sid>&tid=<tid>
     (hidden-iframe form, field: _f = b64(XOR(JSON)))
     -> 200 <html><script>postMessage({type:'collector_submission_success'…})
```

`et.js` and `six.cdn-net.com/6.js` also load — but they are **not separate
beacons**. Their results are folded back into the *same* `_f` envelope as the
top-level `_et` and `_six` keys, so one POST carries the primary probe set plus
both sub-collectors' contributions. The `t` param and `_cc-x` cookie are
server-issued; the `_cc` cookie (non-HttpOnly) is the client-persisted device
anchor. Note the two timestamps: `_t` is the payload's own timestamp (a key
inside `_f`), while `t` is the server-issued transport token in the URL — they
are different fields and neither substitutes for the other.

**Server API shape.** The web sensor is a one-way feed: the client posts `_f`
and gets back a `collector_submission_success` postMessage — no verdict, no
score, no challenge. The scoring pipeline (InRisk / InBrowserID, and the AIN
device graph behind it) lives entirely server-side and is never exposed to the
client. The `sid`/`tid` pair is merchant-supplied config (and rides *inside*
the payload too, not just the URL), so the merchant — not the sensor — owns the
linkage to orders and accounts.

## How We Took It Apart

The chokepoint is the `_f` input's value setter. The collector assigns
`input.value = b64(XOR(JSON))` directly, so we swap the prototype descriptor —
`Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set` —
rather than hooking `HTMLFormElement.submit` or `FormData`. That prototype-level
swap catches the hidden iframe's input reliably and makes re-encoding a trivial
`input.value = …` reassignment. From `cc.js` `sa()`:

```
_f = btoa(UTF8(XOR(JSON.stringify(J), key)))   with   key = [89, 231, 225, 55]
```

Decode: `atob` → UTF-8 → XOR same key → JSON. No MAC, no AEAD, no server
challenge — the "encryption" is a fixed 4-byte XOR that ships in the collector
itself. Reproduce with `scripts/inauth-sniff.mjs`.

Because the collector runs inside a hidden iframe, the payload is only
observable from the top frame — our harnesses stash captures on
`window.top.__idCap` (identity run: `{ payloadKeys, s2urls }`) and
`window.top.__tamper` (tamper run: `{ events }`). The identity harness tracks
the decoded payload keys *and* the `/s2` URLs separately, which is exactly the
identity-vs-transport split this writeup argues.

What broke: everything in the payload envelope. What stayed opaque: the
server-side scoring graph, the `t` token minting, and the HttpOnly `_cc-x`
cookie — all server-bound and not client-forgeable.

## Signals, Tells & Live Behavior

The plaintext payload (live, both deployments) is ~200 flat string-keyed
signals; top-level catalog:

```
sid, tid, _t, cf_flags, cookie-_cc, fresh-cookie, dom-local-tag,
dom-session-tag, time-* (epoch/local/tz/dst/fixed-locale probes),
navigator.* (userAgentData incl. highEntropyValues platform/platformVersion/
architecture/bitness/model/uaFullVersion/fullVersionList, appVersion, platform,
language, UA, cookieEnabled, vendor, productSub, hardwareConcurrency,
deviceMemory, connection.*, automationEnabled, doNotTrack, plugins.count),
navigator.automationEnabled, webdriver_detect, touchEnabled,
window.* (clientInformation, history.length, devicePixelRatio, screen.*,
outer/inner dims, orientation, darkMode),
canvas-print-100-999 + canvas-print-detailed-100-999 (hex hashes),
canvas_spoofing, js-errors[],
font-* (~350-entry font probe list incl. Cyrillic/CJK/Apple set),
webgl-* (supported, extensions, max-aa, version, glsl, vendor, renderer,
         vendor-real, renderer-real, max-texture-size, max-renderbuffer-size),
webgl2-supported, css-flags, browser-features, developer_tools_enabled,
ex_browser_type, timing-*, ccjs_version, collector_version,
indexeddb-cc-* / idb (cookie persistence probes), private-browser,
media-capabilities, navigator.storage.*, navigator.battery.*, media-devices,
granted-permissions, mobile-device-orientation, performance,
webrtc-addrs, webrtc-sdp, timing-total-collection, _et, _six, emjh
```

A few of those deserve their exact names, because the generic wildcards hide
the sharp edges:

- **`navigator.connection.{effectiveType, rtt, saveData, downlink}`** — the
  network-quality side-channels (`rtt`, `downlink`) are the fingerprintable
  ones, not just the coarse `effectiveType`.
- **`navigator.storage.estimate.quota`** — a storage-quota probe that varies by
  profile and incognito mode; a real storage fingerprint, not a generic
  `storage.*`.
- **`navigator.battery.{chargingTime, dischargingTime}`** — the timing fields
  leak device model; charging state alone is coarse.
- **`time-tz-fixed-locale-string`** — the anti-`Intl`/`toLocaleString`-tamper
  check, named exactly.
- **`indexeddb-cc-found`** — the boolean result of the cookie-clear-survival
  probe.
- **`navigator.userAgentData.{brands, mobile, platform}`** — the low-entropy
  trio is collected *separately* from the `getHighEntropyValues()` call; the
  trio is permission-free and is the cheap tell.
- **`dom-local-tag` vs `dom-session-tag`** — two distinct storage tags
  (localStorage vs sessionStorage), not one identity story.
- **`fresh-cookie`** — the "was `_cc` minted this load?" boolean, i.e. the
  server's first-seen-vs-returning discriminator.
- **`cf_flags`** — Cloudflare bot-management flags passed through inside the
  envelope: cross-vendor signal fusion riding on Accertify's payload.
- **`private-browser`** — a first-class incognito detector alongside
  `canvas_spoofing`.
- **`granted-permissions`** — the Permissions API snapshot (all-`denied` is a
  headless tell).
- **`media-devices`** — `enumerateDevices()` output (empty list is a headless
  tell, non-empty is a hardware fingerprint).
- **`touchEnabled`** — the `maxTouchPoints`/`ontouchstart` mobile-vs-desktop
  probe.
- **`developer_tools_enabled`** — a devtools-open detector, and a known
  anti-analysis tell our own hook may trip.
- **`ex_browser_type`** — the extension/browser-type classifier, relevant to
  the AI-agent/extension probe story.
- **`timing-total-collection`** — the collector's own wall-clock for the whole
  probe; our prototype hook adds latency this signal can capture, a potential
  detection vector against our own harness.
- **`emjh`** — an opaque collector-internal token (likely a per-load nonce or
  hash); we did not resolve it.

Full decode: `results/thefair-sniff.json` (payload in the form `_f`), also
`results/bodi-sniff.json` — same key, same shape, different sid/tid.

**Tamper, re-encoded, accepted (live).** Hook the `_f` value setter, decode,
rewrite, re-encode, let the collector submit. Observed on tickets.thefair.com:

| signal | before | after |
|---|---|---|
| `webdriver_detect` | `true` | `false` |
| `navigator.automationEnabled` | `true` | `false` |
| `navigator.hardwareConcurrency` | `"12"` | `"16"` |
| `js-errors` | `[InvalidCharacterError…]` | `[]` |
| UA | `…HeadlessChrome/131…` | `…Chrome/131…` |

`POST /s2` → **200**. Script: `scripts/inauth-tamper.mjs`.
Artifact: `results/thefair-tamper-*.json`. Note `hardwareConcurrency` is
**stringified** in the payload (`"12"`, not `12`) — anyone re-encoding must
preserve the string type. And the `js-errors` entry was a *collector-internal*
`InvalidCharacterError` (the collector's own code threw on headless), not a
page error — a self-tell the sensor reports on itself.

**Identity: what's server-issued vs client-asserted.**

| element | origin | forgeable? |
|---|---|---|
| `t` (s2 param) | server token | ❌ (changes per session) |
| `_cc-x` cookie | server, HttpOnly | ❌ |
| `_cc` cookie | client-persisted anchor | ✅ |
| payload `cookie-_cc` | reflects client cookie | ✅ |
| payload `dom-local-tag` | reflects localStorage | ✅ |
| payload `dom-session-tag` | reflects sessionStorage | ✅ |
| `sid` / `tid` | merchant page config | merchant-supplied |

Proof run (`scripts/inauth-identity.mjs`): pre-seed `_cc=F0R63D-…` → the
payload ships `cookie-_cc=F0R63D-…` **verbatim** and `/s2` returns **200** —
even though the s2 `t` is a different server-issued value. So the *identity the
server keys on inside the payload* is client-assertable per run, while the
transport token stays server-bound. Class: between Sift (fully client UUID)
and Fingerprint Pro (server-signed identity); the `_cc` anchor is the lever.

**Sensor behavior notes (live).**

- A headless session is **self-flagged in plaintext** (`webdriver_detect: true`,
  `navigator.automationEnabled: true` — collected as siblings, not one derived
  from the other) and **still submitted** — the collector reports but the
  server visibly accepts (200) rather than blocking.
- `canvas_spoofing: 0`, DST/timezone consistency probes, unmasked WebGL real
  strings, and a ~350-font probe give this sensor a strong *signals* set — but
  all of it rides the fixed-XOR envelope, so at the wire level it is a
  transparency problem, not a proof.
- `_cc` + `_cc-x` + IndexedDB `_cc` mirrors give the identity persistence
  story: cookie cleared → the `indexeddb-cc-found` probe shows `_cc` still
  found (IndexedDB); both are client storage and both are readable/tamperable.

## Quirks & Novelties

- **The key ships in the collector.** `[89, 231, 225, 55]` is a static constant
  in `cc.js` — the same on both deployments. There is no per-session key
  negotiation, no nonce, no MAC. The envelope is obfuscation, not crypto.
- **One envelope, multiple sub-collectors.** `et.js` and `six.cdn-net.com/6.js`
  don't fire their own beacons — their output merges into the primary `_f` as
  `_et` / `_six` keys. The integration is a single POST carrying fused results.
- **Unmasked WebGL real strings.** `webgl-vendor-real` / `webgl-renderer-real`
  sit alongside the masked `vendor`/`renderer` — the sensor deliberately keeps
  the raw GPU identity even when the browser reports a spoofed one.
- **`canvas_spoofing: 0` and `private-browser` as first-class signals.** The
  sensor reports whether it thinks canvas was tampered with and whether it's in
  incognito, rather than just hashing the output.
- **Self-incriminating automation flags.** `webdriver_detect` and
  `navigator.automationEnabled` are emitted in plaintext and the collector
  submits regardless — the report/block decision is entirely server-side.
- **The collector reports its own errors.** `js-errors[]` captured a
  collector-internal `InvalidCharacterError` on headless — the sensor
  self-tells, not just page-tells.
- **Triple `_cc` persistence.** Cookie + HttpOnly `_cc-x` + IndexedDB mirror,
  with `indexeddb-cc-found` reporting what survived a cookie clear.
- **Cross-vendor signal fusion.** `cf_flags` carries Cloudflare bot-management
  flags inside Accertify's envelope — one vendor's verdict riding in another's
  payload.
- **`cc.js` differs slightly per deployment** but both observed share the XOR
  key and the same `sa()` shape — the envelope is stable across merchants.

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- The signal *breadth* is genuinely strong: unmasked WebGL, ~350-font probe,
  DST/timezone consistency, canvas-spoofing + private-browser flags, UA-CH
  low- and high-entropy, WebRTC addrs + SDP, IndexedDB persistence probes,
  network-quality (`rtt`/`downlink`) and storage-quota side-channels.
- Server-issued `t` token + HttpOnly `_cc-x` cookie give a real session anchor
  the client can't forge — the transport layer is sound.
- Separation of collect (`/s2`) from scoring (server-side InRisk/InBrowserID)
  keeps the verdict pipeline off the client.

**Avoid:**
- A fixed 4-byte XOR with the key in the collector is not a proof — anyone who
  reads `cc.js` can decode and re-encode. Use AEAD or a server challenge.
- Accepting a payload that self-reports `webdriver_detect: true` without
  server-side rejection means the flags are advisory at best.
- Reflecting a client-persisted `_cc` cookie verbatim into the payload makes
  the identity anchor client-assertable — bind it to a server-observed
  attribute (IP, TLS fingerprint, issued-nonce set).

**What still catches it (independent of the payload):**
- HTTP `User-Agent` / `sec-ch-ua` / `Accept-Language` (payload flip doesn't
  touch wire headers)
- TLS/JA3/JA4 + HTTP/2 fingerprint, TCP probe, IP/ASN/geo
- WebRTC candidates at the *network* layer (payload has addrs + SDP but the
  NAT-observed IP is the one the server sees)
- Behavioral cadence (the `/s2` form POST fires once at load; repeat/fast
  submission is itself observable)
- Merchant-side: `sid`/`tid` linkage to orders, server-side InRisk/InBrowserID
  scoring graph (not client-visible), cross-device PermID graph for apps.

**Deployment notes.** Sensor host family: `*.cdn-net.com` (CloudFront);
`six.cdn-net.com/6.js` secondary collector with `namespace=advc`. `cc.js`
differs slightly per deployment (both observed share the XOR key; the `sa()`
function is the same shape). urlscan shows this infra on ~150 sites/yr range
incl. viator, sportsbet, OFX identity, autotrader, grubhub — the collector
rides along on login/checkout flows of large merchants.

## Demo, Artifacts & Files

**Scripts (`scripts/`):**

- `inauth-probe.mjs <url> <tag>` — find the sensor (window._cc pushes, cc.js, s2).
- `inauth-sniff.mjs <url> <tag>` — capture + decode the `_f` payload (XOR key).
- `inauth-tamper.mjs <url> <tag>` — rewrite signals, re-encode, confirm 200.
- `inauth-identity.mjs <url> <tag>` — forge `_cc` cookie, check verbatim ship + 200.

**Repro:**

```bash
node scripts/inauth-probe.mjs   https://tickets.thefair.com/ thefair   # sensor +
```

Requires `node` + `playwright` (+ chromium).

**Report:**

- `INAUTH_LIVE_MITM_2026_12_01.md` — wire format, encoding, payload catalog,
  tamper/identity proofs, sensor-behavior notes, honest boundary.

**Artifacts (`results/`):**

- `results/thefair-sniff.json` — full decoded payload from tickets.thefair.com.
- `results/bodi-sniff.json` — full decoded payload from bodi.com (same key, different sid/tid).
- `results/thefair-tamper-*.json` — tampered + re-encoded payload artifacts.

**Files in this repo:**

- `README.md` — this file.
- `INAUTH_LIVE_MITM_2026_12_01.md` — full live assessment writeup.
- `package.json` — Node/Playwright project manifest.
- `scripts/` — `inauth-probe.mjs`, `inauth-sniff.mjs`, `inauth-tamper.mjs`, `inauth-identity.mjs`.
- `results/` — captured and tampered payload artifacts.

> Scope note. Public-asset analysis only — normal page loads, telemetry observed
> or re-encoded locally; no customer/prod data.
