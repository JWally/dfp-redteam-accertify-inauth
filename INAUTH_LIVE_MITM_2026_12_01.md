# Accertify Device Intelligence (InAuth InBrowser) — live payload assessment

**Date:** 2026-12-01
**Targets:** live deployments of the Accertify device-intelligence web sensor
(InAuth InBrowser) — **tickets.thefair.com**, **bodi.com** (primary captures);
candidates on the same infra: viator.com, sportsbet.com.au, identity.ofx.com,
autotrader.com, grubhub.com.
**Method:** same family as the OICU/Oak playbooks — find the collector, hook
its chokepoint, read the plaintext signal bag, re-encode a modified copy,
observe server acceptance (HTTP 200).
**Question:** is the fingerprint payload readable, tamperable, and the identity
forgeable on a *live* Accertify merchant?
**Answer:** **Yes** — readable (fixed XOR key), tamperable (re-encoded + accepted),
identity partially client-asserted (forged `_cc` ships verbatim, accepted),
and the sensor flags its own headless session in plaintext yet submits anyway.

---

## 1. Sensor chain

Loaded by merchant page script tag:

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

`et.js`, `six.cdn-net.com/6.js` also load (extra collectors); `t` param and
`_cc-x` cookie are server-issued; `_cc` cookie (non-HttpOnly) is the
client-persisted device anchor.

## 2. The encoding (fully inverted)

From `cc.js` `sa()`: `_f = btoa(UTF8(XOR(JSON.stringify(J), key)))` with

```
key = [89, 231, 225, 55]          (static, ships in the collector)
```

Decode: `atob` → UTF-8 → XOR same key → JSON. Reproduce:
`scripts/inauth-sniff.mjs`. No MAC, no AEAD, no server challenge — the
"encryption" is a fixed 4-byte XOR.

## 3. The plaintext payload (live, both deployments)

~200 flat string-keyed signals; top-level catalog:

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

Full decode: `results/thefair-sniff.json` (payload in the form `_f`), also
`results/bodi-sniff.json` — same key, same shape, different sid/tid.

## 4. Tamper, re-encoded, accepted (live)

Hook the `_f` input setter, decode, rewrite, re-encode, let the collector
submit. Observed on tickets.thefair.com:

| signal | before | after |
|---|---|---|
| `webdriver_detect` | `true` | `false` |
| `navigator.automationEnabled` | `true` | `false` |
| `navigator.hardwareConcurrency` | `12` | `16` |
| `js-errors` | `[InvalidCharacterError…]` | `[]` |
| UA | `…HeadlessChrome/131…` | `…Chrome/131…` |

`POST /s2` → **200**. Script: `scripts/inauth-tamper.mjs`.
Artifact: `results/thefair-tamper-*.json`.

## 5. Identity: what's server-issued vs client-asserted

| element | origin | forgeable? |
|---|---|---|
| `t` (s2 param) | server token | ❌ (changes per session) |
| `_cc-x` cookie | server, HttpOnly | ❌ |
| `_cc` cookie | client-persisted anchor | ✅ |
| payload `cookie-_cc` / `dom-local-tag` / `dom-session-tag` | reflects client storage | ✅ |
| `sid` / `tid` | merchant page config | merchant-supplied |

Proof run (`scripts/inauth-identity.mjs`): pre-seed `_cc=F0R63D-…` → the
payload ships `cookie-_cc=F0R63D-…` **verbatim** and `/s2` returns **200** —
even though the s2 `t` is a different server-issued value. So the *identity the
server keys on inside the payload* is client-assertable per run, while the
transport token stays server-bound. Class: between Sift (fully client UUID)
and Fingerprint Pro (server-signed identity); the `_cc` anchor is the lever.

## 6. Sensor behavior notes (live)

- A headless session is **self-flagged in plaintext** (`webdriver_detect: true`,
  `navigator.automationEnabled: true`) and **still submitted** — the collector
  reports but the server visibly accepts (200) rather than blocking.
- `canvas_spoofing: 0`, DST/timezone consistency probes, unmasked WebGL real
  strings, and a ~350-font probe give this sensor a strong *signals* set — but
  all of it rides the fixed-XOR envelope, so at the wire level it is a
  transparency problem, not a proof.
- `_cc` + `_cc-x` + IndexedDB `_cc` mirrors give the identity persistence
  story: cookie cleared → the idb probe shows `_cc` still found (IndexedDB);
  both are client storage and both are readable/tamperable.

## 7. What still catches it (independent of the payload)

Same layers as every other repo in this project:

- HTTP `User-Agent` / `sec-ch-ua` / `Accept-Language` (payload flip doesn't
  touch wire headers)
- TLS/JA3/JA4 + HTTP/2 fingerprint, TCP probe, IP/ASN/geo
- WebRTC candidates at the *network* layer (payload has addrs + SDP but the
  NAT-observed IP is the one the server sees)
- Behavioral cadence (the `/s2` form POST fires once at load; repeat/fast
  submission is itself observable)
- Merchant-side: `sid`/`tid` linkage to orders, server-side InRisk/InBrowserID
  scoring graph (not client-visible), cross-device PermID graph for apps.

## 8. Deployment notes

- Sensor host family: `*.cdn-net.com` (CloudFront); `six.cdn-net.com/6.js`
  secondary collector with `namespace=advc`.
- `cc.js` differs slightly per deployment (both observed share the XOR key;
  the `sa()` function is the same shape).
- urlscan shows this infra on ~150 sites/yr range incl. viator, sportsbet,
  OFX identity, autotrader, grubhub — the collector rides along on login/
  checkout flows of large merchants.

## 9. Repro

```bash
node scripts/inauth-probe.mjs   https://tickets.thefair.com/ thefair   # sensor + _cc chain
node scripts/inauth-sniff.mjs   https://tickets.thefair.com/ thefair   # decode payload
node scripts/inauth-tamper.mjs  https://tickets.thefair.com/ thefair   # tamper + 200
node scripts/inauth-identity.mjs https://tickets.thefair.com/ thefair  # forge _cc + 200
node scripts/inauth-sniff.mjs   https://www.bodi.com/ bodi              # 2nd deployment
```

Requires `node` + `playwright` (Chromium).