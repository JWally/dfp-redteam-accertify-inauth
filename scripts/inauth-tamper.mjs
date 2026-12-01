#!/usr/bin/env node
/**
 * inauth-tamper.mjs <url> <tag> — tamper + re-encode a live InAuth InBrowser
 * payload. Hooks the _f input value setter in the collector's iframe realm,
 * decodes (XOR[89,231,225,55]+b64) the payload, rewrites signals, re-encodes
 * with the same key, and lets the collector submit it. A 200 on /s2 means the
 * server accepted the modified fingerprint.
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const XOR_KEY = [89, 231, 225, 55];

const INIT = `(() => {
  try {
    const ENC = (s) => { let d=''; for (let i=0;i<s.length;i++) d += String.fromCharCode(s.charCodeAt(i) ^ [89,231,225,55][i%4]); return btoa(unescape(encodeURIComponent(d))); };
    const DEC = (b64) => { const s = decodeURIComponent(escape(atob(b64))); let o=''; for (let i=0;i<s.length;i++) o += String.fromCharCode(s.charCodeAt(i) ^ [89,231,225,55][i%4]); return o; };
    window.__tamper = window.top.__tamper = window.top.__tamper || { events: [] };
    const origDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const origSet = origDesc.set;
    origDesc.set = function (v) {
      try {
        if (typeof v === 'string' && v.length > 500 && this.name === '_f') {
          const before = DEC(v);
          let after = null, diff = {};
          try {
            const j = JSON.parse(before);
            // flip automation/webdriver tells
            const beforeVals = { webdriver: j.webdriver_detect, automation: j['navigator.automationEnabled'], hc: j['navigator.hardwareConcurrency'], ua: j['navigator.userAgent'] };
            j.webdriver_detect = false;
            if ('navigator.automationEnabled' in j) j['navigator.automationEnabled'] = false;
            j['navigator.hardwareConcurrency'] = '16';
            j['navigator.deviceMemory'] = '32';
            // fake coherent UA (mask headless)
            if (typeof j['navigator.userAgent'] === 'string') {
              j['navigator.userAgent'] = j['navigator.userAgent'].replace(/HeadlessChrome/g, 'Chrome');
            }
            if (Array.isArray(j['js-errors'])) j['js-errors'] = [];
            diff = { before: beforeVals, after: { webdriver: j.webdriver_detect, automation: j['navigator.automationEnabled'], hc: j['navigator.hardwareConcurrency'] } };
            after = ENC(JSON.stringify(j));
          } catch (e) { window.__tamper.events.push({ err: String(e).slice(0, 200) }); }
          if (after) {
            origSet.call(this, after);
            window.__tamper.events.push({ ts: Date.now(), diff });
            return;
          }
        }
      } catch (e) {}
      return origSet.call(this, v);
    };
    Object.defineProperty(HTMLInputElement.prototype, 'value', origDesc);
  } catch (e) {}
})();`;

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
const resp = [];
page.on('response', async r => {
  if (/cdn-net\.com\/s2/.test(r.url())) {
    let body = '';
    try { body = await r.text(); } catch (e) {}
    resp.push({ s: r.status(), url: r.url().slice(0, 220), body: body.slice(0, 300) });
    console.log('S2 RESP', r.status(), '|', r.url().slice(0, 220));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(14000);
const events = await page.evaluate(() => window.__tamper?.events || []).catch(() => []);
mkdirSync('/tmp/opencode/inauth/results', { recursive: true });
const out = `/tmp/opencode/inauth/results/${tag}-tamper-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({ target, resp, events }, null, 2));
console.log('tamper events:', events.length);
for (const e of events) console.log(JSON.stringify(e));
console.log('s2 responses:', JSON.stringify(resp.map(r => r.s)));
console.log('wrote', out);
await browser.close();
