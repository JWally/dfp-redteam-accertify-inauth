#!/usr/bin/env node
/**
 * inauth-identity.mjs <site> <tag> — test whether the InAuth identity token
 * (`_cc` cookie + `t` param) is client-forgeable or server-issued. Pre-seeds a
 * forged `_cc` cookie + dom tag before the collector runs, then captures the
 * payload and the s2 URL to see whether our forged identity ships verbatim.
 */
import { chromium } from 'playwright';
import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const FORGED = 'F0R63D-' + randomBytes(9).toString('base64url'); // fake _cc cookie value
const XOR_KEY = [89, 231, 225, 55];

const INIT = `(() => {
  try {
    const DEC = (b64) => { const s = decodeURIComponent(escape(atob(b64))); let o=''; for (let i=0;i<s.length;i++) o += String.fromCharCode(s.charCodeAt(i) ^ [89,231,225,55][i%4]); return o; };
    window.__idCap = window.top.__idCap = window.top.__idCap || { payloadKeys: [], s2urls: [] };
    const origDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const origSet = origDesc.set;
    origDesc.set = function (v) {
      try {
        if (typeof v === 'string' && v.length > 500 && this.name === '_f') {
          const text = DEC(v);
          let j = null; try { j = JSON.parse(text); } catch (e) {}
          window.__idCap.payloadKeys = j ? Object.keys(j) : [];
          window.__idCap.hasForged = j ? (JSON.stringify(j).includes('${FORGED}')) : null;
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
// pre-seed a forged _cc cookie on the target domain
const host = new URL(target).hostname;
await ctx.addCookies([{ name: '_cc', value: FORGED, domain: host, path: '/', httpOnly: false, secure: true }]);
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
const resp = [];
page.on('response', async r => {
  if (/cdn-net\.com\/s2/.test(r.url())) {
    const t = (r.url().match(/[?&]t=([^&]*)/) || [])[1];
    resp.push({ s: r.status(), url: r.url().slice(0, 220), t });
    console.log('S2 RESP', r.status(), '| t param:', t);
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(14000);
const cap = await page.evaluate(() => window.__idCap).catch(() => null);
mkdirSync('/tmp/opencode/inauth/results', { recursive: true });
const out = `/tmp/opencode/inauth/results/${tag}-identity-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({ target, forged: FORGED, resp, cap }, null, 2));
console.log('forged _cc cookie:', FORGED);
console.log('payload contains forged token?', cap?.hasForged);
console.log('s2 t param === forged?', resp.some(r => r.t === FORGED));
console.log('payload top keys:', cap?.payloadKeys?.slice(0, 12).join(', '));
console.log('wrote', out);
await browser.close();
