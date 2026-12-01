#!/usr/bin/env node
/**
 * inauth-sniff.mjs <url> <tag> — capture + decode the InAuth InBrowser
 * (Accertify Device Intelligence) fingerprint payload on a live deployment.
 *
 * cc.js builds JSON -> XOR(4-byte key [89,231,225,55]) -> btoa -> hidden `_f`
 * field -> form POST -> /s2?t=<token>&x=<seq> (iframe). We hook btoa in the
 * main realm (where sa() runs) to catch the raw encoded payload, decode it,
 * and hook form submit/fetch in every frame for the wire side.
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const XOR_KEY = [89, 231, 225, 55];

const INIT = `(() => {
  try {
    if (window.top === window) {
      window.__inauth = window.__inauth || { btoa: [], forms: [], fetches: [] };
      const realBtoa = window.btoa;
      window.btoa = function (s) {
        try { if (s && s.length > 200) window.__inauth.btoa.push({ ts: Date.now(), len: s.length, utf8: s }); } catch (e) {}
        return realBtoa.call(this, s);
      };
    }
    const ORIG_SUBMIT = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function () {
      try {
        const fields = {};
        for (const el of this.elements) if (el.name) fields[el.name] = el.value;
        (window.top.__inauth = window.top.__inauth || { forms: [] }).forms.push({ ts: Date.now(), action: this.action, fields });
      } catch (e) {}
      return ORIG_SUBMIT.call(this);
    };
    if (window.top !== window) {
      // capture long textarea/input values posted from within collectors
      const origDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      const origSet = origDesc.set;
      origDesc.set = function (v) {
        try { if (typeof v === 'string' && v.length > 200 && this.name === '_f') (window.top.__inauth = window.top.__inauth || { _fInputs: [] })._fInputs.push({ ts: Date.now(), len: v.length, value: v }); } catch (e) {}
        return origSet.call(this, v);
      };
      Object.defineProperty(HTMLInputElement.prototype, 'value', origDesc);
    }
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
    resp.push({ s: r.status(), len: body.length, body: body.slice(0, 1500), url: r.url().slice(0, 220) });
    console.log('S2 RESP', r.status(), body.length, '|', body.replace(/\s+/g, ' ').slice(0, 160));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(14000);
const cap = await page.evaluate(() => window.__inauth).catch(() => null);
console.log('btoa catches:', cap?.btoa?.length, '| forms:', cap?.forms?.length, '| _f inputs:', cap?._fInputs?.length);

function decode(b64) {
  try {
    const bytes = Buffer.from(b64, 'base64');
    const out = Buffer.alloc(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ XOR_KEY[i % 4];
    return out.toString('utf8');
  } catch (e) { return 'decode-fail: ' + e.message; }
}

mkdirSync('/tmp/opencode/inauth/results', { recursive: true });
const out = `/tmp/opencode/inauth/results/${tag}-sniff-${Date.now()}.json`;
const decoded = [];
for (const b of cap?.btoa || []) {
  const text = decode(b.utf8);
  let obj = null;
  try { obj = JSON.parse(text); console.log('--- DECODED JSON keys:', Object.keys(obj).join(', ')); } catch (e) { console.log('not JSON:', text.slice(0, 400)); }
  if (obj) { console.log(JSON.stringify(obj, null, 1).slice(0, 3000)); decoded.push(obj); }
}
for (const f of cap?.forms || []) { console.log('FORM:', f.action.slice(0, 160), '| field names:', Object.keys(f.fields).join(',')); }
for (const i of cap?._fInputs || []) { const t = decode(i.value); console.log('_F input (' + i.len + 'b):', t.slice(0, 300)); }
writeFileSync(out, JSON.stringify({ target, resp, cap, decoded }, null, 2));
console.log('wrote', out);
await browser.close();
