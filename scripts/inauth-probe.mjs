#!/usr/bin/env node
/**
 * inauth-probe.mjs <url> <tag> — load a candidate merchant, find the InAuth
 * InBrowser (Accertify Device Intelligence) sensor: window._cc config pushes,
 * cc.js collector, browser-request POSTs, InBrowserID. Saves full request log.
 */
import { chromium } from 'playwright';
import { writeFileSync, mkdirSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const sink = { reqs: [], resp: [], cc: [] };

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript(() => {
  // capture the _cc config pushes before cc.js consumes them
  window.__ccCap = [];
  const origPush = Array.prototype.push;
  Object.defineProperty(window, '_cc', {
    configurable: true,
    set(v) {
      if (v && Array.isArray(v)) {
        v.push = function (...args) { window.__ccCap.push(...args); return origPush.call(this, ...args); };
      }
      this.__cc = v;
    },
    get() { return this.__cc; },
  });
});
const page = await ctx.newPage();
page.on('request', r => sink.reqs.push({ u: r.url(), t: r.resourceType(), m: r.method() }));
page.on('response', async r => {
  if (/cdn-net\.com|inauth/i.test(r.url())) {
    let len = '?';
    try { len = (await r.body()).byteLength; } catch (e) {}
    sink.resp.push({ s: r.status(), len, u: r.url().slice(0, 200) });
    console.log('INAUTH RESP', r.status(), len, r.url().slice(0, 220));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(12000);
const cc = await page.evaluate(() => ({ cap: window.__ccCap || [], _cc: window._cc || null })).catch(() => null);
console.log('_cc pushes captured:', cc?.cap?.length);
for (const c of cc?.cap || []) console.log('  _cc.push', JSON.stringify(c).slice(0, 200));
console.log('PAGE', await page.title().catch(()=>'?'), '|', page.url().slice(0, 120));
const inauth = sink.reqs.filter(r => /cdn-net\.com|inauth/i.test(r.u));
console.log('inauth/cdn-net reqs:', inauth.length);
for (const r of inauth) console.log(' ', r.m, r.t, r.u.slice(0, 220));
mkdirSync('/tmp/opencode/inauth', { recursive: true });
writeFileSync(`/tmp/opencode/inauth/${tag}-probe.json`, JSON.stringify({ target, cc, sink }, null, 2));
console.log('wrote /tmp/opencode/inauth/' + tag + '-probe.json');
await browser.close();
