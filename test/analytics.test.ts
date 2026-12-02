import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createAnalytics } from '../web/lit-analytics.js';

function fakeBrowser(href: string) {
  const sent: any[] = [];
  const browser = {
    location: new URL(href),
    document: { cookie: '', referrer: 'https://litprotocol.com/' },
    crypto: { randomUUID },
    fetch: async (url: string, init: any) => {
      sent.push({ url, body: JSON.parse(init.body), init });
      return new Response('{}');
    },
  };
  return { browser: browser as unknown as typeof globalThis, sent };
}

test('analytics: production pages send explicit events to the shared Lit project', () => {
  const { browser, sent } = fakeBrowser('https://cosigner.litprotocol.com/scan?safe=0x00000000000000000000000000000000000000aa&utm_source=outbound');
  const a = createAnalytics('cosigner', browser);
  a.page('/scan');
  a.capture('report_viewed', { chain: 'Base', threshold: 3, owners: 5, guard: 'none', funds_band: '1m_10m', safe: '0x00000000000000000000000000000000000000aa' });

  assert.equal(sent.length, 2);
  assert.equal(sent[0].url, 'https://us.i.posthog.com/i/v0/e/');
  assert.equal(sent[0].init.credentials, 'omit');
  const page = sent[0].body;
  assert.equal(page.event, '$pageview');
  assert.equal(page.properties.product, 'cosigner');
  // The path is reported; the query, which carries the Safe address, is not.
  assert.equal(page.properties.$current_url, 'https://cosigner.litprotocol.com/scan');
  assert.equal(page.properties.utm_source, 'outbound');
  assert.equal(page.properties.$referring_domain, 'litprotocol.com');

  const report = sent[1].body.properties;
  assert.equal(report.threshold, 3);
  assert.equal(report.funds_band, '1m_10m');
  assert.equal(report.safe, undefined, 'fields outside the allowlist are dropped');
  assert.equal(JSON.stringify(sent).includes('00000000000000aa'), false, 'no address leaves the page');
  // One visitor across litprotocol.com sites.
  assert.match((browser as any).document.cookie, /^lit_analytics_v1=.*Domain=litprotocol\.com/);
});

test('analytics: signing in ties earlier anonymous events to the wallet', () => {
  const { browser, sent } = fakeBrowser('https://cosigner.litprotocol.com/app');
  // A real browser keeps the cookie between writes.
  let jar = '';
  Object.defineProperty((browser as any).document, 'cookie', { get: () => jar, set: (v: string) => (jar = v.split(';')[0]!) });
  const a = createAnalytics('cosigner', browser);
  a.page('/app/sign-in');
  const anonymous = sent[0].body.distinct_id;
  a.identify('wallet:0x00000000000000000000000000000000000000aa');
  a.capture('sign_in_completed');
  assert.equal(sent[1].body.event, '$identify');
  assert.equal(sent[1].body.properties.$anon_distinct_id, anonymous);
  assert.equal(sent[2].body.distinct_id, 'wallet:0x00000000000000000000000000000000000000aa');
});

test('analytics: nothing is sent from localhost or previews', () => {
  const { browser, sent } = fakeBrowser('http://localhost:8080/scan');
  const a = createAnalytics('cosigner', browser);
  a.page('/scan');
  a.capture('report_viewed', { chain: 'Base' });
  assert.equal(sent.length, 0);
});
