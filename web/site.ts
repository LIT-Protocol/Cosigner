// Script for the public pages: the exposure report and the access request form. DOM calls only, so
// nothing from the network is ever parsed as HTML.
import type { ScanReport } from '../src/server/scan.js';
import { createAnalytics } from './lit-analytics.js';

type Child = Node | string | null | undefined | false;
function el<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, any> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k in node) (node as any)[k] = v;
    else node.setAttribute(k, String(v));
  }
  for (const c of children) if (c) node.append(c);
  return node;
}
const usd = (n: number) => `$${n.toLocaleString('en-US', { maximumFractionDigits: n < 100 ? 2 : 0 })}`;
const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const query = new URLSearchParams(location.search);

// ---------------------------------------------------------------- analytics

const analytics = createAnalytics('cosigner');
const section = location.pathname.replace(/\/$/, '') || '/';
analytics.page(section);
/** Which link was followed, by where it goes. Addresses are never sent. */
const DESTINATIONS: Record<string, string> = { '/app': 'dashboard', '/scan': 'scan', '/pricing': 'pricing', 'github.com': 'source', 'litprotocol.com': 'marketing' };
document.addEventListener('click', (e) => {
  const a = e.target instanceof Element ? e.target.closest('a[href]') : null;
  if (!(a instanceof HTMLAnchorElement)) return;
  const destination = a.host === location.host ? DESTINATIONS[a.pathname.replace(/\/$/, '')] : DESTINATIONS[a.hostname];
  if (!destination) return;
  const plan = new URLSearchParams(a.search).get('plan');
  if (destination === 'pricing' && plan) analytics.capture('plan_selected', { plan, section });
  else analytics.capture('product_cta_clicked', { destination, section });
});
// "I want this" buttons: a count of who asked, and nothing else.
for (const button of document.querySelectorAll<HTMLButtonElement>('button[data-request]')) {
  button.addEventListener('click', () => {
    analytics.capture('feature_requested', { operation: button.dataset.request!, section });
    button.disabled = true;
    const note = button.nextElementSibling;
    if (note) note.textContent = 'Noted, thank you.';
  });
}
const band = (usd: number) => (usd < 1 ? 'none' : usd < 1e5 ? 'under_100k' : usd < 1e6 ? '100k_1m' : usd < 1e7 ? '1m_10m' : usd < 1e8 ? '10m_100m' : 'over_100m');

// ---------------------------------------------------------------- exposure report

type Report = ScanReport & { alsoOn: { id: number; name: string }[] };

/** A round number comfortably above `n`, as a starting point for a daily limit. */
function roundUp(n: number): number {
  const target = Math.max(n * 1.5, 1000);
  const unit = 10 ** Math.floor(Math.log10(target));
  return Math.ceil(target / (unit / 2)) * (unit / 2);
}

function headline(r: Report): string {
  const { threshold: m, owners: n } = r.setup;
  if (r.setup.cosigner === null || r.setup.guard === undefined) return `This Safe requires ${m} of ${n} owner signatures. Guard status unavailable.`;
  const what = r.funds.usd !== null && r.funds.usd >= 1 ? `at least ${usd(r.funds.usd)}` : 'everything in this Safe';
  if (r.setup.cosigner) return 'This Safe is behind Lit Cosigner.';
  if (r.setup.guard) return `A guard checks this Safe’s transactions. ${m} of ${n} owners sign.`;
  if (m === 1) return `One signature on a bad transaction could move ${what}.`;
  return `${m} signatures on one bad transaction could move ${what}.`;
}

function renderReport(r: Report): HTMLElement {
  const s = r.setup;
  const h = r.history;
  const tag: Record<string, [string, string]> = { high: ['HIGH', 'bad'], medium: ['MEDIUM', 'warn'], info: ['NOTE', 'muted'], good: ['GOOD', 'good'] };
  const link = `${location.origin}/scan?safe=${r.address}&chainId=${r.chainId}`;
  const copied = el('span', { class: 'small muted', role: 'status' });
  // Reports cached before the 24-hour figure existed carry only the largest single payment.
  const busiest = h ? (h.largestDayUsd ?? h.largestOutflowUsd) : 0;
  const fits = busiest >= 1 ? roundUp(busiest) : null;
  // Only worth suggesting when the limit would hold back most of the Safe.
  const limit = !r.unavailable.length && r.funds.usd !== null && fits && fits < r.funds.usd / 2 ? fits : null;
  const funds = r.funds.items.map((item) => `${item.amount} ${item.symbol}`).join(', ');
  const value = r.funds.usd === null ? 'Unavailable' : r.funds.usd >= 1 ? usd(r.funds.usd) : '—';
  const guard = s.guard === undefined ? 'Unknown' : s.cosigner ? 'Lit Cosigner' : s.guard ? short(s.guard) : 'None';

  const [major = 0, minor = 0] = (s.version?.match(/^(\d+)\.(\d+)/) ?? []).slice(1).map(Number);
  const tooOld = !!s.version && (major < 1 || (major === 1 && minor < 3));
  const before = tooOld
    ? `Safe ${s.version} cannot use a guard, so this Safe would need upgrading to 1.3.0 or later first.`
    : s.guard
      ? 'A Safe holds one guard at a time, so Lit Cosigner would take the place of the guard installed now.'
      : null;

  const fixes = s.cosigner !== false
    ? null
    : el(
        'section',
        {},
        el('h3', {}, 'What Lit Cosigner would change'),
        before ? el('p', { class: 'small muted' }, before) : null,
        el(
          'ul',
          { class: 'fix' },
          el('li', {}, el('i', {}, '✓'), el('span', {}, `Signatures from ${s.threshold === 1 ? 'the owner' : `${s.threshold} owners`} would no longer be enough. Each transaction would also have to pass your rules, checked in an enclave your team’s devices cannot reach.`)),
          el('li', {}, el('i', {}, '✓'), el('span', {}, limit ? `A daily outflow limit would cap the loss from any one bad day. From this Safe’s history, ${usd(limit)} a day would not have interrupted normal work.` : 'A daily outflow limit would cap the loss from any one bad day.')),
          el('li', {}, el('i', {}, '✓'), el('span', {}, 'A payment to an address this Safe has never paid would wait 24 hours, with an alert to your team.')),
          el('li', {}, el('i', {}, '✓'), el('span', {}, 'A DELEGATECALL to a contract you have not listed would be refused. So would a change of owners, threshold or modules, until 48 hours had passed.')),
          el('li', {}, el('i', {}, '✓'), el('span', {}, 'Your owners could remove it at any time, after a delay you choose.')),
        ),
        el('p', { class: 'row fix-cta' }, el('a', { class: 'btn primary', href: '/app' }, 'Watch this Safe for free'), el('a', { class: 'btn', href: '/pricing' }, 'See pricing')),
        el('p', { class: 'small muted' }, 'Watching changes nothing on-chain. You sign in with an owner wallet and see what the co-signer would do with each transaction.'),
      );

  return el(
    'div',
    {},
    el(
      'section',
      {},
      el('h3', {}, `Exposure report · ${r.chain}`),
      el('p', { class: 'mono small report-addr' }, el('a', { href: `${r.explorer}/address/${r.address}`, target: '_blank', rel: 'noopener' }, r.address)),
      el('p', { class: 'headline' }, headline(r)),
      r.unavailable.length
        ? el('p', { class: 'note', role: 'status' }, `Partial report. We couldn’t verify ${r.unavailable.join(', ')}. Try again shortly.`)
        : null,
      el(
        'div',
        { class: 'facts' },
        el('div', {}, el('b', {}, `${s.threshold} of ${s.owners}`), el('span', {}, 'Signatures needed')),
        el('div', {}, el('b', {}, value), el('span', {}, funds || (r.funds.usd === null ? 'Total value' : 'No ETH, WETH, USDC or USDT'))),
        el('div', {}, el('b', { class: s.guard === null ? 'bad' : '' }, guard), el('span', {}, 'Transaction guard')),
        el('div', {}, el('b', { class: s.modules?.length ? 'bad' : '' }, s.modules ? String(s.modules.length) : 'Unknown'), el('span', {}, `Modules · Safe ${s.version ?? 'version unknown'}`)),
      ),
      r.alsoOn.length
        ? el('p', { class: 'small muted' }, 'This address is also a Safe on ', ...r.alsoOn.flatMap((c, i) => [i ? ', ' : '', el('a', { href: `/scan?safe=${r.address}&chainId=${c.id}` }, c.name)]), '.')
        : null,
    ),
    el(
      'section',
      {},
      el('h3', {}, 'Findings'),
      ...r.findings.map((f) => el('div', { class: `finding ${f.level}` }, el('span', { class: `tag ${tag[f.level]![1]}` }, tag[f.level]![0]), el('b', {}, f.title), el('p', {}, f.detail))),
    ),
    fixes,
    el(
      'section',
      {},
      el(
        'p',
        { class: 'row' },
        el(
          'button',
          {
            onclick: async () => {
              analytics.capture('report_link_copied', { chain: r.chain });
              await navigator.clipboard.writeText(link).then(() => (copied.textContent = 'Link copied.'), () => (copied.textContent = link));
            },
          },
          'Copy a link to this report',
        ),
        copied,
      ),
      el(
        'p',
        { class: 'fine' },
        `Read from public chain data on ${new Date(r.scannedAt).toLocaleString()}. Funds count ETH, WETH, USDC and USDT only, so the Safe may hold more. History covers ${h ? (h.truncated ? `the last ${h.scanned} executed transactions` : `all ${h.scanned} executed transactions`) : 'nothing this time'}. This is not an audit, and it does not look at the owners’ own wallets or devices.`,
      ),
    ),
  );
}

async function runScan(box: HTMLElement, safe: string, chainId: string) {
  box.replaceChildren(el('p', { class: 'loading' }, 'Reading the Safe from the chain…'));
  try {
    const res = await fetch(`/api/scan?safe=${encodeURIComponent(safe)}${chainId ? `&chainId=${encodeURIComponent(chainId)}` : ''}`);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      analytics.capture('report_failed', { outcome: String(res.status) });
      throw new Error(json.error ?? `the report failed (${res.status})`);
    }
    box.replaceChildren(renderReport(json));
    const r: Report = json;
    analytics.capture('report_viewed', {
      chain: r.chain,
      threshold: r.setup.threshold,
      owners: r.setup.owners,
      guard: r.setup.cosigner === null ? 'unknown' : r.setup.cosigner ? 'cosigner' : r.setup.guard ? 'other' : 'none',
      modules: r.setup.modules?.length ?? 'unknown',
      high_findings: r.findings.filter((f) => f.level === 'high').length,
      funds_band: r.funds.usd === null ? 'unknown' : band(r.funds.usd),
    });
    document.title = `${short(json.address)} on ${json.chain} | Safe exposure report`;
  } catch (e) {
    const m = (e as Error).message;
    box.replaceChildren(el('p', { class: 'err', role: 'alert' }, m.charAt(0).toUpperCase() + m.slice(1)));
  }
}

const reportBox = document.getElementById('report');
if (reportBox) {
  const safe = (query.get('safe') ?? '').trim();
  const chainId = query.get('chainId') ?? '';
  (document.getElementById('safe') as HTMLInputElement).value = safe;
  (document.getElementById('chainId') as HTMLSelectElement).value = chainId;
  if (safe) void runScan(reportBox, safe, chainId);
}

// ---------------------------------------------------------------- access request

const leadForm = document.getElementById('lead-form') as HTMLFormElement | null;
if (leadForm) {
  const plan = document.getElementById('plan') as HTMLSelectElement;
  const wanted = query.get('plan');
  if (wanted && [...plan.options].some((o) => o.value === wanted)) plan.value = wanted;
  const safe = query.get('safe');
  if (safe) (document.getElementById('lead-safe') as HTMLInputElement).value = safe;
  const msg = document.getElementById('lead-msg')!;
  leadForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(leadForm));
    const button = leadForm.querySelector('button')!;
    button.disabled = true;
    msg.className = 'err';
    msg.textContent = '';
    try {
      const res = await fetch('/api/leads', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error ?? `the request failed (${res.status})`);
      msg.className = 'err ok';
      msg.textContent = 'Thank you. We will email you shortly.';
      analytics.capture('access_requested', { plan: String(data.plan ?? ''), mode: data.safe ? 'with_safe' : 'no_safe' });
      leadForm.reset();
    } catch (err) {
      const m = (err as Error).message;
      msg.textContent = m.charAt(0).toUpperCase() + m.slice(1);
    } finally {
      button.disabled = false;
    }
  });
}
