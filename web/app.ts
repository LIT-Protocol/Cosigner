// The dashboard. No framework: a few views built with DOM calls, so nothing user-supplied is ever
// parsed as HTML.
import { getAddress } from 'viem';
import { createSiweMessage } from 'viem/siwe';
import type { Policy } from '../src/policy/types.js';
import { createAnalytics } from './lit-analytics.js';

const analytics = createAnalytics('cosigner');

type Child = Node | string | null | undefined | false;
function el<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, any> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k in node && k !== 'list') (node as any)[k] = v;
    else node.setAttribute(k, String(v));
  }
  for (const c of children) if (c) node.append(c);
  return node;
}

async function api(path: string, init: { method?: string; body?: unknown } = {}): Promise<any> {
  const res = await fetch(path, {
    method: init.method ?? 'GET',
    headers: init.body !== undefined ? { 'content-type': 'application/json' } : {},
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    credentials: 'same-origin',
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error ?? `request failed (${res.status})`);
  return json;
}

const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const usd = (n: number) => {
  const digits = Math.abs(n) < 100 ? 2 : 0;
  return `$${n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
};
const SAFE_PREFIX: Record<number, string> = { 1: 'eth', 8453: 'base', 42161: 'arb1' };
const root = document.getElementById('app')!;
let me: { address: string | null; admin: boolean; chains: { id: number; name: string; guard: string | null }[]; relayer: string | null; runner: string };
let timer: number | undefined;

// ---------------------------------------------------------------- sign-in

async function signIn(errorBox: HTMLElement) {
  errorBox.textContent = '';
  const eth = (window as any).ethereum;
  if (!eth) {
    analytics.capture('sign_in_failed', { outcome: 'no_wallet' });
    errorBox.textContent = 'No wallet found in this browser. Install MetaMask or Rabby, or open this page in your wallet’s browser.';
    return;
  }
  try {
    analytics.capture('sign_in_started');
    const [account] = await eth.request({ method: 'eth_requestAccounts' });
    const chainId = Number(await eth.request({ method: 'eth_chainId' }));
    const { nonce } = await api('/api/auth/nonce');
    const message = createSiweMessage({
      address: getAddress(account),
      chainId,
      domain: location.host,
      nonce,
      uri: location.origin,
      version: '1',
      statement: 'Sign in to Lit Cosigner. This does not move funds or approve anything.',
      issuedAt: new Date(),
      expirationTime: new Date(Date.now() + 10 * 60_000),
    });
    const signature = await eth.request({ method: 'personal_sign', params: [message, account] });
    await api('/api/auth/login', { method: 'POST', body: { message, signature } });
    await boot();
    analytics.capture('sign_in_completed');
  } catch (e: any) {
    analytics.capture('sign_in_failed', { outcome: e?.code === 4001 ? 'cancelled' : 'error' });
    errorBox.textContent = e?.code === 4001 ? 'Sign-in was cancelled in the wallet.' : (e?.message ?? 'Sign-in failed.');
  }
}

function header() {
  return el(
    'header',
    { class: 'bar' },
    el('a', { class: 'brand', href: '/' }, 'Lit ', el('b', {}, 'Cosigner')),
    (me.address || me.admin) && el('a', { class: 'small muted', href: '#/' }, 'Your Safes'),
    el('span', { class: 'spacer' }),
    me.address && el('span', { class: 'mono muted small' }, short(me.address)),
    me.address &&
      el('button', { onclick: async () => { await api('/api/auth/logout', { method: 'POST', body: {} }); analytics.reset(); await boot(); } }, 'Sign out'),
  );
}

function landing() {
  const err = el('p', { class: 'err', role: 'alert' });
  return el(
    'div',
    {},
    el('h1', {}, 'The signer that can only say no'),
    el(
      'p',
      { class: 'lede' },
      'Lit Cosigner checks every transaction your Safe proposes against rules you set: spend limits, new recipients, ownership changes, hidden DELEGATECALLs. It runs in an enclave, it can only refuse or delay, and your owners can always remove it.',
    ),
    el('button', { class: 'primary', onclick: () => signIn(err) }, 'Sign in with a Safe owner wallet'),
    err,
    el(
      'div',
      { class: 'points' },
      el('div', {}, el('b', {}, 'Start by watching'), el('p', {}, 'Connect a Safe and see what the co-signer would do with each transaction. Nothing changes on-chain.')),
      el('div', {}, el('b', {}, 'Then enforce'), el('p', {}, 'One Safe transaction installs the guard. After that, three stolen owner keys are not enough.')),
      el('div', {}, el('b', {}, 'Leave when you like'), el('p', {}, 'Owners can start an exit without the co-signer. After the delay you chose, the guard steps aside.')),
    ),
  );
}

// ---------------------------------------------------------------- list of Safes

async function home() {
  const safes: any[] = await api('/api/safes');
  const err = el('p', { class: 'err', role: 'alert' });
  const chainSel = el('select', { 'aria-label': 'Chain' }, ...me.chains.map((c) => el('option', { value: String(c.id) }, c.name)));
  const addr = el('input', { class: 'addr', placeholder: 'Safe address, 0x…', 'aria-label': 'Safe address', spellcheck: false });
  const label = el('input', { placeholder: 'Name (optional)', 'aria-label': 'Name', maxLength: 80 });
  const add = el('button', { class: 'primary' }, 'Add Safe');
  add.onclick = async () => {
    err.textContent = '';
    add.disabled = true;
    add.textContent = 'Checking…';
    try {
      const s = await api('/api/safes', { method: 'POST', body: { chainId: Number(chainSel.value), address: addr.value.trim(), label: label.value } });
      analytics.capture('safe_added', { chain: s.chain, threshold: s.threshold ?? 0, owners: s.owners.length });
      location.hash = `#/safe/${s.id}`;
    } catch (e: any) {
      err.textContent = e.message;
      add.disabled = false;
      add.textContent = 'Add Safe';
    }
  };
  return el(
    'div',
    {},
    el(
      'section',
      {},
      el('h2', {}, 'Your Safes'),
      safes.length
        ? el(
            'div',
            { class: 'cards', style: 'margin-top:14px' },
            ...safes.map((s) =>
              el(
                'a',
                { class: 'card', href: `#/safe/${s.id}` },
                el(
                  'div',
                  { class: 'row' },
                  el('b', {}, s.label ?? short(s.address)),
                  el('span', { class: 'muted small' }, s.chain),
                  el('span', { class: 'spacer' }),
                  s.queued ? el('span', { class: 'pill' }, `${s.queued} queued`) : null,
                  modePill(s),
                ),
                el('div', { class: 'mono muted small', style: 'margin-top:4px' }, s.address),
              ),
            ),
          )
        : el('p', { class: 'empty' }, 'None yet. Add a Safe you are an owner of to see what the co-signer makes of its transactions.'),
    ),
    el('section', {}, el('h3', {}, 'Add a Safe'), el('div', { class: 'row' }, chainSel, addr, label, add), err),
  );
}

function modePill(s: any) {
  if (s.enforcing) return el('span', { class: 'pill good' }, '● Enforcing');
  if (s.guardState?.disableAt && s.guardState.cosigner === s.cosigner) return el('span', { class: 'pill warn' }, 'Exited');
  return el('span', { class: 'pill' }, 'Watching');
}

// ---------------------------------------------------------------- one Safe

function describe(e: any, s: any): string {
  const p: Policy = s.policy;
  const name = (a: string) => {
    const hit = p.allowlist.find((x) => x.address === a.toLowerCase());
    return hit ? `${hit.label} (${short(a)})` : short(a);
  };
  const amount = (raw: string, token?: string) => {
    const t = token ? p.tokens.find((x) => x.address === token.toLowerCase()) : null;
    const decimals = token ? t?.decimals : 18;
    const symbol = token ? (t?.symbol ?? `token ${short(token)}`) : p.native.symbol;
    if (decimals === undefined) return `${raw} units of ${symbol}`;
    const n = Number(BigInt(raw)) / 10 ** decimals;
    return `${n.toLocaleString('en-US', { maximumFractionDigits: 6 })} ${symbol}`;
  };
  switch (e.kind) {
    case 'nativeTransfer': return `Send ${amount(e.amount)} to ${name(e.to)}`;
    case 'erc20Transfer': return `Send ${amount(e.amount, e.token)} to ${name(e.to)}`;
    case 'erc20Approve': return BigInt(e.amount) >= 1n << 128n ? `Let ${name(e.spender)} spend unlimited ${amount('0', e.token).split(' ').slice(1).join(' ')}` : `Let ${name(e.spender)} spend ${amount(e.amount, e.token)}`;
    case 'authority': return `Change control: ${e.action}`;
    case 'delegatecall': return `DELEGATECALL into ${name(e.to)}`;
    case 'call': return `Call ${name(e.to)}${e.selector && e.selector !== '0x' ? ` (${e.selector})` : ''}`;
    default: return e.kind;
  }
}

function txCard(t: any, s: any) {
  const r = t.result;
  const v = r?.verdict;
  let stamp = 'CHECKING';
  let cls = 'muted';
  if (t.status === 'executed') [stamp, cls] = ['EXECUTED', 'muted'];
  else if (t.status === 'dropped') [stamp, cls] = ['REPLACED', 'muted'];
  else if (t.eval_error && !v) [stamp, cls] = ['COULD NOT CHECK', 'warn'];
  else if (s.nonce !== null && t.nonce > s.nonce) [stamp, cls] = ['QUEUED', 'muted'];
  else if (v?.decision === 'sign') [stamp, cls] = [s.enforcing ? 'CO-SIGNED' : 'WOULD CO-SIGN', 'good'];
  else if (v?.decision === 'hold') [stamp, cls] = ['HELD', 'warn'];
  else if (v?.decision === 'refuse' && v.reasons.every((x: any) => x.level !== 'refuse' || x.rule === 'facts')) [stamp, cls] = ['CHECKING', 'warn'];
  else if (v?.decision === 'refuse') [stamp, cls] = [s.enforcing ? 'REFUSED' : 'WOULD REFUSE', 'bad'];

  const effects: any[] = r?.effects ?? [];
  const what = effects.length ? effects.slice(0, 4).map((e) => describe(e, s)).join('; ') + (effects.length > 4 ? `; and ${effects.length - 4} more` : '') : t.status === 'queued' && v ? 'Cancel the transaction at this nonce' : '';
  const queuedBehind = t.status === 'queued' && s.nonce !== null && t.nonce > s.nonce;
  const reasons: any[] = queuedBehind ? [{ level: 'hold', message: `Waiting behind transaction #${s.nonce}. It is checked when it reaches the front.` }] : (v?.reasons ?? []);
  const mark: Record<string, string> = { refuse: '✕', hold: '◷', ok: '✓', warn: '!' };
  const tone: Record<string, string> = { refuse: 'bad', hold: 'warn', ok: 'good', warn: 'warn' };
  const until = v?.decision === 'hold' && v.holdUntil ? new Date(v.holdUntil * 1000) : null;

  return el(
    'div',
    { class: 'tx' },
    el(
      'div',
      { class: 'tx-head' },
      el('span', { class: `stamp ${cls}` }, stamp),
      el('span', { class: 'muted small' }, `#${t.nonce}`),
      el('span', { class: 'spacer' }),
      s.threshold ? el('span', { class: 'muted small' }, `${t.confirmations} of ${s.threshold} owners signed`) : null,
    ),
    what && el('p', { class: 'tx-what' }, what),
    reasons.length
      ? el('ul', {}, ...reasons.map((x) => el('li', { class: tone[x.level] }, el('i', {}, mark[x.level] ?? '·'), el('span', { style: 'color:var(--ink)' }, x.message))))
      : null,
    t.eval_error && el('p', { class: 'err' }, `Last check failed and will be retried: ${t.eval_error}`),
    t.approval_error && el('p', { class: 'err' }, `Posting the approval on-chain failed and will be retried: ${t.approval_error}`),
    el(
      'div',
      { class: 'tx-foot' },
      until && el('span', {}, `Can be signed after ${until.toLocaleString()}`),
      v && v.outflowUsd > 0 ? el('span', {}, `Moves ${usd(v.outflowUsd)} out`) : null,
      t.approval_tx && t.approval_tx !== 'already' ? el('a', { href: `${s.explorer}/tx/${t.approval_tx}`, target: '_blank', rel: 'noopener' }, 'Approval on-chain') : null,
      t.execution_tx ? el('a', { href: `${s.explorer}/tx/${t.execution_tx}`, target: '_blank', rel: 'noopener' }, 'Execution') : null,
      t.status === 'queued'
        ? el('a', { href: `https://app.safe.global/transactions/tx?safe=${SAFE_PREFIX[s.chainId]}:${getAddress(s.address)}&id=multisig_${getAddress(s.address)}_${t.safe_tx_hash}`, target: '_blank', rel: 'noopener' }, 'Open in Safe')
        : null,
      el('span', { class: 'mono' }, short(t.safe_tx_hash)),
    ),
  );
}

function download(name: string, value: unknown) {
  const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' })), download: name });
  document.body.append(a);
  a.click();
  a.remove();
}

function planButton(s: any, kind: string, label: string, extra = '') {
  const err = el('span', { class: 'err' });
  const b = el('button', {}, label);
  b.onclick = async () => {
    err.textContent = '';
    try {
      const p = await api(`/api/safes/${s.id}/plan/${kind}${extra}`);
      download(`cosigner-${kind}-${short(s.address)}.json`, p.transactionBuilder);
      analytics.capture('enforcement_plan_downloaded', { operation: kind, chain: s.chain });
    } catch (e: any) {
      err.textContent = ` ${e.message}`;
    }
  };
  return el('span', {}, b, err);
}

function rulesEditor(s: any) {
  const p: Policy = JSON.parse(JSON.stringify(s.pendingPolicy ?? s.policy));
  const r = p.rules;
  const err = el('p', { class: 'err', role: 'alert' });
  const saved = el('span', { class: 'muted small' });

  const num = (get: () => number, set: (n: number) => void, label: string) => {
    const i = el('input', { class: 'num', type: 'number', min: '0', value: String(get()), 'aria-label': label });
    i.oninput = () => set(Math.max(0, Number(i.value) || 0));
    return i;
  };
  const rule = (on: boolean, toggle: (on: boolean) => void, title: string, help: string, ...vals: Child[]) => {
    const id = `r${Math.random().toString(36).slice(2)}`;
    const box = el('input', { type: 'checkbox', id, checked: on });
    box.onchange = () => toggle(box.checked);
    return el('div', { class: 'rule' }, box, el('label', { for: id }, title, el('small', {}, help)), el('div', { class: 'vals' }, ...vals));
  };

  // Each rule keeps its last values while switched off, so toggling it back does not reset them.
  const keep = {
    newRecipientDelay: r.newRecipientDelay ?? { hours: 24 },
    outflowLimit: r.outflowLimit ?? { usd: 250000, windowHours: 24 },
    authorityDelay: r.authorityDelay ?? { hours: 48 },
    swapReturns: r.swapReturns ?? { minReturnPct: 90 },
  };

  const allowBody = el('tbody');
  const drawAllow = () => {
    allowBody.replaceChildren(
      ...p.allowlist.map((a, i) =>
        el(
          'tr',
          {},
          el('td', {}, a.label),
          el('td', { class: 'mono' }, a.address),
          el('td', {}, a.role === 'recipient' ? 'May be paid' : a.role === 'contract' ? 'May be called' : 'Swap: value must return'),
          el('td', {}, el('button', { class: 'link', onclick: () => { p.allowlist.splice(i, 1); drawAllow(); } }, 'Remove')),
        ),
      ),
    );
  };
  drawAllow();
  const aLabel = el('input', { placeholder: 'Name', maxLength: 64, 'aria-label': 'Name' });
  const aAddr = el('input', { class: 'addr', placeholder: '0x…', 'aria-label': 'Address', spellcheck: false });
  const aRole = el('select', { 'aria-label': 'Role' }, el('option', { value: 'recipient' }, 'May be paid'), el('option', { value: 'contract' }, 'May be called'), el('option', { value: 'swap' }, 'Swap: value must return'));
  const aAdd = el('button', {}, 'Add');
  aAdd.onclick = () => {
    err.textContent = '';
    const address = aAddr.value.trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(address)) return void (err.textContent = 'That is not an address.');
    if (!aLabel.value.trim()) return void (err.textContent = 'Give the address a name.');
    if (p.allowlist.some((x) => x.address === address)) return void (err.textContent = 'That address is already listed.');
    p.allowlist.push({ address: address as any, label: aLabel.value.trim(), role: aRole.value as any });
    aLabel.value = aAddr.value = '';
    drawAllow();
  };

  const save = el('button', { class: 'primary' }, s.enforcing ? 'Save as a pending change' : 'Save rules');
  save.onclick = async () => {
    err.textContent = '';
    saved.textContent = '';
    save.disabled = true;
    try {
      await api(`/api/safes/${s.id}/policy`, { method: 'PUT', body: p });
      analytics.capture('policy_saved', { chain: s.chain, mode: s.enforcing ? 'enforcing' : 'watching' });
      await render();
    } catch (e: any) {
      err.textContent = e.message;
      save.disabled = false;
    }
  };

  return el(
    'section',
    {},
    el('h2', {}, 'Rules'),
    el('p', { class: 'muted small', style: 'margin:0 0 10px' }, s.enforcing ? 'These rules are enforced. A change takes effect after your owners approve it on-chain.' : 'While watching, changes apply straight away.'),
    el(
      'div',
      { class: 'card' },
      rule(!!r.newRecipientDelay, (on) => (r.newRecipientDelay = on ? keep.newRecipientDelay : null), 'New recipients wait', 'Payments, approvals and calls to addresses this Safe has never dealt with.',
        num(() => keep.newRecipientDelay.hours, (n) => (keep.newRecipientDelay.hours = n), 'Hours'), 'hours'),
      rule(!!r.outflowLimit, (on) => (r.outflowLimit = on ? keep.outflowLimit : null), 'Outflow limit', 'Counts everything that leaves the Safe, including batches and approvals to unlisted spenders.',
        '$', num(() => keep.outflowLimit.usd, (n) => (keep.outflowLimit.usd = n), 'Dollars'), 'per', num(() => keep.outflowLimit.windowHours, (n) => (keep.outflowLimit.windowHours = n), 'Hours'), 'hours'),
      rule(r.blockUnknownDelegatecall, (on) => (r.blockUnknownDelegatecall = on), 'Refuse DELEGATECALL to unknown contracts', 'The pattern behind the February 2025 Bybit theft. Safe’s own batching contract is always allowed and its contents are checked.'),
      rule(!!r.authorityDelay, (on) => (r.authorityDelay = on ? keep.authorityDelay : null), 'Delay changes of control', 'Owners, threshold, modules, the guard and the co-signer itself.',
        num(() => keep.authorityDelay.hours, (n) => (keep.authorityDelay.hours = n), 'Hours'), 'hours'),
      rule(!!r.swapReturns, (on) => (r.swapReturns = on ? keep.swapReturns : null), 'Swap proceeds must come back', 'For contracts you list as swaps: checked against the simulated balance changes.',
        'at least', num(() => keep.swapReturns.minReturnPct, (n) => (keep.swapReturns.minReturnPct = n), 'Percent'), '%'),
    ),
    el('h3', { style: 'margin-top:22px' }, 'Known addresses'),
    p.allowlist.length ? el('div', { class: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Name'), el('th', {}, 'Address'), el('th', {}, 'Allowed to'), el('th', {}))), allowBody)) : el('div', {}, el('table', {}, allowBody), el('p', { class: 'muted small', style: 'margin:0 0 8px' }, 'None listed. Addresses the Safe has paid before count as known automatically.')),
    el('div', { class: 'row', style: 'margin-top:10px' }, aLabel, aAddr, aRole, aAdd),
    el('p', { class: 'muted small', style: 'margin:14px 0 8px' }, `Amounts are priced for ${[p.native.symbol, ...p.tokens.map((t) => t.symbol)].join(', ')}. A transfer of any other token is refused while a limit is on.`),
    el('div', { class: 'row', style: 'margin-top:14px' }, save, saved),
    err,
  );
}

function enforcement(s: any) {
  const g = s.guardState;
  const bound = g && g.cosigner === s.cosigner;
  const installed = g && s.guard && g.installed.toLowerCase() === s.guard.toLowerCase();
  const children: Child[] = [el('h2', {}, 'Enforcement')];

  if (!s.guard) {
    children.push(el('p', { class: 'muted' }, `The guard contract is not deployed on ${s.chain} yet, so this Safe can only be watched for now.`));
  } else if (s.enforcing) {
    const exiting = g.disableAt !== 0;
    children.push(
      el('p', {}, exiting ? `Your owners started an exit. The guard stops enforcing on ${new Date(g.disableAt * 1000).toLocaleString()}.` : `Every transaction from this Safe needs the co-signer’s approval. Exit delay: ${Math.round(g.exitDelay / 86400)} day${Math.round(g.exitDelay / 86400) === 1 ? '' : 's'}.`),
      s.pendingPolicyHash && el('div', { class: 'note' }, 'A rule change is waiting. Propose it in Safe; the co-signer treats it as a change of control, so your delay applies. ', planButton(s, 'policy', 'Download the transaction'), ' ', el('button', { class: 'link', onclick: async () => { await api(`/api/safes/${s.id}/pending-policy`, { method: 'DELETE' }); await render(); } }, 'Discard the change')),
      el('div', { class: 'row', style: 'margin-top:10px' }, exiting ? planButton(s, 'cancel-exit', 'Cancel the exit') : planButton(s, 'exit', 'Start leaving')),
      el('p', { class: 'muted small' }, 'Each button downloads a file for Safe’s Transaction Builder app. Starting an exit never needs the co-signer.'),
    );
  } else if (bound && installed) {
    children.push(el('p', {}, 'The exit delay has passed. The guard no longer blocks anything and can be removed.'), planButton(s, 'remove', 'Download the removal transaction'));
  } else {
    const days = el('select', { 'aria-label': 'Exit delay' }, ...[1, 3, 7, 14, 30].map((d) => el('option', { value: String(d), selected: d === 7 }, `${d} days`)));
    const btn = el('button', { class: 'primary' }, 'Download the transaction');
    const err = el('span', { class: 'err' });
    btn.onclick = async () => {
      try {
        const p = await api(`/api/safes/${s.id}/plan/enable?exitDays=${days.value}`);
        download(`cosigner-enable-${short(s.address)}.json`, p.transactionBuilder);
        analytics.capture('enforcement_plan_downloaded', { operation: 'enable', chain: s.chain });
      } catch (e: any) {
        err.textContent = ` ${e.message}`;
      }
    };
    children.push(
      el('p', {}, 'This Safe is being watched. The verdicts above are advice: nothing stops a transaction yet.'),
      el('div', { class: 'note' }, 'The guard contract has not been audited. Do not turn enforcement on for a Safe that holds real funds yet.'),
      s.modules?.length ? el('div', { class: 'note' }, `This Safe has ${s.modules.length} module${s.modules.length > 1 ? 's' : ''} enabled. On Safe versions before 1.5, modules can move funds without passing any guard. Review them first.`) : null,
      el(
        'ol',
        { class: 'steps' },
        el('li', {}, 'Tune the rules below until the verdicts on your real transactions look right.'),
        el('li', {}, 'Choose how long an exit should take if your owners ever leave without the co-signer: ', days),
        el('li', {}, 'Download the transaction, open Transaction Builder in Safe, drag the file in, and have your owners sign it. ', btn, err),
      ),
      el('p', { class: 'muted small' }, 'It registers this Safe’s co-signer and policy with the guard, then installs the guard.'),
    );
  }
  children.push(
    el(
      'div',
      { class: 'facts' },
      el('div', {}, el('b', { class: 'mono' }, short(s.cosigner)), el('span', {}, 'This Safe’s co-signer key')),
      el('div', {}, el('b', { class: 'mono' }, s.guard ? short(s.guard) : '—'), el('span', {}, 'Guard contract')),
      el('div', {}, el('b', { class: 'mono' }, short(s.policyHash)), el('span', {}, 'Policy hash')),
      el('div', {}, el('b', {}, me.runner === 'chipotle' ? 'Lit enclave' : 'Local (dev)'), el('span', {}, 'Where the rules run')),
    ),
  );
  return el('section', {}, ...children);
}

function alerts(s: any) {
  const err = el('p', { class: 'err', role: 'alert' });
  const ok = el('span', { class: 'muted small' });
  const url = el('input', { class: 'addr', placeholder: 'https://hooks.slack.com/services/…', value: s.webhookUrl ?? '', 'aria-label': 'Webhook URL', spellcheck: false });
  const name = el('input', { value: s.label ?? '', placeholder: 'Name', maxLength: 80, 'aria-label': 'Safe name' });
  const save = el('button', {}, 'Save');
  save.onclick = async () => {
    err.textContent = ok.textContent = '';
    try {
      await api(`/api/safes/${s.id}/settings`, { method: 'PUT', body: { label: name.value, webhookUrl: url.value.trim() || null } });
      analytics.capture('settings_saved', { mode: url.value.trim() ? 'alerts_on' : 'alerts_off' });
      ok.textContent = 'Saved.';
    } catch (e: any) {
      err.textContent = e.message;
    }
  };
  const test = el('button', {}, 'Send a test');
  test.onclick = async () => {
    err.textContent = ok.textContent = '';
    try {
      await api(`/api/safes/${s.id}/test-alert`, { method: 'POST', body: {} });
      ok.textContent = 'Sent. Check the channel.';
    } catch (e: any) {
      err.textContent = e.message;
    }
  };
  const remove = el('button', { class: 'link' }, 'Stop watching this Safe');
  remove.onclick = async () => {
    if (!confirm(s.enforcing ? 'The guard is enforcing. If you stop watching, no approvals will be issued and the Safe will be stuck until your owners exit. Stop anyway?' : 'Stop watching this Safe and delete its history here?')) return;
    await api(`/api/safes/${s.id}`, { method: 'DELETE' });
    location.hash = '#/';
  };
  return el(
    'section',
    {},
    el('h2', {}, 'Alerts and name'),
    el('p', { class: 'muted small', style: 'margin:0 0 10px' }, 'Paste a Slack or Discord webhook URL to hear about every held or refused transaction.'),
    el('div', { class: 'row' }, name, url, save, s.webhookUrl ? test : null, ok),
    err,
    el('p', { style: 'margin-top:22px' }, remove),
  );
}

async function safeView(id: string) {
  const s = await api(`/api/safes/${id}`);
  const queue = s.transactions.filter((t: any) => t.status === 'queued').sort((a: any, b: any) => a.nonce - b.nonce);
  const past = s.transactions.filter((t: any) => t.status !== 'queued').slice(0, 10);
  const check = el('button', {}, 'Check now');
  check.onclick = async () => {
    check.disabled = true;
    check.textContent = 'Checking…';
    await api(`/api/safes/${s.id}/check`, { method: 'POST', body: {} }).catch(() => {});
    await render();
  };
  return el(
    'div',
    {},
    el(
      'section',
      {},
      el('div', { class: 'row' }, el('h2', { style: 'margin:0' }, s.label ?? 'Safe'), modePill(s), el('span', { class: 'spacer' }), check),
      el('div', { class: 'mono muted small', style: 'margin-top:4px' }, `${s.chain} · ${s.address}`),
      s.pollError && el('p', { class: 'err' }, `Could not refresh: ${s.pollError}`),
      el(
        'div',
        { class: 'facts' },
        el('div', {}, el('b', {}, s.threshold ? `${s.threshold} of ${s.owners.length}` : `${s.owners.length} owners`), el('span', {}, 'Signatures needed')),
        el('div', {}, el('b', {}, s.version ?? '—'), el('span', {}, 'Safe version')),
        el('div', {}, el('b', {}, String(s.modules.length)), el('span', {}, s.modules.length ? 'Modules, which bypass guards before 1.5' : 'Modules enabled')),
        el('div', {}, el('b', {}, s.nonce === null ? '—' : `#${s.nonce}`), el('span', {}, 'Next transaction')),
      ),
    ),
    el('section', {}, el('h3', {}, 'Queue'), queue.length ? el('div', {}, ...queue.map((t: any) => txCard(t, s))) : el('p', { class: 'empty' }, 'Nothing is waiting to be signed. New proposals show up here within a minute.')),
    past.length ? el('section', {}, el('h3', {}, 'Recent'), el('div', {}, ...past.map((t: any) => txCard(t, s)))) : null,
    enforcement(s),
    rulesEditor(s),
    alerts(s),
  );
}

// ---------------------------------------------------------------- routing

let editing = false;
document.addEventListener('focusin', (e) => (editing = (e.target as HTMLElement)?.matches?.('input,select') ?? false));
document.addEventListener('focusout', () => (editing = false));

async function render(auto = false) {
  // A background refresh must not wipe a form the person is in the middle of.
  if (auto && (editing || document.querySelector('.rule input:not([data-clean])') === document.activeElement)) return;
  window.clearTimeout(timer);
  const wrap = el('div', { class: 'wrap' }, header());
  try {
    if (!me.address && !me.admin) {
      analytics.page('/app/sign-in');
      wrap.append(landing());
    } else {
      const m = location.hash.match(/^#\/safe\/(\d+)$/);
      analytics.page(m ? '/app/safe' : '/app/safes');
      wrap.append(m ? await safeView(m[1]!) : await home());
      if (m) timer = window.setTimeout(() => void refresh(), 20_000);
    }
  } catch (e: any) {
    wrap.append(el('p', { class: 'err' }, e.message), el('p', {}, el('a', { href: '#/' }, 'Back to your Safes')));
  }
  const y = window.scrollY;
  root.replaceChildren(wrap);
  if (auto) window.scrollTo(0, y);
}

let dirty = false;
document.addEventListener('input', (e) => { if ((e.target as HTMLElement).closest?.('section')) dirty = true; });
async function refresh() {
  if (dirty || editing) {
    timer = window.setTimeout(() => void refresh(), 20_000);
    return;
  }
  await render(true);
}

async function boot() {
  me = await api('/api/me');
  if (me.address) analytics.identify(`wallet:${me.address}`);
  dirty = false;
  await render();
}
window.addEventListener('hashchange', () => { dirty = false; void render(); });
void boot();
