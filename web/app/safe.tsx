// One Safe: its queue, rules, enforcement and settings.
import type { ComponentChildren } from 'preact';
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { encodeFunctionData, formatUnits, getAddress, parseAbi } from 'viem';
import type { Policy } from '../../src/policy/types.js';
import { analytics, api, cx, download, modeOf, SAFE_PREFIX, short, usd, type Me } from './lib.js';
import { Address, Badge, Button, Callout, Card, CardHeader, Empty, ErrorText, Fact, Field, Icon, Input, ModeBadge, NumberField, Select, Spinner, Switch, type IconName } from './ui.js';

const TABS = [
  ['activity', 'Activity'],
  ['rules', 'Rules'],
  ['enforcement', 'Enforcement'],
  ['settings', 'Settings'],
] as const;
type Tab = (typeof TABS)[number][0];

export function SafePage({ id, tab, me }: { id: string; tab: string; me: Me }) {
  const [s, setS] = useState<any>(null);
  const [error, setError] = useState('');
  const [checking, setChecking] = useState(false);
  const live = tab === 'enforcement';
  const request = useRef(0);
  const load = useCallback(async () => {
    const seq = ++request.current;
    try {
      const next = await api(`/api/safes/${id}${live ? '?live=1' : ''}`);
      if (seq !== request.current) return;
      setS(next);
      setError('');
    } catch (e: any) {
      if (seq === request.current) setError(e.message);
    }
  }, [id, live]);
  useEffect(() => {
    setS((cur: any) => (cur && String(cur.id) === String(id) ? cur : null));
    void load();
    const refresh = () => { if (!document.hidden) void load(); };
    const t = setInterval(refresh, 20_000);
    if (live) {
      window.addEventListener('focus', refresh);
      document.addEventListener('visibilitychange', refresh);
    }
    return () => {
      request.current++;
      clearInterval(t);
      window.removeEventListener('focus', refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [load, live]);

  if (!s) return error ? <Card class="p-6"><ErrorText>{error}</ErrorText><p class="mt-3"><a class="text-accent underline" href="#/">Back to your Safes</a></p></Card> : <Spinner />;

  const active: Tab = TABS.some(([k]) => k === tab) ? (tab as Tab) : 'activity';
  const queued = s.transactions.filter((t: any) => t.status === 'queued').length;
  const check = async () => {
    setChecking(true);
    try {
      if (!live) await api(`/api/safes/${s.id}/check`, { method: 'POST', body: {} });
      await load();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setChecking(false);
    }
  };

  return (
    <div class="flex flex-col gap-6">
      <div>
        <a href="#/" class="inline-flex items-center gap-1 text-[13px] text-muted hover:text-fg"><Icon name="chevron" class="size-3.5 rotate-180" />Your Safes</a>
        <div class="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
          <h1 class="text-2xl font-semibold tracking-tight">{s.label ?? 'Safe'}</h1>
          <ModeBadge mode={modeOf(s)} />
          <span class="grow" />
          <Button icon="refresh" busy={checking} onClick={check}>{checking ? 'Checking' : 'Check now'}</Button>
        </div>
        <div class="mt-1.5 flex flex-wrap items-center gap-x-2 text-muted">
          <Badge>{s.chain}</Badge>
          <Address value={s.address} full href={`${s.explorer}/address/${s.address}`} />
        </div>
        {s.pollStale && !s.pollError && <Callout tone="bad">The worker is behind. Queued proposals and verdicts may be out of date.</Callout>}
        {(error || s.pollError) && <div class="mt-3"><Callout tone="bad">Could not refresh: {error || s.pollError}</Callout></div>}
      </div>

      <nav class="-mb-2 flex gap-1 overflow-x-auto border-b border-line" aria-label="Sections">
        {TABS.map(([key, label]) => (
          <a
            key={key}
            href={`#/safe/${s.id}/${key}`}
            aria-current={active === key ? 'page' : undefined}
            class={cx('-mb-px inline-flex items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium whitespace-nowrap transition-colors', active === key ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg')}
          >
            {label}
            {key === 'activity' && queued > 0 && <span class="rounded-full bg-accent/12 px-1.5 text-xs text-accent tabular-nums">{queued}</span>}
            {key === 'rules' && s.pendingPolicyHash && <span class="size-1.5 rounded-full bg-warn" title="A change is waiting" />}
          </a>
        ))}
      </nav>

      <div class="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div class="flex min-w-0 flex-col gap-6">
          {active === 'activity' && <Activity s={s} reload={load} />}
          {active === 'rules' && <Rules key={`${s.id}:${s.policyHash}:${s.pendingPolicyHash ?? ''}`} s={s} reload={load} />}
          {active === 'enforcement' && <Enforcement key={`${s.id}:${modeOf(s)}:${s.guardState?.disableAt}`} s={s} reload={load} check={check} checking={checking} checkError={error} />}
          {active === 'settings' && <Settings s={s} reload={load} />}
        </div>
        <Rail s={s} me={me} />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- the rail

function Rail({ s, me }: { s: any; me: Me }) {
  return (
    <aside class="flex flex-col gap-4">
      <Card class="px-5 py-3">
        <h3 class="pt-1 pb-1 text-xs font-semibold tracking-wider text-faint uppercase">Safe</h3>
        <dl class="divide-y divide-line">
          <Fact label="Signatures needed">{s.threshold ? `${s.threshold} of ${s.owners.length}` : `${s.owners.length} owners`}</Fact>
          <Fact label="Version">{s.version ?? '—'}</Fact>
          <Fact label="Modules">{s.modules.length ? <span class="text-warn">{s.modules.length} enabled</span> : 'None'}</Fact>
          <Fact label="Next transaction">{s.nonce === null ? '—' : `#${s.nonce}`}</Fact>
        </dl>
        {s.modules.length > 0 && <p class="pb-2 text-xs text-muted">Enabled modules can move funds without passing Cosigner’s transaction guard.</p>}
      </Card>
      <Card class="px-5 py-3">
        <h3 class="pt-1 pb-1 text-xs font-semibold tracking-wider text-faint uppercase">Co-signer</h3>
        <dl class="divide-y divide-line">
          <Fact label="This Safe’s key"><Address value={s.cosigner} /></Fact>
          <Fact label="Guard contract">{s.guard ? <Address value={s.guard} href={`${s.explorer}/address/${s.guard}`} /> : '—'}</Fact>
          <Fact label="Policy hash"><Address value={s.policyHash} /></Fact>
          <Fact label="Rules run in">{me.runner === 'chipotle' ? 'Lit enclave' : 'Local (dev)'}</Fact>
        </dl>
      </Card>
    </aside>
  );
}

// ---------------------------------------------------------------- activity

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
    const [whole, fraction] = formatUnits(BigInt(raw), decimals).split('.');
    return `${BigInt(whole!).toLocaleString('en-US')}${fraction ? '.' + fraction : ''} ${symbol}`;
  };
  switch (e.kind) {
    case 'nativeTransfer': return `Send ${amount(e.amount)} to ${name(e.to)}`;
    case 'erc20Transfer': return `Send ${amount(e.amount, e.token)} to ${name(e.to)}`;
    case 'erc20Approve': return BigInt(e.amount) >= 1n << 128n ? `Let ${name(e.spender)} spend unlimited ${amount('0', e.token).split(' ').slice(1).join(' ')}` : `Let ${name(e.spender)} spend ${amount(e.amount, e.token)}`;
    case 'authority': return `Change control: ${e.action}`;
    case 'delegatecall': return `DELEGATECALL into ${name(e.to)}`;
    case 'undecodable': return 'A batch that could not be read';
    case 'call': return `Call ${name(e.to)}${e.selector && e.selector !== '0x' ? ` (${e.selector})` : ''}`;
    default: return e.kind;
  }
}

type Tone = 'neutral' | 'good' | 'warn' | 'bad';
function verdictOf(t: any, s: any): { label: string; tone: Tone; icon: IconName } {
  const v = t.result?.verdict;
  if (t.status === 'executed') return { label: 'Executed', tone: 'neutral', icon: 'check' };
  if (t.status === 'dropped') return { label: 'Replaced', tone: 'neutral', icon: 'x' };
  if (t.eval_error && !v) return { label: 'Could not check', tone: 'warn', icon: 'alert' };
  if (s.nonce !== null && t.nonce > s.nonce) return { label: 'Queued', tone: 'neutral', icon: 'queue' };
  if (v?.decision === 'sign') {
    if (s.enforcing) {
      if (t.approval_error) return { label: 'Approval failed', tone: 'bad', icon: 'alert' };
      if (t.result?.approval?.validUntil * 1000 <= Date.now()) return { label: 'Approval expired', tone: 'warn', icon: 'clock' };
      if (!t.approval_tx) return { label: t.result?.approval?.signature ? 'Posting approval' : 'Checking', tone: 'neutral', icon: 'refresh' };
    }
    return { label: s.enforcing ? 'Co-signed' : 'Would co-sign', tone: 'good', icon: 'check' };
  }
  if (v?.decision === 'hold') return { label: 'Held', tone: 'warn', icon: 'clock' };
  // The transaction service lags the chain for a few seconds; a refusal for that reason alone is not a verdict.
  if (v?.decision === 'refuse' && v.reasons.every((x: any) => x.level !== 'refuse' || x.rule === 'facts')) return { label: 'Checking', tone: 'neutral', icon: 'refresh' };
  if (v?.decision === 'refuse') return { label: s.enforcing ? 'Refused' : 'Would refuse', tone: 'bad', icon: 'x' };
  return { label: 'Checking', tone: 'neutral', icon: 'refresh' };
}

const REASON: Record<string, { icon: IconName; ink: string }> = {
  refuse: { icon: 'x', ink: 'text-bad' },
  hold: { icon: 'clock', ink: 'text-warn' },
  ok: { icon: 'check', ink: 'text-good' },
  warn: { icon: 'alert', ink: 'text-warn' },
};
const STRIPE: Record<Tone, string> = { neutral: 'bg-line-strong', good: 'bg-good', warn: 'bg-warn', bad: 'bg-bad' };

const RELAY_LEGACY_GUARD = '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84';
const RELAY_APPROVE_ABI = parseAbi([
  'function approve(address safe, bytes32 safeTxHash, uint64 validUntil, bytes signature)',
]);
const RELAY_LEGACY_APPROVE_ABI = parseAbi([
  'function approve(address safe, bytes32 safeTxHash, bytes signature)',
]);

function TxRow({ t, s, reload }: { t: any; s: any; reload: () => Promise<void> }) {
  const [relaying, setRelaying] = useState(false);
  const [relayNote, setRelayNote] = useState('');
  const [relayErr, setRelayErr] = useState('');
  const v = t.result?.verdict;
  const verdict = verdictOf(t, s);
  const effects: any[] = t.result?.effects ?? [];
  const what = effects.length
    ? effects.slice(0, 4).map((e) => describe(e, s)).join('; ') + (effects.length > 4 ? `; and ${effects.length - 4} more` : '')
    : t.status === 'queued' && v ? 'Cancel the transaction at this nonce' : 'Transaction';
  const behind = t.status === 'queued' && s.nonce !== null && t.nonce > s.nonce;
  const reasons: any[] = behind ? [{ level: 'hold', message: `Waiting behind transaction #${s.nonce}. It is checked when it reaches the front.` }] : (v?.reasons ?? []);
  const until = v?.decision === 'hold' && v.holdUntil ? new Date(v.holdUntil * 1000) : null;
  const link = 'inline-flex items-center gap-1 text-muted underline decoration-line-strong underline-offset-2 hover:text-fg';

  const approval = t.result?.approval;
  const approvalFresh = !!approval?.signature && (!approval.validUntil || approval.validUntil * 1000 > Date.now());
  const canSelfRelay =
    s.enforcing &&
    s.guard &&
    t.status === 'queued' &&
    !behind &&
    v?.decision === 'sign' &&
    !t.approval_tx &&
    approvalFresh &&
    (!!t.approval_error || verdict.label === 'Posting approval');

  const selfRelay = async () => {
    setRelayErr('');
    setRelayNote('');
    const eth = (window as any).ethereum;
    if (!eth) return setRelayErr('No browser wallet found.');
    setRelaying(true);
    try {
      const [from] = await eth.request({ method: 'eth_requestAccounts' });
      const wantChain = `0x${Number(s.chainId).toString(16)}`;
      const curChain = await eth.request({ method: 'eth_chainId' });
      if (String(curChain).toLowerCase() !== wantChain.toLowerCase()) {
        await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: wantChain }] });
      }
      const data =
        s.guard.toLowerCase() === RELAY_LEGACY_GUARD
          ? encodeFunctionData({ abi: RELAY_LEGACY_APPROVE_ABI, functionName: 'approve', args: [s.address, t.safe_tx_hash, approval.signature] })
          : encodeFunctionData({
              abi: RELAY_APPROVE_ABI,
              functionName: 'approve',
              args: [s.address, t.safe_tx_hash, BigInt(approval.validUntil), approval.signature],
            });
      const txHash = await eth.request({ method: 'eth_sendTransaction', params: [{ from, to: s.guard, data }] });
      setRelayNote(`Approval submitted (${short(txHash)}). Click Check now once confirmed.`);
      void reload();
    } catch (e: any) {
      setRelayErr(e?.code === 4001 ? 'Transaction cancelled in wallet.' : (e?.message ?? 'Could not submit approval.'));
    }
    setRelaying(false);
  };

  return (
    <li class="relative flex flex-col gap-3 py-4 pr-5 pl-6">
      <span class={cx('absolute top-4 bottom-4 left-0 w-[3px] rounded-r', STRIPE[verdict.tone])} />
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <Badge tone={verdict.tone} icon={verdict.icon}>{verdict.label}</Badge>
        <span class="font-mono text-xs text-faint">#{t.nonce}</span>
        <span class="grow" />
        {s.threshold ? <span class="text-xs text-muted tabular-nums">{t.confirmations} of {s.threshold} owners signed</span> : null}
      </div>
      <p class="font-medium [overflow-wrap:anywhere]">{what}</p>
      {reasons.length > 0 && (
        <ul class="flex flex-col gap-1.5 text-[13.5px]">
          {reasons.map((x) => (
            <li class="flex gap-2">
              <Icon name={REASON[x.level]?.icon ?? 'dot'} class={cx('mt-[3px] size-3.5', REASON[x.level]?.ink ?? 'text-faint')} />
              <span class="min-w-0 text-muted">{x.message}</span>
            </li>
          ))}
        </ul>
      )}
      {t.alert_failed && s.webhookUrl && (
        <ErrorText>Alert delivery failed. We’ll retry automatically. <a class="underline" href={`#/safe/${s.id}/settings`}>Check your webhook</a></ErrorText>
      )}
      {t.eval_error && <ErrorText>Last check failed and will be retried: {t.eval_error}</ErrorText>}
      {t.approval_error && <ErrorText>Posting the approval on-chain failed and will be retried: {t.approval_error}</ErrorText>}
      {canSelfRelay && (
        <div class="flex flex-wrap items-center gap-3">
          <Button size="sm" variant="secondary" busy={relaying} onClick={selfRelay}>
            {relaying ? 'Submitting' : 'Post approval with my wallet'}
          </Button>
          <span class="text-xs text-muted">Anyone can post the co-signer’s signed approval directly on-chain.</span>
        </div>
      )}
      {relayNote && <p class="text-xs text-good">{relayNote}</p>}
      {relayErr && <ErrorText>{relayErr}</ErrorText>}
      <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        {until && <span>Next eligible for review after {until.toLocaleString()}</span>}
        {verdict.label === 'Co-signed' && t.result?.approval?.validUntil ? <span>Approved until {new Date(t.result.approval.validUntil * 1000).toLocaleString()}</span> : null}
        {v && v.outflowUsd > 0 ? <span>Moves {usd(v.outflowUsd)} out</span> : null}
        {t.approval_tx && t.approval_tx !== 'already' ? <a class={link} href={`${s.explorer}/tx/${t.approval_tx}`} target="_blank" rel="noopener">Approval<Icon name="external" class="size-3" /></a> : null}
        {t.execution_tx ? <a class={link} href={`${s.explorer}/tx/${t.execution_tx}`} target="_blank" rel="noopener">Execution<Icon name="external" class="size-3" /></a> : null}
        {t.status === 'queued' ? (
          <a class={link} href={`https://app.safe.global/transactions/tx?safe=${SAFE_PREFIX[s.chainId]}:${getAddress(s.address)}&id=multisig_${getAddress(s.address)}_${t.safe_tx_hash}`} target="_blank" rel="noopener">Open in Safe<Icon name="external" class="size-3" /></a>
        ) : null}
        <span class="font-mono text-faint">{short(t.safe_tx_hash)}</span>
      </div>
    </li>
  );
}

function Activity({ s, reload }: { s: any; reload: () => Promise<void> }) {
  const queue = s.transactions.filter((t: any) => t.status === 'queued').sort((a: any, b: any) => a.nonce - b.nonce);
  const past = s.transactions.filter((t: any) => t.status !== 'queued').slice(0, 10);
  return (
    <>
      <Card>
        <CardHeader title="Queue" hint={s.enforcing ? 'For payments, Safe counts owner signatures separately from the guard’s approval.' : 'Transactions waiting for signatures, and what the co-signer would do with each.'} />
        {s.enforcing && (
          <div class="px-5 py-3 text-sm">
            <strong>Choose “Execute later” in Safe</strong> after signing a payment, even if Safe says “fully signed”.
            Gas estimation can fail while the guard is waiting. Leave the gas limit alone.
            Click “Check now” here. Once the transaction shows “Co-signed” and enough owners have signed,
            use “Open in Safe” and review the estimate again before executing.
          </div>
        )}
        {queue.length ? (
          <ul class="divide-y divide-line">{queue.map((t: any) => <TxRow key={t.safe_tx_hash} t={t} s={s} reload={reload} />)}</ul>
        ) : (
          <Empty icon="queue" title="Nothing is waiting to be signed">Propose a transaction in Safe. It appears after the next check.</Empty>
        )}
      </Card>
      {past.length > 0 && (
        <Card>
          <CardHeader title="Recent" />
          <ul class="divide-y divide-line">{past.map((t: any) => <TxRow key={t.safe_tx_hash} t={t} s={s} reload={reload} />)}</ul>
        </Card>
      )}
    </>
  );
}

// ---------------------------------------------------------------- rules

const ROLE: Record<string, string> = { recipient: 'May be paid', contract: 'May be called', swap: 'Swap: value must return' };

function RuleRow({ on, toggle, title, help, children }: { on: boolean; toggle: (on: boolean) => void; title: string; help: string; children?: ComponentChildren }) {
  return (
    <div class="flex flex-wrap items-center gap-x-4 gap-y-3 px-5 py-4">
      <div class="flex min-w-0 flex-[1_1_280px] items-start gap-3">
        <span class="pt-0.5"><Switch checked={on} onChange={toggle} label={title} /></span>
        <div class="min-w-0">
          <p class={cx('font-medium', !on && 'text-muted')}>{title}</p>
          <p class="text-[13px] text-muted">{help}</p>
        </div>
      </div>
      {children && <div class="flex items-center gap-2 pl-12 text-[13px] text-muted sm:pl-0">{children}</div>}
    </div>
  );
}

function Rules({ s, reload }: { s: any; reload: () => Promise<void> }) {
  const base: Policy = s.enforcing ? (s.pendingPolicy ?? s.policy) : s.policy;
  const [p, setP] = useState<Policy>(() => structuredClone(base));
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [entry, setEntry] = useState({ label: '', address: '', role: 'recipient' });
  // Each rule keeps its last values while switched off, so switching it back on does not reset them.
  const keep = useRef({
    newRecipientDelay: base.rules.newRecipientDelay ?? { hours: 24 },
    outflowLimit: base.rules.outflowLimit ?? { usd: 250000, windowHours: 24 },
    authorityDelay: base.rules.authorityDelay ?? { hours: 48 },
    swapReturns: base.rules.swapReturns ?? { minReturnPct: 90 },
  }).current;
  const r = p.rules;
  const dirty = JSON.stringify(p) !== JSON.stringify(base);
  const edit = (change: (draft: Policy) => void) => setP((old) => { const next = structuredClone(old); change(next); return next; });
  /** Sets one value of a rule, remembering it for when the rule is off. */
  const setValue = <K extends keyof typeof keep>(rule: K, field: keyof (typeof keep)[K], n: number) => {
    (keep[rule] as any)[field] = n;
    edit((d) => { if (d.rules[rule]) (d.rules[rule] as any)[field] = n; });
  };
  const toggle = <K extends keyof typeof keep>(rule: K) => (on: boolean) => edit((d) => { (d.rules[rule] as any) = on ? { ...keep[rule] } : null; });

  const addEntry = () => {
    setError('');
    const address = entry.address.trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(address)) return setError('That is not an address.');
    if (!entry.label.trim()) return setError('Give the address a name.');
    if (p.allowlist.some((x) => x.address === address)) return setError('That address is already listed.');
    edit((d) => void d.allowlist.push({ address: address as any, label: entry.label.trim(), role: entry.role as any }));
    setEntry({ label: '', address: '', role: entry.role });
  };
  const save = async () => {
    setError('');
    setSaving(true);
    try {
      await api(`/api/safes/${s.id}/policy`, { method: 'PUT', body: p });
      analytics.capture('policy_saved', { chain: s.chain, mode: s.enforcing ? 'enforcing' : 'watching' });
      await reload();
    } catch (e: any) {
      setError(e.message);
    }
    setSaving(false);
  };

  return (
    <>
      {s.enforcing && s.pendingPolicyHash && (
        <Callout>A rule change is waiting for your owners. Download its transaction from the <a class="underline" href={`#/safe/${s.id}/enforcement`}>Enforcement</a> tab.</Callout>
      )}
      <Card>
        <CardHeader title="Rules" hint={s.enforcing ? 'These rules are enforced. A change takes effect after your owners approve it on-chain.' : 'While watching, changes apply as soon as you save.'} />
        <div class="divide-y divide-line">
          <RuleRow on={!!r.newRecipientDelay} toggle={toggle('newRecipientDelay')} title="New recipients wait" help="Payments, approvals and calls to addresses this Safe has never dealt with.">
            <NumberField label="Hours" suffix="hours" disabled={!r.newRecipientDelay} value={r.newRecipientDelay?.hours ?? keep.newRecipientDelay.hours} onChange={(n) => setValue('newRecipientDelay', 'hours', n)} />
          </RuleRow>
          <RuleRow on={!!r.outflowLimit} toggle={toggle('outflowLimit')} title="Outflow limit" help="Counts everything that leaves the Safe, including batches and approvals to unlisted spenders.">
            <NumberField label="Dollars" prefix="$" wide disabled={!r.outflowLimit} value={r.outflowLimit?.usd ?? keep.outflowLimit.usd} onChange={(n) => setValue('outflowLimit', 'usd', n)} />
            <span>per</span>
            <NumberField label="Hours" suffix="hours" disabled={!r.outflowLimit} value={r.outflowLimit?.windowHours ?? keep.outflowLimit.windowHours} onChange={(n) => setValue('outflowLimit', 'windowHours', n)} />
          </RuleRow>
          <RuleRow on={r.blockUnknownDelegatecall} toggle={(on) => edit((d) => void (d.rules.blockUnknownDelegatecall = on))} title="Refuse DELEGATECALL to unknown contracts" help="The pattern behind the February 2025 Bybit theft. Safe’s own batching contract is always allowed and its contents are checked." />
          <RuleRow on={!!r.authorityDelay} toggle={toggle('authorityDelay')} title="Delay changes of control" help="Owners, threshold, modules, the guard and the co-signer itself.">
            <NumberField label="Hours" suffix="hours" disabled={!r.authorityDelay} value={r.authorityDelay?.hours ?? keep.authorityDelay.hours} onChange={(n) => setValue('authorityDelay', 'hours', n)} />
          </RuleRow>
          <RuleRow on={!!r.swapReturns} toggle={toggle('swapReturns')} title="Swap proceeds must come back" help="For contracts you list as swaps: checked against the simulated balance changes. The share a swap may lose counts toward the outflow limit.">
            <span>at least</span>
            <NumberField label="Percent" suffix="%" disabled={!r.swapReturns} value={r.swapReturns?.minReturnPct ?? keep.swapReturns.minReturnPct} onChange={(n) => setValue('swapReturns', 'minReturnPct', n)} />
          </RuleRow>
        </div>
      </Card>

      <Card>
        <CardHeader title="Known addresses" hint="Addresses the Safe has paid before count as known automatically. List the others you trust here." />
        {p.allowlist.length > 0 && (
          <div class="overflow-x-auto">
            <table class="w-full text-left text-[13.5px]">
              <thead>
                <tr class="text-xs text-faint">
                  <th class="px-5 py-2.5 font-medium">Name</th>
                  <th class="px-3 py-2.5 font-medium">Address</th>
                  <th class="px-3 py-2.5 font-medium">Allowed to</th>
                  <th class="px-5 py-2.5" />
                </tr>
              </thead>
              <tbody class="divide-y divide-line border-y border-line">
                {p.allowlist.map((a, i) => (
                  <tr key={a.address}>
                    <td class="px-5 py-2.5 font-medium">{a.label}</td>
                    <td class="px-3 py-2.5"><Address value={a.address} href={`${s.explorer}/address/${a.address}`} /></td>
                    <td class="px-3 py-2.5 whitespace-nowrap text-muted">{ROLE[a.role]}</td>
                    <td class="px-5 py-2.5 text-right"><Button size="sm" variant="ghost" onClick={() => edit((d) => void d.allowlist.splice(i, 1))}>Remove</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div class="grid items-end gap-3 px-5 py-4 sm:grid-cols-[1fr_1.6fr_1.2fr_auto]">
          <Field label="Name"><Input id="known-name" maxLength={64} placeholder="Payroll" value={entry.label} onInput={(e) => setEntry({ ...entry, label: e.currentTarget.value })} /></Field>
          <Field label="Address"><Input id="known-address" mono placeholder="0x…" value={entry.address} onInput={(e) => setEntry({ ...entry, address: e.currentTarget.value })} /></Field>
          <Field label="Allowed to">
            <Select id="known-role" value={entry.role} onChange={(e) => setEntry({ ...entry, role: e.currentTarget.value })}>
              {Object.entries(ROLE).map(([k, v]) => <option value={k}>{v}</option>)}
            </Select>
          </Field>
          <Button icon="plus" onClick={addEntry}>Add</Button>
        </div>
      </Card>

      <p class="text-[13px] text-muted">Amounts are priced for {[p.native.symbol, ...p.tokens.map((t) => t.symbol)].join(', ')}. A transfer of any other token is refused while a limit is on.</p>

      {/* Floats over the page while there is something to save. */}
      <div class={cx('flex flex-wrap items-center gap-3 rounded-xl border bg-surface px-4 py-3 shadow-card', dirty ? 'sticky bottom-4 z-10 border-accent/50' : 'border-line')}>
        <div class="min-w-0 grow text-[13px]">
          {error ? <ErrorText>{error}</ErrorText> : <span class="text-muted">{dirty ? 'You have unsaved changes.' : 'Rules are saved.'}</span>}
        </div>
        {dirty && (
          <Button
            variant="ghost"
            onClick={() => {
              keep.newRecipientDelay = structuredClone(base.rules.newRecipientDelay ?? { hours: 24 });
              keep.outflowLimit = structuredClone(base.rules.outflowLimit ?? { usd: 250000, windowHours: 24 });
              keep.authorityDelay = structuredClone(base.rules.authorityDelay ?? { hours: 48 });
              keep.swapReturns = structuredClone(base.rules.swapReturns ?? { minReturnPct: 90 });
              setP(structuredClone(base));
              setError('');
            }}
          >
            Discard
          </Button>
        )}
        <Button variant="primary" disabled={!dirty} busy={saving} onClick={save}>{s.enforcing ? 'Save as a pending change' : 'Save rules'}</Button>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- enforcement

/** Safe's Transaction Builder, opened on this Safe. */
const builderUrl = (s: any) =>
  `https://app.safe.global/apps/open?safe=${SAFE_PREFIX[s.chainId]}:${getAddress(s.address)}&appUrl=${encodeURIComponent('https://apps-portal.safe.global/tx-builder')}`;
const RECOVERY_GUIDE_URL = 'https://github.com/LIT-Protocol/Cosigner/blob/main/EMERGENCY_RECOVERY.md';

function Shot({ file, alt }: { file: string; alt: string }) {
  return <img src={`/guide/${file}.png`} alt={alt} width={1908} height={840} loading="lazy" class="w-full rounded-lg border border-line" />;
}

interface CheckProps {
  check: () => Promise<void>;
  checking: boolean;
  checkError: string;
}

interface GuideStep {
  title: string;
  body: ComponentChildren;
  /** Shows a tick in place of the step's number. */
  complete?: boolean;
}

/**
 * Walks an owner through signing one of our transactions in Safe: download the file, open
 * Transaction Builder, drop the file in, create and send the batch, sign. Every step is on the
 * page at once, so the owner can see where the file goes before downloading it.
 */
function SafeGuide({ s, kind, query = '', title, before, done, check, checking, checkError, onClose }: { s: any; kind: string; query?: string; title: string; before?: GuideStep; done: string; onClose?: () => void } & CheckProps) {
  const [plan, setPlan] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const name = `cosigner-${kind}-${short(s.address)}.json`;
  const fetchPlan = async () => {
    setError('');
    setBusy(true);
    try {
      const p = await api(`/api/safes/${s.id}/plan/${kind}${query}`);
      download(name, p.transactionBuilder);
      setPlan(p);
      analytics.capture('enforcement_plan_downloaded', { operation: kind, chain: s.chain });
    } catch (e: any) {
      setError(e.message);
    }
    setBusy(false);
  };
  // A different exit delay means a different file.
  useEffect(() => setPlan(null), [query]);
  const count: number = plan?.steps.length ?? 1;
  const p = 'text-[13.5px] text-muted';

  const needsApproval = kind === 'policy' || kind === 'cancel-exit';
  const steps: GuideStep[] = [
    {
      title: 'Download the transaction file',
      complete: !!plan,
      body: (
        <>
          <p class={p}>The file describes exactly what your Safe will be asked to do. It holds no keys and does nothing by itself: in the next steps you load it into Safe, where your owners sign it.</p>
          <div class="flex flex-wrap items-center gap-3">
            <Button variant={plan ? 'secondary' : 'primary'} icon="download" busy={busy} onClick={fetchPlan}>{plan ? 'Download again' : 'Download the file'}</Button>
            {plan && <span class="inline-flex items-center gap-1.5 text-[13px] text-good"><Icon name="check" />Saved as <span class="font-mono">{name}</span></span>}
          </div>
          <ErrorText>{error}</ErrorText>
          {kind === 'exit' && (
            <p class="text-[12.5px] text-muted">
              You never need this dashboard to exit. See the{' '}
              <a class="font-medium text-accent hover:underline" href={RECOVERY_GUIDE_URL} target="_blank" rel="noopener">standalone emergency recovery guide</a>{' '}
              for raw calldata and offline CLI instructions.
            </p>
          )}
          {plan?.preflight && (plan.preflight.status === 'unavailable' || plan.preflight.status === 'failed') && (
            <Callout tone={plan.preflight.status === 'failed' ? 'bad' : 'warn'}>
              Pre-flight simulation {plan.preflight.status}: {plan.preflight.reason} The file was still generated; verify the details in Safe before signing.
            </Callout>
          )}
          {plan && (
            <div class="flex flex-col gap-2 rounded-lg bg-raised px-4 py-3 text-[13px]">
              <div class="text-muted">What the file tells your Safe to do, once your owners sign it. You do not do these by hand.</div>
              <ol class="flex flex-col gap-1.5">
                {plan.steps.map((x: any, i: number) => <li class="flex gap-2"><span class="font-mono text-faint">{i + 1}</span><span>{x.what}</span></li>)}
              </ol>
            </div>
          )}
        </>
      ),
    },
    {
      title: 'Open Transaction Builder and drop the file in',
      body: (
        <>
          <p class={p}>Transaction Builder is an app inside Safe. This button opens it on your Safe in a new tab. Connect the wallet you sign with if Safe asks, and accept its notice about third-party apps.</p>
          <a href={builderUrl(s)} target="_blank" rel="noopener" class="inline-flex h-9 items-center gap-2 rounded-lg bg-accent px-3.5 text-sm font-medium text-accent-fg shadow-card hover:brightness-110">Open Transaction Builder<Icon name="external" /></a>
          <p class={p}>Then drag <span class="font-mono">{name}</span> from your downloads onto the dashed box, or click “choose a file”.</p>
          <Shot file="builder-1-drop" alt="Transaction Builder, with the box for dropping a JSON file outlined" />
        </>
      ),
    },
    {
      title: 'Check the batch, then click Create Batch',
      body: (
        <>
          <p class={p}>
            Safe lists {count === 1 ? 'the one transaction' : `the ${count} transactions`} from the file{plan ? ', in the order listed in step 1' : ''}. Calls go to the guard contract ({s.guard ? short(getAddress(s.guard)) : 'the guard'}) or to your own Safe ({short(getAddress(s.address))}), and nowhere else. If you see any other address, stop.
          </p>
          <Shot file="builder-2-create" alt="Transaction Builder showing the uploaded batch, with the Create Batch button outlined" />
        </>
      ),
    },
    {
      title: 'Click Send Batch and sign',
      body: (
        <>
          <p class={p}>Safe shows the transaction one more time. Click Send Batch, then sign with your wallet as you would any Safe transaction.</p>
          <Shot file="builder-3-send" alt="Transaction Builder’s review screen, with the Send Batch button outlined" />
          {s.threshold > 1 && <p class={p}>Your Safe needs {s.threshold} signatures. If more signatures are needed, the other owners can sign in Safe’s queue.</p>}
        </>
      ),
    },
    {
      title: 'Review gas and execute in Safe',
      body: (
        <>
          {needsApproval ? (
            <p class={p}>Safe’s “fully signed” message counts owner signatures. This change also needs co-signer approval. Choose <strong>Execute later</strong> and open <a class="underline" href={`#/safe/${s.id}/activity`}>Activity</a>. Click <strong>Check now</strong> or let Cosigner check in the background. Once you see <strong>Co-signed</strong>, reopen the transaction in Safe.</p>
          ) : (
            <>
              <p class={p}>{kind === 'exit' ? `Starting the exit needs no co-signer approval. Keep this as a single standalone call (do not combine it with other transactions) and leave Safe’s advanced parameters unchanged (safeTxGas = 0, gasPrice = 0). If a held or refused transaction is queued at your Safe’s current nonce (#${s.nonce ?? 0}), edit the nonce in Safe to #${s.nonce ?? 0} so the exit replaces it instead of waiting behind it. The timer starts only when the transaction executes.` : kind === 'remove' ? `The exit delay has passed. Removing the guard needs no co-signer approval. Execute at your Safe’s current nonce (#${s.nonce ?? 0}) promptly — once the delay expires, any previously fully-signed queued transaction (including a queued cancel-exit) becomes executable unless replaced.` : 'The guard takes effect after installation. You can execute this setup without waiting for Cosigner.'}</p>
            </>
          )}
          <p class={p}>Once enough owners have signed, Safe may show a gas screen. Give the estimate a moment to load. If the details and fee look right and there’s no failure warning, click <strong>Execute</strong> and confirm in your wallet if prompted.</p>
          <p class={p}>If Safe still says “Cannot estimate” or warns the transaction will fail, choose <strong>Execute later</strong>. Reopen it from the queue and check the warning before trying again. Don’t override the gas limit.</p>
        </>
      ),
    },
    {
      title: 'Check the result in Cosigner',
      body: (
        <>
          <p class={p}>{done} This page refreshes every 20 seconds. Click Check now to check the chain sooner.</p>
          <div class="flex flex-wrap items-center gap-3">
            <Button icon="refresh" busy={checking} onClick={check}>{checking ? 'Checking' : 'Check now'}</Button>
            <a class="text-[13.5px] font-medium text-accent hover:underline" href={`https://app.safe.global/transactions/queue?safe=${SAFE_PREFIX[s.chainId]}:${getAddress(s.address)}`} target="_blank" rel="noopener">Open the queue in Safe</a>
          </div>
          {checkError ? <ErrorText>{checkError}</ErrorText> : s.checkedAt && <p class={p} role="status">Guard checked at {new Date(s.checkedAt).toLocaleTimeString()}.</p>}
        </>
      ),
    },
  ];
  return (
    <Card>
      <div class="flex items-center justify-between gap-4 border-b border-line px-5 py-4">
        <div>
          <h2 class="text-[15px] font-semibold tracking-tight">{title}</h2>
          <p class="text-[13px] text-muted">{steps.length} steps. You download one file here and do the rest in Safe.</p>
        </div>
        {onClose && <Button variant="ghost" size="sm" onClick={onClose}>Close</Button>}
      </div>
      {before && (
        <div class="flex flex-col items-start gap-3.5 border-b border-line px-5 py-5">
          <h3 class="text-base font-semibold tracking-tight">{before.title}</h3>
          {before.body}
        </div>
      )}
      <ol class="divide-y divide-line">
        {steps.map((x, i) => (
          <li class="flex gap-4 px-5 py-5">
            <span class={cx('grid size-7 shrink-0 place-items-center rounded-full text-[13px] font-semibold tabular-nums', x.complete ? 'bg-good/12 text-good' : 'bg-accent/12 text-accent')}>
              {x.complete ? <Icon name="check" /> : i + 1}
            </span>
            <div class="flex min-w-0 grow flex-col items-start gap-3.5">
              <h3 class="pt-0.5 text-base font-semibold tracking-tight">{x.title}</h3>
              {x.body}
            </div>
          </li>
        ))}
      </ol>
    </Card>
  );
}

/** "7 days", or hours when the delay is under a day. */
const waitText = (seconds: number) => {
  const n = seconds >= 86400 ? Math.round(seconds / 86400) : Math.max(1, Math.round(seconds / 3600));
  return `${n} ${seconds >= 86400 ? 'day' : 'hour'}${n === 1 ? '' : 's'}`;
};

function ExitCountdown({ until }: { until: number }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const seconds = Math.max(0, Math.ceil(until - now / 1000));
  const hours = Math.floor(seconds / 3600);
  return <span class="tabular-nums">{seconds ? `${hours}h ${Math.floor(seconds / 60) % 60}m ${seconds % 60}s remaining` : 'Checking exit status…'}</span>;
}

function UninstallSteps({ at, g }: { at: 1 | 2 | 3; g: any }) {
  const until = g?.disableAt ? new Date(g.disableAt * 1000).toLocaleString() : '';
  const stages = [
    { title: 'Start the exit', body: 'One transaction, signed by your owners in Safe. It never needs the co-signer.' },
    {
      title: at === 2 ? <ExitCountdown until={g.disableAt} /> : at === 1 ? `Wait ${waitText(g?.exitDelay ?? 0)}` : 'Exit delay complete',
      body: at === 2 ? `The guard stops enforcing on ${until}. Until then every transaction still needs the co-signer.` : at === 3 ? 'The delay has passed. The guard no longer blocks anything.' : 'The rules stay enforced during the wait, so nobody can rush the guard off your Safe.',
    },
    { title: 'Remove the guard', body: 'A second transaction takes the guard off your Safe. Come back to this page for it.' },
  ];
  return (
    <ol class="flex w-full flex-col gap-3 rounded-lg bg-raised px-4 py-3.5">
      {stages.map((x, i) => {
        const n = i + 1;
        return (
          <li class="flex gap-3" aria-current={n === at ? 'step' : undefined}>
            <span class={cx('mt-0.5 grid size-5 shrink-0 place-items-center rounded-full text-[11px] font-semibold tabular-nums', n < at ? 'bg-good/12 text-good' : n === at ? 'bg-accent text-accent-fg' : 'bg-line-strong text-muted')}>
              {n < at ? <Icon name="check" class="size-3" /> : n}
            </span>
            <div class={cx(n > at && 'opacity-70')}>
              <div class="text-[13.5px] font-medium">{x.title}</div>
              <div class="text-[13px] text-muted">{x.body}</div>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function Enforcement({ s, reload, check, checking, checkError }: { s: any; reload: () => Promise<void> } & CheckProps) {
  const g = s.guardState;
  const mode = modeOf(s);
  const [days, setDays] = useState('7');
  /** Which transaction the owner is being walked through, if any. */
  const [guide, setGuide] = useState<string | null>(null);
  const [discardError, setDiscardError] = useState('');
  const installed = g && s.guard && g.installed.toLowerCase() === s.guard.toLowerCase();
  const otherCosigner =
    installed &&
    g.cosigner &&
    g.cosigner.toLowerCase() !== '0x0000000000000000000000000000000000000000' &&
    g.cosigner.toLowerCase() !== s.cosigner.toLowerCase() &&
    (g.disableAt === 0 || Date.now() / 1000 < g.disableAt);
  const GUIDES: Record<string, { title: string; done: string; before?: GuideStep }> = {
    exit: {
      title: 'Uninstall the guard',
      done: 'Once it executes, the exit timer starts and this page shows the date the guard steps aside. Come back then to remove it.',
      before: {
        title: 'How uninstalling works',
        body: (
          <>
            <p class="text-[13.5px] text-muted">Taking the guard off your Safe takes two transactions with a wait between them. The co-signer cannot block either one.</p>
            <UninstallSteps at={1} g={g} />
            <p class="text-[13.5px] text-muted">The next steps walk you through the first transaction. You can cancel the exit at any point during the wait.</p>
          </>
        ),
      },
    },
    'cancel-exit': {
      title: 'Cancel the exit',
      done: 'Once it executes, the exit is cancelled and enforcement carries on.',
      before: g?.disableAt
        ? {
            title: `Execute before ${new Date(g.disableAt * 1000).toLocaleString()}`,
            body: (
              <Callout tone="warn">
                Only execute this cancellation before the exit delay ends on{' '}
                <strong>{new Date(g.disableAt * 1000).toLocaleString()}</strong>. On-chain, <code>cancelDisable()</code> still
                succeeds after expiry and would silently re-enable enforcement without co-signer approval. If you decide to finish
                exiting instead, cancel or replace any queued cancel-exit transaction in Safe.
              </Callout>
            ),
          }
        : undefined,
    },
    policy: { title: 'Approve the rule change', done: 'Once it executes, the new rules are the ones enforced.' },
    remove: {
      title: 'Remove the guard',
      done: 'Once it executes, the guard is gone from your Safe and Lit Cosigner goes back to watching only.',
      before: {
        title: 'The last step',
        body: (
          <>
            <p class="text-[13.5px] text-muted">The exit delay has passed, so this transaction needs no co-signer approval. It takes the guard off your Safe.</p>
            <UninstallSteps at={3} g={g} />
          </>
        ),
      },
    },
  };
  const open = (kind: string, label: string, variant: 'primary' | 'secondary' = 'secondary') => <Button variant={variant} onClick={() => setGuide(kind)}>{label}</Button>;
  const active = guide && GUIDES[guide] ? <SafeGuide key={guide} s={s} kind={guide} title={GUIDES[guide]!.title} before={GUIDES[guide]!.before} done={GUIDES[guide]!.done} check={check} checking={checking} checkError={checkError} onClose={() => setGuide(null)} /> : null;

  if (!s.guard) {
    return <Card><Empty icon="shield" title={`Enforcement is not available on ${s.chain} yet`}>The guard contract is not deployed there, so this Safe can only be watched for now.</Empty></Card>;
  }
  if (mode === 'enforcing' || mode === 'exiting') {
    const exitDays = Math.round(g.exitDelay / 86400);
    return (
      <>
        <Card>
          <div class="flex flex-col gap-4 p-5">
            <div class="flex items-start gap-3">
              <span class={cx('grid size-9 shrink-0 place-items-center rounded-full', mode === 'exiting' ? 'bg-warn/14 text-warn' : 'bg-good/12 text-good')}><Icon name={mode === 'exiting' ? 'clock' : 'shield'} class="size-5" /></span>
              <div>
                <h2 class="text-[15px] font-semibold tracking-tight">{mode === 'exiting' ? 'Your owners started an exit' : 'Enforcement is on'}</h2>
                <p class="text-muted">
                  {mode === 'exiting'
                    ? `The guard stops enforcing on ${new Date(g.disableAt * 1000).toLocaleString()}. Until then every transaction still needs the co-signer.`
                    : `Payments from this Safe need the co-signer’s approval. Leaving takes ${exitDays} day${exitDays === 1 ? '' : 's'}.`}
                </p>
              </div>
            </div>
            {(s.signatures === 'open' || s.signatures === 'unknown') && (
              <Callout>This Safe can still sign messages off-chain, such as a token permit. Those never pass the guard, so the co-signer does not see them.</Callout>
            )}
            {mode === 'exiting' && <UninstallSteps at={2} g={g} />}
            <div class="flex flex-wrap items-center gap-3">{mode === 'exiting' ? open('cancel-exit', 'Cancel the exit') : open('exit', 'Uninstall the guard')}</div>
            <p class="text-[13px] text-muted">
              {mode === 'exiting'
                ? 'Nothing to do until then. When the delay has passed, this page shows the transaction that removes the guard.'
                : `Uninstalling never needs the co-signer. It takes two transactions and a ${waitText(g.exitDelay)} wait, and we walk you through both in Safe.`}
            </p>
          </div>
        </Card>
        {s.pendingPolicyHash && (
          <Card>
            <CardHeader title="A rule change is waiting" hint="Your owners approve it in Safe. The co-signer treats it as a change of control, so your delay applies." />
            <div class="flex flex-wrap items-center gap-3 px-5 py-4">
              {open('policy', 'Approve it in Safe', 'primary')}
              <Button
                variant="ghost"
                onClick={async () => {
                  setDiscardError('');
                  try {
                    await api(`/api/safes/${s.id}/pending-policy`, { method: 'DELETE' });
                    await reload();
                  } catch (e: any) {
                    setDiscardError(e.message);
                  }
                }}
              >
                Discard the change
              </Button>
              <ErrorText>{discardError}</ErrorText>
            </div>
          </Card>
        )}
        {active}
      </>
    );
  }
  if ((mode === 'exited' || (installed && (!g?.cosigner || g.cosigner.toLowerCase() === '0x0000000000000000000000000000000000000000'))) && installed) {
    const unconfigured = !g?.cosigner || g.cosigner.toLowerCase() === '0x0000000000000000000000000000000000000000';
    return (
      <>
        <Card>
          <div class="flex flex-col items-start gap-4 p-5">
            <div>
              <h2 class="text-[15px] font-semibold tracking-tight">{unconfigured ? 'The guard is installed but not configured' : 'The exit delay has passed'}</h2>
              <p class="text-muted">
                {unconfigured
                  ? 'Cosigner’s guard is in your Safe’s guard slot without an active co-signer configuration. It is not blocking transactions. Remove it to clear the guard slot before re-enabling or stopping monitoring.'
                  : 'The guard no longer blocks anything. One more transaction takes it off your Safe.'}
              </p>
            </div>
            {!unconfigured && <UninstallSteps at={3} g={g} />}
            {open('remove', 'Remove the guard', 'primary')}
          </div>
        </Card>
        {active}
      </>
    );
  }
  if (otherCosigner) {
    return (
      <>
        <Card>
          <div class="flex flex-col gap-4 p-5">
            <div class="flex items-start gap-3">
              <span class="grid size-9 shrink-0 place-items-center rounded-full bg-warn/14 text-warn"><Icon name={g.disableAt ? 'clock' : 'alert'} class="size-5" /></span>
              <div>
                <h2 class="text-[15px] font-semibold tracking-tight">{g.disableAt ? 'This Safe is exiting another co-signer' : 'Enforcing with a different co-signer key'}</h2>
                <p class="text-muted">
                  {g.disableAt
                    ? `The guard is configured for ${short(g.cosigner)} and stops enforcing on ${new Date(g.disableAt * 1000).toLocaleString()}. Once that passes you can remove or reconfigure it.`
                    : `The guard is already installed on this Safe and requires approvals from ${short(g.cosigner)} instead of this Safe’s current key (${short(s.cosigner)}). Start an exit to leave without that key.`}
                </p>
              </div>
            </div>
            {g.disableAt ? <UninstallSteps at={2} g={g} /> : <div class="flex flex-wrap items-center gap-3">{open('exit', 'Uninstall the guard', 'primary')}</div>}
            <p class="text-[13px] text-muted">
              {g.disableAt
                ? 'Nothing to do until then. When the delay has passed, this page shows the transaction that removes the guard.'
                : `Uninstalling never needs the co-signer. It takes two transactions and a ${waitText(g.exitDelay)} wait, and we walk you through both in Safe.`}
            </p>
          </div>
        </Card>
        {active}
      </>
    );
  }
  if (s.compatibility?.legacyGuardInstalled) {
    const icfg = g?.installedConfig;
    const nowSec = s.blockTimestamp ?? Date.now() / 1000;
    const legacyConfigured = !!icfg?.cosigner && icfg.cosigner.toLowerCase() !== '0x0000000000000000000000000000000000000000';
    const legacyExiting = legacyConfigured && icfg.disableAt > 0 && nowSec < icfg.disableAt;
    const legacyEnforcing = legacyConfigured && (icfg.disableAt === 0 || nowSec < icfg.disableAt);
    return (
      <>
        <Card>
          <div class="flex flex-col gap-4 p-5">
            <div class="flex items-start gap-3">
              <span class="grid size-9 shrink-0 place-items-center rounded-full bg-warn/14 text-warn"><Icon name={legacyExiting ? 'clock' : 'alert'} class="size-5" /></span>
              <div class="flex flex-col gap-2">
                <h2 class="text-[15px] font-semibold tracking-tight">Earlier Cosigner guard installed ({s.compatibility.installedGuardLabel ?? short(s.compatibility.otherGuard)})</h2>
                <p class="text-[13.5px] text-muted">
                  {legacyExiting
                    ? `Exit is in progress and finishes on ${new Date(icfg.disableAt * 1000).toLocaleString()}. Once it passes, remove the old guard before enabling the current one.`
                    : legacyEnforcing
                      ? 'Start the co-signer-free exit on this earlier guard, wait for its exit delay, and remove it before enabling the current guard.'
                      : 'The earlier Cosigner guard is no longer blocking transactions. Remove it now before enabling the current guard or stopping monitoring.'}
                </p>
                <p class="text-[13px] text-muted">
                  Installed guard: <Address value={s.compatibility.otherGuard} full href={`${s.explorer}/address/${s.compatibility.otherGuard}`} />
                </p>
              </div>
            </div>
            {legacyExiting && <UninstallSteps at={2} g={icfg} />}
            {!legacyExiting && (
              <div class="flex flex-wrap items-center gap-3">
                {legacyEnforcing ? open('exit', 'Uninstall earlier guard', 'primary') : open('remove', 'Remove earlier guard', 'primary')}
              </div>
            )}
          </div>
        </Card>
        {active}
      </>
    );
  }
  if (s.compatibility && !s.compatibility.ok) {
    return (
      <Card>
        <div class="flex flex-col gap-4 p-5">
          <div class="flex items-start gap-3">
            <span class="grid size-9 shrink-0 place-items-center rounded-full bg-warn/14 text-warn"><Icon name="alert" class="size-5" /></span>
            <div class="flex flex-col gap-2">
              <h2 class="text-[15px] font-semibold tracking-tight">Enforcement cannot be enabled on this Safe yet</h2>
              {s.compatibility.blockers.map((msg: string) => (
                <p class="text-[13.5px] text-muted">{msg}</p>
              ))}
              {s.compatibility.otherGuard && (
                <p class="text-[13px] text-muted">
                  Installed guard: <Address value={s.compatibility.otherGuard} full href={`${s.explorer}/address/${s.compatibility.otherGuard}`} />
                </p>
              )}
            </div>
          </div>
        </div>
      </Card>
    );
  }
  return (
    <>
      {s.compatibility?.warnings?.map((msg: string) => (
        <Callout key={msg}>{msg}</Callout>
      ))}
      {s.signatures === 'open' && <Callout>While enforcement is on, this Safe cannot sign messages off-chain: CoW Swap orders, gasless permits, Snapshot votes, signing in to apps as the Safe, or signing via EIP-1271 as an owner of another Safe (use on-chain approveHash instead). On-chain transactions are unaffected.</Callout>}
      {s.signatures === 'unknown' && <Callout>This Safe uses a fallback handler we do not recognise, so we cannot stop it signing messages off-chain. A signed token permit would not pass the guard.</Callout>}
      {s.modules?.length > 0 && <Callout>This Safe has {s.modules.length} module{s.modules.length > 1 ? 's' : ''} enabled. Enabled modules can move funds without passing Cosigner’s transaction guard. Review them first.</Callout>}
      <SafeGuide
        s={s}
        kind="enable"
        query={`?exitDays=${days}`}
        title="Turn enforcement on"
        done="Once it executes, this page changes to Enforcing. For future payments, sign and choose “Execute later” in Safe. Check Activity for “Co-signed” before executing."
        check={check} checking={checking} checkError={checkError}
        before={{
          title: 'Before you start',
          body: (
            <>
              <p class="text-[13.5px] text-muted">This Safe is being watched: verdicts are advice and nothing stops a transaction yet. Turning enforcement on takes one transaction, signed by your owners in Safe. It takes about five minutes.</p>
              <p class="text-[13.5px] text-muted"><a class="font-medium text-accent hover:underline" href={`#/safe/${s.id}/rules`}>Check your rules</a> first. Once enforcement is on, changing them needs your owners’ approval.</p>
              <Field label="How long leaving should take">
                <Select id="exit-days" class="w-32" value={days} onChange={(e) => setDays(e.currentTarget.value)}>
                  {[1, 3, 7, 14, 30].map((d) => <option value={String(d)}>{d} day{d === 1 ? '' : 's'}</option>)}
                </Select>
              </Field>
              <p class="text-[13px] text-muted">Your owners can always remove the co-signer without its agreement. This is how long that takes, and it is the time you would have to react if someone else tried it.</p>
            </>
          ),
        }}
      />
    </>
  );
}

// ---------------------------------------------------------------- settings

function Settings({ s, reload }: { s: any; reload: () => Promise<void> }) {
  const [name, setName] = useState<string>(s.label ?? '');
  const [url, setUrl] = useState<string>(s.webhookUrl ?? '');
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const [confirming, setConfirming] = useState(false);
  const run = (work: () => Promise<string>) => async () => {
    setError('');
    setNote('');
    try {
      setNote(await work());
    } catch (e: any) {
      setError(e.message);
    }
  };
  const save = run(async () => {
    await api(`/api/safes/${s.id}/settings`, { method: 'PUT', body: { label: name, webhookUrl: url.trim() || null } });
    analytics.capture('settings_saved', { mode: url.trim() ? 'alerts_on' : 'alerts_off' });
    await reload();
    return 'Saved.';
  });
  const test = run(async () => {
    await api(`/api/safes/${s.id}/test-alert`, { method: 'POST', body: {} });
    return 'Sent. Check the channel.';
  });
  const queuedInstalls: number[] = Array.isArray(s.queuedGuardInstallNonces) ? s.queuedGuardInstallNonces : [];
  const remove = async () => {
    setError('');
    try {
      await api(`/api/safes/${s.id}${queuedInstalls.length ? '?ackQueued=1' : ''}`, { method: 'DELETE' });
      location.hash = '#/';
    } catch (e: any) {
      setError(e.message);
      setConfirming(false);
    }
  };

  const guardStillInstalled =
    !!s.installedCosignerGuard ||
    (!!s.guardState?.installed &&
      ((!!s.guard && s.guardState.installed.toLowerCase() === s.guard.toLowerCase()) ||
        s.guardState.installed.toLowerCase() === RELAY_LEGACY_GUARD));
  const blockDelete = s.enforcing || guardStillInstalled;

  return (
    <>
      <Card>
        <CardHeader title="Name and alerts" hint="Paste a Slack or Discord webhook URL to hear about every held or refused transaction." />
        <div class="flex flex-col gap-4 px-5 py-4">
          <Field label="Name" class="max-w-sm"><Input id="safe-name" maxLength={80} placeholder="Treasury" value={name} onInput={(e) => setName(e.currentTarget.value)} /></Field>
          <Field label="Webhook URL"><Input id="safe-webhook" mono placeholder="https://hooks.slack.com/services/…" value={url} onInput={(e) => setUrl(e.currentTarget.value)} /></Field>
          <div class="flex flex-wrap items-center gap-3">
            <Button variant="primary" onClick={save}>Save</Button>
            {s.webhookUrl && <Button onClick={test}>Send a test alert</Button>}
            {note && <span class="inline-flex items-center gap-1.5 text-[13px] text-good"><Icon name="check" />{note}</span>}
            <ErrorText>{error}</ErrorText>
          </div>
        </div>
      </Card>
      <Card class="border-bad/30">
        <CardHeader title="Stop watching this Safe" hint={blockDelete ? <>A Cosigner guard is still installed on this Safe on-chain. Remove the guard from the Safe (and replace any previously signed cancel-exit transaction in Safe’s queue) before removing this Safe from Lit Cosigner.</> : 'Removes the Safe and its history from Lit Cosigner. Nothing changes on-chain.'} />
        <div class="flex flex-col items-start gap-3 px-5 py-4">
          {!blockDelete && queuedInstalls.length > 0 && (
            <Callout tone="warn">
              A queued Safe transaction (nonce {queuedInstalls.map((n) => `#${n}`).join(', ')}) installs or configures the Cosigner guard. Cancel or replace it in Safe first, or stopping monitoring now could leave your Safe enforcing without Cosigner watching it.
            </Callout>
          )}
          <div class="flex flex-wrap items-center gap-3">
            {blockDelete ? (
              <a href={`#/safe/${s.id}/enforcement`} class="inline-flex h-9 items-center gap-2 rounded-lg border border-line bg-surface px-3.5 text-sm font-medium text-fg hover:bg-raised">Uninstall the guard first</a>
            ) : confirming ? (
              <>
                <Button variant="danger" onClick={remove}>{queuedInstalls.length ? 'Yes, stop watching anyway' : 'Yes, stop watching'}</Button>
                <Button variant="ghost" onClick={() => setConfirming(false)}>Keep it</Button>
              </>
            ) : (
              <Button variant="danger" onClick={() => setConfirming(true)}>Stop watching</Button>
            )}
            <ErrorText>{error}</ErrorText>
          </div>
        </div>
      </Card>
    </>
  );
}
