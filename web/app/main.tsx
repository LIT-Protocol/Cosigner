// The dashboard: sign-in, the list of Safes, and one Safe's page. Preact renders text as text, so
// nothing user-supplied is ever parsed as HTML.
import { render } from 'preact';
import { useCallback, useEffect, useState } from 'preact/hooks';
import { getAddress } from 'viem';
import { createSiweMessage } from 'viem/siwe';
import { analytics, api, modeOf, short, type Me } from './lib.js';
import { SafePage } from './safe.js';
import { Address, Badge, Button, Card, CardHeader, Empty, ErrorText, Field, Icon, Input, ModeBadge, Select, Spinner } from './ui.js';

function useHash(): string {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const on = () => setHash(location.hash);
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return hash;
}

function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState('');
  const hash = useHash();
  const boot = useCallback(async () => {
    try {
      const next: Me = await api('/api/me');
      if (next.address) analytics.identify(`wallet:${next.address}`);
      setMe(next);
    } catch (e: any) {
      setError(e.message);
    }
  }, []);
  useEffect(() => void boot(), [boot]);

  const signedIn = !!me && (!!me.address || me.admin);
  const route = hash.match(/^#\/safe\/(\d+)(?:\/([a-z]+))?$/);
  useEffect(() => {
    if (me) analytics.page(!signedIn ? '/app/sign-in' : route ? '/app/safe' : '/app/safes');
  }, [me, signedIn, route?.[1]]);

  const signOut = async () => {
    await api('/api/auth/logout', { method: 'POST', body: {} });
    analytics.reset();
    location.hash = '#/';
    await boot();
  };

  return (
    <div class="min-h-screen">
      <header class="sticky top-0 z-20 border-b border-line bg-bg/85 backdrop-blur">
        <div class="mx-auto flex h-14 max-w-6xl items-center gap-5 px-4 sm:px-6">
          <a href="/" class="flex items-center gap-2 text-[15px] font-semibold tracking-tight">
            <span class="grid size-6 place-items-center rounded-md bg-accent text-accent-fg"><Icon name="shield" class="size-3.5" /></span>
            <span>Lit <span class="text-accent">Cosigner</span></span>
          </a>
          {signedIn && <a href="#/" class="text-[13.5px] font-medium text-muted hover:text-fg">Your Safes</a>}
          <span class="grow" />
          {me?.address && (
            <>
              <span class="hidden items-center gap-2 rounded-full border border-line bg-surface py-1 pr-3 pl-2.5 font-mono text-xs text-muted sm:inline-flex">
                <span class="size-1.5 rounded-full bg-good" />
                {short(me.address)}
              </span>
              <Button size="sm" variant="ghost" onClick={signOut}>Sign out</Button>
            </>
          )}
        </div>
      </header>
      <main class="mx-auto max-w-6xl px-4 pt-8 pb-24 sm:px-6">
        {error ? <Card class="p-6"><ErrorText>{error}</ErrorText></Card> : !me ? <Spinner /> : !signedIn ? <SignIn onDone={boot} /> : route ? <SafePage id={route[1]!} tab={route[2] ?? 'activity'} me={me} /> : <SafeList me={me} />}
      </main>
    </div>
  );
}

// ---------------------------------------------------------------- sign-in

function SignIn({ onDone }: { onDone: () => Promise<void> }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const signIn = async () => {
    setError('');
    const eth = (window as any).ethereum;
    if (!eth) {
      analytics.capture('sign_in_failed', { outcome: 'no_wallet' });
      return setError('No wallet found in this browser. Install MetaMask or Rabby, or open this page in your wallet’s browser.');
    }
    setBusy(true);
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
      await onDone();
      analytics.capture('sign_in_completed');
    } catch (e: any) {
      analytics.capture('sign_in_failed', { outcome: e?.code === 4001 ? 'cancelled' : 'error' });
      setError(e?.code === 4001 ? 'Sign-in was cancelled in the wallet.' : (e?.message ?? 'Sign-in failed.'));
    }
    setBusy(false);
  };
  const points = [
    ['eye', 'Start by watching', 'Connect a Safe and see what the co-signer would do with each transaction. Nothing changes on-chain.'],
    ['shield', 'Then enforce', 'One Safe transaction installs the guard. After that, stolen owner keys are not enough.'],
    ['chevron', 'Leave when you like', 'Owners can start an exit without the co-signer. After the delay you chose, the guard steps aside.'],
  ] as const;
  return (
    <div class="mx-auto flex max-w-3xl flex-col gap-10 pt-6 sm:pt-14">
      <div class="flex flex-col items-start gap-5">
        <h1 class="max-w-[16ch] text-4xl leading-[1.08] font-semibold tracking-tight text-balance sm:text-5xl">The signer that can only say no</h1>
        <p class="max-w-[58ch] text-base text-muted sm:text-lg">
          Lit Cosigner checks every transaction your Safe proposes against rules you set: spend limits, new recipients, ownership changes, hidden DELEGATECALLs. It runs in an enclave, it can only refuse or delay, and your owners can always remove it.
        </p>
        <Button variant="primary" class="h-11 px-5 text-[15px]" busy={busy} onClick={signIn}>Sign in with a Safe owner wallet</Button>
        <ErrorText>{error}</ErrorText>
        <p class="text-[13px] text-faint">Signing in asks for one signature. It does not move funds or approve anything.</p>
      </div>
      <div class="grid gap-4 sm:grid-cols-3">
        {points.map(([icon, title, text]) => (
          <Card key={title} class="p-5">
            <span class="grid size-8 place-items-center rounded-lg bg-accent/12 text-accent"><Icon name={icon} /></span>
            <p class="mt-3 font-medium">{title}</p>
            <p class="mt-1 text-[13.5px] text-muted">{text}</p>
          </Card>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- list of Safes

function SafeList({ me }: { me: Me }) {
  const [safes, setSafes] = useState<any[] | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ chainId: String(me.chains[0]?.id ?? 1), address: '', label: '' });
  useEffect(() => {
    api('/api/safes').then(setSafes, (e) => { setSafes([]); setError(e.message); });
  }, []);
  const add = async (e: Event) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const s = await api('/api/safes', { method: 'POST', body: { chainId: Number(form.chainId), address: form.address.trim(), label: form.label } });
      analytics.capture('safe_added', { chain: s.chain, threshold: s.threshold ?? 0, owners: s.owners.length });
      location.hash = `#/safe/${s.id}`;
    } catch (err: any) {
      setError(err.message);
      setBusy(false);
    }
  };
  if (!safes) return <Spinner />;
  return (
    <div class="flex flex-col gap-6">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Your Safes</h1>
        <p class="mt-1 text-muted">Safes you watch or protect with the co-signer.</p>
      </div>
      <Card>
        {safes.length ? (
          <ul class="divide-y divide-line">
            {safes.map((s) => (
              <li key={s.id}>
                <a href={`#/safe/${s.id}`} class="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-4 transition-colors hover:bg-raised/60">
                  <span class="grid size-9 shrink-0 place-items-center rounded-lg bg-raised text-muted"><Icon name="shield" class="size-4.5" /></span>
                  <span class="min-w-0 flex-[1_1_240px]">
                    <span class="block font-medium">{s.label ?? short(s.address)}</span>
                    <span class="block truncate font-mono text-xs text-muted">{s.address}</span>
                  </span>
                  <Badge>{s.chain}</Badge>
                  {s.queued ? <Badge tone="accent" icon="queue">{s.queued} queued</Badge> : null}
                  <ModeBadge mode={modeOf(s)} />
                  <Icon name="chevron" class="text-faint" />
                </a>
              </li>
            ))}
          </ul>
        ) : (
          <Empty icon="shield" title="No Safes yet">Add a Safe you are an owner of to see what the co-signer makes of its transactions.</Empty>
        )}
      </Card>
      <Card>
        <CardHeader title="Add a Safe" hint="You must be signed in as one of its owners. Adding a Safe changes nothing on-chain." />
        <form onSubmit={add} class="grid items-end gap-3 px-5 py-4 md:grid-cols-[150px_minmax(0,2fr)_minmax(0,1fr)_auto]">
          <Field label="Chain">
            <Select id="add-chain" value={form.chainId} onChange={(e) => setForm({ ...form, chainId: e.currentTarget.value })}>
              {me.chains.map((c) => <option value={String(c.id)}>{c.name}</option>)}
            </Select>
          </Field>
          <Field label="Safe address"><Input id="add-address" mono required placeholder="0x…" value={form.address} onInput={(e) => setForm({ ...form, address: e.currentTarget.value })} /></Field>
          <Field label="Name (optional)"><Input id="add-name" maxLength={80} placeholder="Treasury" value={form.label} onInput={(e) => setForm({ ...form, label: e.currentTarget.value })} /></Field>
          <Button type="submit" variant="primary" icon="plus" busy={busy}>{busy ? 'Checking' : 'Add Safe'}</Button>
        </form>
        {error && <div class="px-5 pb-4"><ErrorText>{error}</ErrorText></div>}
      </Card>
    </div>
  );
}

render(<App />, document.getElementById('app')!);
