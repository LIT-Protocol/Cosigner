// The dashboard's building blocks.
import type { ComponentChildren, JSX } from 'preact';
import { useState } from 'preact/hooks';
import { cx, short, type Mode } from './lib.js';

const PATHS = {
  check: 'M4 12.5l5 5L20 6.5',
  x: 'M6 6l12 12M18 6L6 18',
  clock: 'M12 7v5l3 2M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  alert: 'M12 9v4m0 4h.01M10.3 3.9L2.4 17.5A2 2 0 004.1 20.5h15.8a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z',
  copy: 'M9 9h10a1 1 0 011 1v10a1 1 0 01-1 1H9a1 1 0 01-1-1V10a1 1 0 011-1zM5 15H4a1 1 0 01-1-1V4a1 1 0 011-1h10a1 1 0 011 1v1',
  external: 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5',
  shield: 'M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3z',
  eye: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zm10 3a3 3 0 100-6 3 3 0 000 6z',
  download: 'M12 4v11m0 0l-4-4m4 4l4-4M4 19h16',
  refresh: 'M20 11a8 8 0 00-14.9-3M4 4v4h4M4 13a8 8 0 0014.9 3M20 20v-4h-4',
  plus: 'M12 5v14M5 12h14',
  chevron: 'M9 6l6 6-6 6',
  dot: 'M12 12h.01',
  queue: 'M4 6h16M4 12h16M4 18h10',
} as const;
export type IconName = keyof typeof PATHS;

export function Icon({ name, class: c }: { name: IconName; class?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" class={cx('size-4 shrink-0', c)}>
      <path d={PATHS[name]} />
    </svg>
  );
}

type Tone = 'neutral' | 'good' | 'warn' | 'bad' | 'accent';
const TONE: Record<Tone, string> = {
  neutral: 'bg-raised text-muted',
  good: 'bg-good/12 text-good',
  warn: 'bg-warn/14 text-warn',
  bad: 'bg-bad/12 text-bad',
  accent: 'bg-accent/12 text-accent',
};

export function Badge({ tone = 'neutral', icon, children }: { tone?: Tone; icon?: IconName; children: ComponentChildren }) {
  return (
    <span class={cx('inline-flex h-6 items-center gap-1.5 rounded-full px-2.5 text-xs font-medium whitespace-nowrap', TONE[tone])}>
      {icon && <Icon name={icon} class="size-3.5" />}
      {children}
    </span>
  );
}

const MODE: Record<Mode, { tone: Tone; label: string; icon: IconName }> = {
  enforcing: { tone: 'good', label: 'Enforcing', icon: 'shield' },
  exiting: { tone: 'warn', label: 'Exit started', icon: 'clock' },
  exited: { tone: 'warn', label: 'Exited', icon: 'alert' },
  watching: { tone: 'neutral', label: 'Watching', icon: 'eye' },
};
export function ModeBadge({ mode }: { mode: Mode }) {
  const m = MODE[mode];
  return <Badge tone={m.tone} icon={m.icon}>{m.label}</Badge>;
}

type ButtonProps = Omit<JSX.IntrinsicElements['button'], 'size' | 'icon'> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
  size?: 'sm' | 'md';
  icon?: IconName;
  busy?: boolean;
};
const VARIANT = {
  primary: 'bg-accent text-accent-fg hover:brightness-110 shadow-card',
  secondary: 'bg-surface text-fg border border-line-strong hover:bg-raised shadow-card',
  ghost: 'text-muted hover:text-fg hover:bg-raised',
  danger: 'text-bad border border-bad/40 hover:bg-bad/10',
};
export function Button({ variant = 'secondary', size = 'md', icon, busy, children, class: c, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      disabled={disabled || busy}
      class={cx(
        'inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg font-medium whitespace-nowrap transition-colors disabled:pointer-events-none disabled:opacity-50',
        size === 'sm' ? 'h-8 px-3 text-[13px]' : 'h-9 px-3.5 text-sm',
        VARIANT[variant],
        c as string,
      )}
    >
      {icon && <Icon name={icon} class={busy ? 'animate-spin' : ''} />}
      {children}
    </button>
  );
}

export function Card({ children, class: c }: { children: ComponentChildren; class?: string }) {
  return <div class={cx('rounded-xl border border-line bg-surface shadow-card', c)}>{children}</div>;
}

export function CardHeader({ title, hint, action }: { title: string; hint?: ComponentChildren; action?: ComponentChildren }) {
  return (
    <div class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 border-b border-line px-5 py-4">
      <div class="min-w-0">
        <h2 class="text-[15px] font-semibold tracking-tight">{title}</h2>
        {hint && <p class="mt-0.5 text-[13px] text-muted">{hint}</p>}
      </div>
      {action}
    </div>
  );
}

const FIELD =
  'h-9 w-full min-w-0 rounded-lg border border-line-strong bg-surface px-3 text-sm text-fg placeholder:text-faint transition-shadow focus:border-accent focus:outline-none focus:ring-3 focus:ring-accent/20 disabled:opacity-50';

export function Input({ class: c, mono, ...rest }: JSX.IntrinsicElements['input'] & { mono?: boolean }) {
  return <input spellcheck={false} {...rest} class={cx(FIELD, mono && 'font-mono text-[13px]', c as string)} />;
}

export function Select({ class: c, children, ...rest }: JSX.IntrinsicElements['select']) {
  return <select {...rest} class={cx(FIELD, 'select cursor-pointer appearance-none pr-9', c as string)}>{children}</select>;
}

export function Field({ label, children, class: c }: { label: string; children: ComponentChildren; class?: string }) {
  return (
    <label class={cx('flex min-w-0 flex-col gap-1.5', c)}>
      <span class="text-xs font-medium text-muted">{label}</span>
      {children}
    </label>
  );
}

/** A number with its unit attached, e.g. "$ 250000" or "24 hours". */
export function NumberField({ value, onChange, prefix, suffix, label, disabled, wide }: { value: number; onChange: (n: number) => void; prefix?: string; suffix?: string; label: string; disabled?: boolean; wide?: boolean }) {
  return (
    <span class={cx('inline-flex h-9 items-center rounded-lg border border-line-strong bg-surface text-sm transition-shadow focus-within:border-accent focus-within:ring-3 focus-within:ring-accent/20', disabled && 'opacity-50')}>
      {prefix && <span class="pl-3 text-faint">{prefix}</span>}
      <input
        type="number"
        min="0"
        aria-label={label}
        disabled={disabled}
        value={String(value)}
        onInput={(e) => onChange(Math.max(0, Number(e.currentTarget.value) || 0))}
        class={cx('h-full bg-transparent px-2 text-right font-mono text-[13px] tabular-nums focus:outline-none', wide ? 'w-24' : 'w-14')}
      />
      {suffix && <span class="pr-3 text-faint">{suffix}</span>}
    </span>
  );
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (on: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      class={cx('relative h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors', checked ? 'bg-accent' : 'bg-line-strong')}
    >
      <span class={cx('absolute top-0.5 left-0.5 size-4 rounded-full bg-white shadow transition-transform', checked && 'translate-x-4')} />
    </button>
  );
}

/** An address or hash, shortened, with a copy button and an optional explorer link. */
export function Address({ value, full, href }: { value: string; full?: boolean; href?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    });
  };
  return (
    <span class="inline-flex min-w-0 items-center gap-1 font-mono text-[13px]">
      <span class={cx('min-w-0', full ? 'break-all' : 'truncate')} title={value}>{full ? value : short(value)}</span>
      <button type="button" onClick={copy} aria-label={copied ? 'Copied' : 'Copy'} class="cursor-pointer rounded p-1 text-faint hover:bg-raised hover:text-fg">
        <Icon name={copied ? 'check' : 'copy'} class={cx('size-3.5', copied && 'text-good')} />
      </button>
      {href && (
        <a href={href} target="_blank" rel="noopener" aria-label="Open in the block explorer" class="rounded p-1 text-faint hover:bg-raised hover:text-fg">
          <Icon name="external" class="size-3.5" />
        </a>
      )}
    </span>
  );
}

export function Callout({ tone = 'warn', children }: { tone?: 'warn' | 'bad' | 'neutral'; children: ComponentChildren }) {
  const style = tone === 'warn' ? 'border-warn/30 bg-warn/8' : tone === 'bad' ? 'border-bad/30 bg-bad/8' : 'border-line bg-raised';
  const ink = tone === 'warn' ? 'text-warn' : tone === 'bad' ? 'text-bad' : 'text-muted';
  return (
    <div class={cx('flex gap-3 rounded-lg border px-3.5 py-3 text-[13.5px]', style)}>
      <Icon name="alert" class={cx('mt-0.5', ink)} />
      <div class="min-w-0">{children}</div>
    </div>
  );
}

export function ErrorText({ children }: { children: ComponentChildren }) {
  return children ? <p role="alert" class="text-[13px] text-bad">{children}</p> : null;
}

export function Empty({ icon, title, children }: { icon: IconName; title: string; children?: ComponentChildren }) {
  return (
    <div class="flex flex-col items-center gap-2 px-6 py-12 text-center">
      <span class="grid size-10 place-items-center rounded-full bg-raised text-muted"><Icon name={icon} class="size-5" /></span>
      <p class="font-medium">{title}</p>
      {children && <p class="max-w-sm text-[13px] text-muted">{children}</p>}
    </div>
  );
}

export function Spinner() {
  return <div class="grid place-items-center py-24 text-faint"><Icon name="refresh" class="size-5 animate-spin" /></div>;
}

/** A label over a value, for the rail of facts. */
export function Fact({ label, children }: { label: string; children: ComponentChildren }) {
  return (
    <div class="flex items-center justify-between gap-3 py-2">
      <dt class="text-[13px] text-muted">{label}</dt>
      <dd class="min-w-0 text-right text-[13px] font-medium">{children}</dd>
    </div>
  );
}
