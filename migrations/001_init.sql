create table if not exists safes (
  id            bigserial primary key,
  chain_id      integer not null,
  address       text not null,
  label         text,
  policy        jsonb not null,
  policy_hash   text not null,
  cosigner      text not null,
  info          jsonb,
  created_at    timestamptz not null default now(),
  polled_at     timestamptz,
  poll_error    text,
  unique (chain_id, address)
);

create table if not exists transactions (
  id             bigserial primary key,
  safe_id        bigint not null references safes (id) on delete cascade,
  safe_tx_hash   text not null,
  nonce          bigint not null,
  tx             jsonb not null,
  proposed_at    timestamptz,
  confirmations  integer not null default 0,
  -- queued: proposed, not executed. executed: on-chain. dropped: its nonce was used by another.
  status         text not null default 'queued',
  execution_tx   text,
  decision       text,
  result         jsonb,
  first_seen     jsonb,
  policy_hash    text,
  evaluated_at   timestamptz,
  eval_error     text,
  created_at     timestamptz not null default now(),
  unique (safe_id, safe_tx_hash)
);
create index if not exists transactions_safe_nonce on transactions (safe_id, nonce desc);

create table if not exists migrations (name text primary key, applied_at timestamptz not null default now());
