alter table safes add column if not exists owners text[] not null default '{}';
alter table safes add column if not exists created_by text;
alter table safes add column if not exists webhook_url text;
-- A policy saved while the guard is enforcing waits here until the Safe registers its hash on-chain.
alter table safes add column if not exists pending_policy jsonb;
alter table safes add column if not exists pending_policy_hash text;
-- What the chain says about this Safe's guard, as of the last poll.
alter table safes add column if not exists guard_state jsonb;
alter table safes add column if not exists nonce bigint;

alter table transactions add column if not exists approval_tx text;
alter table transactions add column if not exists approval_error text;
alter table transactions add column if not exists notified text;

create table if not exists sessions (
  token_hash  text primary key,
  address     text not null,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null
);
create table if not exists login_nonces (
  nonce       text primary key,
  expires_at  timestamptz not null
);
