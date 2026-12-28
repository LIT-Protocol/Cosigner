-- Archive every policy document saved for a Safe, keyed by (chain_id, address, policy_hash).
-- If an owner edits rules while an install or setPolicyHash transaction is waiting in Safe's queue,
-- or removes and re-adds an enforcing Safe, Cosigner can automatically recover the exact policy
-- document registered on-chain instead of locking out the Safe until its exit delay passes.
create table if not exists policy_versions (
  chain_id    integer not null,
  address     text not null,
  policy_hash text not null,
  policy      jsonb not null,
  created_at  timestamptz not null default now(),
  primary key (chain_id, address, policy_hash)
);

insert into policy_versions (chain_id, address, policy_hash, policy)
select chain_id, address, policy_hash, policy from safes
on conflict do nothing;

insert into policy_versions (chain_id, address, policy_hash, policy)
select chain_id, address, pending_policy_hash, pending_policy
from safes
where pending_policy is not null and pending_policy_hash is not null
on conflict do nothing;
