-- Exposure reports, kept so a repeat visit does not spend the Safe Transaction Service quota again,
-- and so we can see which Safes people look up.
create table if not exists scans (
  id          bigserial primary key,
  chain_id    integer not null,
  address     text not null,
  report      jsonb not null,
  created_at  timestamptz not null default now()
);
create index if not exists scans_safe on scans (chain_id, address, created_at desc);
create index if not exists scans_created on scans (created_at desc);

-- People who asked for access from the pricing page or a report.
create table if not exists leads (
  id          bigserial primary key,
  email       text not null,
  plan        text,
  chain_id    integer,
  safe        text,
  note        text,
  created_at  timestamptz not null default now()
);
