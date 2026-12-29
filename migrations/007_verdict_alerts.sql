-- Persist delivery separately from evaluation so a restart or an unchanged verdict can retry.
alter table transactions add column if not exists alert_due_at timestamptz;
alter table transactions add column if not exists alert_failed boolean not null default false;
create index if not exists transactions_alert_due on transactions (safe_id, alert_due_at)
  where alert_due_at is not null;
