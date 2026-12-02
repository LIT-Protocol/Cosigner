-- When a queued transaction's nonce was passed. The Safe Transaction Service can take a while to
-- report an execution, so the outcome is looked up again for a short time after this.
alter table transactions add column if not exists settled_at timestamptz;
