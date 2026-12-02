-- The action release and guard address each Safe's co-signer key was derived with.
alter table safes add column if not exists template_sha text;
alter table safes add column if not exists guard text;
