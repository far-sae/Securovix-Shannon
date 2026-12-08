-- Guard can now connect IONOS mailboxes over IMAP (provider 'imap'). The provider column only
-- allowed the three providers that existed when the table was created, so saving an IONOS
-- connection would be refused by the database.

alter table public.shannon_guard_connections drop constraint if exists shannon_guard_connections_provider_check;
alter table public.shannon_guard_connections
  add constraint shannon_guard_connections_provider_check
  check (provider in ('microsoft', 'google', 'imap', 'simulation'));
