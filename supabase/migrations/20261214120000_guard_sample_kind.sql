-- Existing samples came from agent file submissions. URL hashes must never be
-- distributed to the machines as executable-file hashes.
alter table public.shannon_guard_samples
  add column if not exists kind text not null default 'file' check (kind in ('file', 'url'));
