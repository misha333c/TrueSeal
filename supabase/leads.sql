-- Run this once in the Supabase SQL editor to set up the `leads` table
-- used by POST /lead (the "Want this fixed for you?" form on a
-- /report/:domain page).
--
-- RLS is enabled with exactly one policy: anon may INSERT, and nothing
-- else. There is no SELECT/UPDATE/DELETE policy for anon or authenticated,
-- so — even though the server uses the anon key to perform the insert —
-- nobody can read, change, or delete leads through the public API; that
-- only remains possible from the Supabase dashboard / service role key.

create extension if not exists pgcrypto;

create table if not exists public.leads (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  name text not null,
  email text not null,
  store_url text not null,
  message text,
  domain text not null
);

alter table public.leads enable row level security;

-- Table-level grant is a prerequisite for the policy below to matter at
-- all — Postgres checks both. Scoped to insert only; no select/update/
-- delete grant is given to anon (or to authenticated/public), so those
-- stay denied regardless of any future policy changes.
revoke all on public.leads from public;
grant insert on public.leads to anon;

create policy "anon can insert leads"
  on public.leads
  for insert
  to anon
  with check (true);
