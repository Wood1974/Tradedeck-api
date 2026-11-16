-- Minimal stand-in for the Supabase pieces the bid contract migrations touch.
-- Test-only; never run on Supabase.
do $$ begin
  if not exists (select from pg_roles where rolname = 'anon') then create role anon nologin; end if;
  if not exists (select from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
end $$;
create schema auth;
create table auth.users (id uuid primary key, email text);
create function auth.uid() returns uuid language sql stable
  as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;

create schema storage;
create table storage.buckets (id text primary key, name text, public boolean,
  file_size_limit bigint, allowed_mime_types text[]);
create table storage.objects (id uuid primary key default gen_random_uuid(),
  bucket_id text references storage.buckets(id), name text, owner uuid default auth.uid(),
  unique (bucket_id, name));
alter table storage.objects enable row level security;
insert into storage.buckets(id, name, public) values ('draw-photos','draw-photos',false);
-- The live policy the first migration removes.
create policy shield_photos_no_client_read on storage.objects for select to authenticated
  using (bucket_id <> 'shield-photos');

create type draw_status as enum ('pending','submitted','approved','released','disputed','refunded');
create table public.profiles (id uuid primary key, full_name text);
create table public.jobs (id uuid primary key default gen_random_uuid(), owner_id uuid, title text);
create table public.draw_schedules (id uuid primary key default gen_random_uuid(), job_id uuid,
  owner_id uuid, contract_value integer, payee_id uuid);
create table public.draws (id uuid primary key default gen_random_uuid(), job_id uuid,
  percentage integer, amount_cents integer, status draw_status default 'pending');

grant usage on schema public, storage, auth to anon, authenticated;
grant select, insert, update on storage.objects to authenticated;
grant select on storage.buckets to authenticated;
grant select on public.profiles, public.jobs to authenticated;
