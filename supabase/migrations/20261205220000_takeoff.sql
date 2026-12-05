-- AI takeoff: private upload bucket + ledger of runs.
--
-- takeoff-media  private bucket for the photos / plans a homeowner or invited contractor uploads for a takeoff.
--                Each person can only add, read and delete files under their OWN folder (<auth.uid()>/<job_id>/...).
--                The Flask API reads them with the service role when it runs a takeoff.
-- takeoff_runs   one row per finished takeoff. Service-role only (RLS on, no client grants): the app reads a saved
--                result through GET /takeoff/mine. The partial unique index makes "one takeoff per person per
--                project" true even if two requests race.
-- Rollback: drop table takeoff_runs (and its trigger function); delete the bucket's objects, then the bucket and its three policies.

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('takeoff-media', 'takeoff-media', false, 10485760, array['image/jpeg','image/png','image/webp','application/pdf'])
on conflict (id) do nothing;

create policy takeoff_media_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'takeoff-media' and (storage.foldername(name))[1] = auth.uid()::text);
create policy takeoff_media_select on storage.objects for select to authenticated
  using (bucket_id = 'takeoff-media' and (storage.foldername(name))[1] = auth.uid()::text);
create policy takeoff_media_delete on storage.objects for delete to authenticated
  using (bucket_id = 'takeoff-media' and (storage.foldername(name))[1] = auth.uid()::text);

create table if not exists public.takeoff_runs (
  id           uuid primary key default gen_random_uuid(),
  job_id       uuid not null references public.jobs(id) on delete cascade,
  user_id      uuid not null references public.profiles(id) on delete cascade,
  role         text not null check (role in ('homeowner','contractor')),
  status       text not null default 'done' check (status in ('done','failed')),
  files        text[] not null default '{}',
  description  text,
  measurements jsonb not null default '{}'::jsonb,
  result       jsonb,
  result_sha256 text,
  share_files  boolean not null default false,   -- homeowner chose to let invited contractors see the photos/plans
  model        text,
  created_at   timestamptz not null default now()
);
create unique index if not exists takeoff_one_per_user_project on public.takeoff_runs (job_id, user_id) where status = 'done';
create index if not exists takeoff_runs_day_idx on public.takeoff_runs (created_at) where status = 'done';
alter table public.takeoff_runs enable row level security;
revoke all on public.takeoff_runs from anon, authenticated;

-- Read-only: a takeoff is never edited, by anyone, including the service role. A homeowner may keep a copy but must not be
-- able to change materials or costs and pass it to a contractor as fact. Fingerprint (result_sha256) lets a copy be checked.
create or replace function public.takeoff_runs_readonly() returns trigger language plpgsql as $$
begin raise exception 'AI takeoff runs cannot be edited' using errcode = '42501'; end $$;
drop trigger if exists takeoff_runs_readonly_trg on public.takeoff_runs;
create trigger takeoff_runs_readonly_trg before update on public.takeoff_runs
  for each row execute function public.takeoff_runs_readonly();
