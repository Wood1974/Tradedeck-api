-- Plan takeoff, walkaround drafts, and estimate snapshots.
--
-- Not applied by .github/scripts/apply_migrations.py (that script lists five
-- Shield files only). The owner applies this file. It is idempotent.
--
-- What it changes
--   * Drops public.draw_photo_custody_log if a previous draft created it.
--     That table was a custody chain inside TradeDeck. Shield keeps its own.
--   * Drops draw_photos_coords_require_accuracy if present. Coordinate columns
--     on draw_photos are left in place so existing rows are not rewritten.
--     The API does not write them.
--   * Adds three service-role tables. RLS is on and anon/authenticated have
--     no grants and no policies. The Flask API reads them with the service
--     role. Clients do not query them directly.
--
-- plan_takeoffs       one row per person per job. items is the normalized
--                     takeoff: measured lines and open RFIs (blank qty).
-- walkaround_drafts   one row per offline draft id. Retries update the row.
--                     An older client_updated_at does not overwrite a newer one.
-- estimate_snapshots  one row per client_id. The first body wins. Shield
--                     handoff columns stay null until Capture & Lock, then
--                     shield_share_code, shield_handoff_url, locked_at, and
--                     preview are written once.

drop table if exists public.draw_photo_custody_log;

do $$
begin
  if to_regclass('public.draw_photos') is not null then
    alter table public.draw_photos drop constraint if exists draw_photos_coords_require_accuracy;
  end if;
end $$;

create table if not exists public.plan_takeoffs (
  id         uuid primary key default gen_random_uuid(),
  job_id     uuid not null references public.jobs(id) on delete cascade,
  user_id    uuid not null references public.profiles(id) on delete cascade,
  items      jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (job_id, user_id)
);

create table if not exists public.walkaround_drafts (
  id                 uuid primary key default gen_random_uuid(),
  job_id             uuid not null references public.jobs(id) on delete cascade,
  user_id            uuid not null references public.profiles(id) on delete cascade,
  draft_id           text not null,
  client_updated_at  timestamptz,
  synced_at          timestamptz not null default now(),
  payload            jsonb not null,
  takeoff_items      jsonb not null,
  open_questions     jsonb not null,
  unique (job_id, user_id, draft_id)
);

create table if not exists public.estimate_snapshots (
  id                  uuid primary key default gen_random_uuid(),
  job_id              uuid not null references public.jobs(id) on delete cascade,
  user_id             uuid not null references public.profiles(id) on delete cascade,
  client_id           text not null,
  fingerprint         text not null,
  title               text not null,
  snapshot            jsonb not null,
  shield_share_code   text,
  shield_handoff_url  text,
  locked_at           timestamptz,
  preview             jsonb,
  created_at          timestamptz not null default now(),
  unique (job_id, user_id, client_id)
);

create unique index if not exists estimate_snapshots_share_code_idx
  on public.estimate_snapshots (shield_share_code)
  where shield_share_code is not null;

alter table public.plan_takeoffs enable row level security;
alter table public.walkaround_drafts enable row level security;
alter table public.estimate_snapshots enable row level security;

revoke all on public.plan_takeoffs from anon, authenticated;
revoke all on public.walkaround_drafts from anon, authenticated;
revoke all on public.estimate_snapshots from anon, authenticated;

comment on table public.plan_takeoffs is
  'Measured takeoff lines and open RFIs for one person and job. Service role only. Blank quantities stay blank.';
comment on table public.walkaround_drafts is
  'Offline walkaround drafts. Photo metadata and LiDAR dimensions only; not a Shield vault.';
comment on table public.estimate_snapshots is
  'Priced estimate snapshot. Shield handoff stores a share code, URL, locked_at, and preview. It does not call Shield.';
