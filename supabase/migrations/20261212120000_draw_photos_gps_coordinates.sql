-- Optional numeric columns on draw_photos.
--
-- An earlier draft of this file also created a draw-photo custody log and
-- described these columns as a location check. That log duplicated Shield.
-- TradeDeck does not validate location and does not keep a custody chain.
-- The API no longer writes these columns. They remain so a database that
-- already applied the previous text of this file keeps its rows.
--
-- Do not re-apply this file on a database that already has the constraints:
-- "add constraint" is not repeatable. The following migration drops the
-- custody log and the accuracy-required constraint if they are still there.

alter table public.draw_photos add column if not exists latitude_microdegrees bigint;
alter table public.draw_photos add column if not exists longitude_microdegrees bigint;
alter table public.draw_photos add column if not exists accuracy_meters integer;
alter table public.draw_photos add column if not exists shield_record_version integer;

alter table public.draw_photos add constraint draw_photos_lat_range
  check (latitude_microdegrees is null or (latitude_microdegrees >= -90000000 and latitude_microdegrees <= 90000000));
alter table public.draw_photos add constraint draw_photos_lng_range
  check (longitude_microdegrees is null or (longitude_microdegrees >= -180000000 and longitude_microdegrees <= 180000000));
alter table public.draw_photos add constraint draw_photos_accuracy_range
  check (accuracy_meters is null or (accuracy_meters >= 0 and accuracy_meters <= 10000));
alter table public.draw_photos add constraint draw_photos_coords_paired
  check ((latitude_microdegrees is null) = (longitude_microdegrees is null));

comment on column public.draw_photos.latitude_microdegrees is
  'Unused by the API. Not a location check. Shield keeps its own evidence record.';
comment on column public.draw_photos.longitude_microdegrees is
  'Unused by the API. Not a location check. Shield keeps its own evidence record.';
comment on column public.draw_photos.accuracy_meters is
  'Unused by the API.';
