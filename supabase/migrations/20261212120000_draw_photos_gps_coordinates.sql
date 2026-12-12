-- Phase 3: GPS coordinates for milestone photos (Utah Code § 19-5-108.3 compliance)
-- GPS data is captured from authenticated Shield exports and validated against Utah bounds
-- Coordinates are stored as microdegrees (degrees × 1,000,000) to avoid float precision issues

-- GPS coordinates and accuracy from Shield export
alter table draw_photos add column if not exists latitude_microdegrees bigint;
alter table draw_photos add column if not exists longitude_microdegrees bigint;
alter table draw_photos add column if not exists accuracy_meters integer;

-- Record version to know which coordinate schema this photo uses
alter table draw_photos add column if not exists shield_record_version integer;

-- Validate coordinate ranges: latitude -90M to +90M, longitude -180M to +180M
alter table draw_photos add constraint draw_photos_lat_range
  check (latitude_microdegrees is null or (latitude_microdegrees >= -90000000 and latitude_microdegrees <= 90000000));
alter table draw_photos add constraint draw_photos_lng_range
  check (longitude_microdegrees is null or (longitude_microdegrees >= -180000000 and longitude_microdegrees <= 180000000));
alter table draw_photos add constraint draw_photos_accuracy_range
  check (accuracy_meters is null or (accuracy_meters >= 0 and accuracy_meters <= 10000));

-- GPS coordinates must be paired or both absent
alter table draw_photos add constraint draw_photos_coords_paired
  check ((latitude_microdegrees is null) = (longitude_microdegrees is null));

-- If coordinates exist, accuracy is required
alter table draw_photos add constraint draw_photos_coords_require_accuracy
  check ((latitude_microdegrees is null) or (accuracy_meters is not null));

-- Custody log for tracking GPS coordinates through the draw lifecycle
-- Immutable audit trail: who accessed/modified what, when
create table if not exists draw_photo_custody_log (
    id                  uuid primary key default gen_random_uuid(),
    draw_photo_id       uuid not null references draw_photos(id) on delete restrict,
    draw_id             uuid not null, -- denormalized for easier filtering
    event_type          text not null check (event_type in ('created', 'gps_verified', 'accessed', 'exported')),
    actor_id            uuid,           -- null for system events
    actor_role          text,           -- 'payee', 'owner', 'admin'
    latitude_microdegrees bigint,       -- denormalized from photo at event time
    longitude_microdegrees bigint,
    accuracy_meters     integer,
    gps_valid           boolean,        -- was coordinate validation successful?
    validation_detail   text,           -- e.g., "Within Utah bounds: 37.0°-42.0°N, 109.0°-114.5°W"
    created_at          timestamptz not null default now(),
    constraint custody_log_coords_paired
        check ((latitude_microdegrees is null) = (longitude_microdegrees is null))
);

comment on table draw_photo_custody_log is
  'Immutable audit trail of GPS coordinate access and verification for each draw photo. '
  'Supports audit requirements and proves custody chain.';

comment on column draw_photo_custody_log.gps_valid is
  'Result of server-side coordinate validation (Utah bounds, format checks, simulated location rejection).';

-- Index for efficient queries
create index if not exists draw_photo_custody_log_draw_photo_idx
  on draw_photo_custody_log (draw_photo_id);
create index if not exists draw_photo_custody_log_draw_idx
  on draw_photo_custody_log (draw_id);
create index if not exists draw_photo_custody_log_event_idx
  on draw_photo_custody_log (event_type, created_at desc);
