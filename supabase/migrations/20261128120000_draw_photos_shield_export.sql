-- Milestone photos are Shield phone exports checked by Shield's own checker (see draw_export_verify.py).
-- The columns the old AI-review path wrote (ai_*) are left in place but are no longer written, so they must allow NULL.
alter table draw_photos add column if not exists shield_export_path text;
alter table draw_photos add column if not exists shield_record_hash text;
alter table draw_photos add column if not exists shield_photo_sha256 text;
alter table draw_photos add column if not exists shield_summary jsonb;

-- One Shield photo can back one milestone photo row only; the same capture cannot be reused on another draw.
create unique index if not exists draw_photos_shield_record_hash_key on draw_photos (shield_record_hash) where shield_record_hash is not null;

do $$
declare c text;
begin
  foreach c in array array['ai_analysis','ai_passed','ai_score','ai_summary','ai_flags'] loop
    if exists (select 1 from information_schema.columns where table_name = 'draw_photos' and column_name = c and is_nullable = 'NO') then
      execute format('alter table draw_photos alter column %I drop not null', c);
    end if;
  end loop;
end $$;
