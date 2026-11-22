-- Make the site-photos bucket private.
--
-- Checked live 2026-11-22: storage.buckets.public was true for site-photos, so
-- every file in it was readable by anyone with the URL, signed in or not (a
-- public bucket bypasses RLS on reads). It also had "site_photos_public_read"
-- (SELECT for public) and "site_photos_user_insert" (any signed-in user may
-- upload anything into it).
--
-- No code in Tradeneck or tradedeck-api references site-photos on main
-- (git grep, 2026-11-22). It is a leftover of the removed web Shield and holds
-- 2 objects, last uploaded 2026-09-13. The objects are kept; only access is
-- closed. With no policy left, only the service role can read or write it.
update storage.buckets set public = false where id = 'site-photos';
drop policy if exists site_photos_public_read on storage.objects;
drop policy if exists site_photos_user_insert on storage.objects;
