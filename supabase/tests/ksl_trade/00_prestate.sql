-- Minimal jobs table in the shape the classifier touches. Test-only; never run on Supabase.
create table public.jobs (
  id bigserial primary key, title text, description text, trade text, source text);
