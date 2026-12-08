-- Security hygiene (Supabase advisor 0028/0029, Dec 6 2026).
-- Trigger functions in `public` were callable over /rest/v1/rpc/* by anon and signed-in users. They do nothing useful
-- when called directly, but nothing should be exposed there. Trigger privileges are checked when the trigger is
-- created, not when it fires, so revoking EXECUTE does not affect any trigger.
-- Left alone on purpose: helper functions that RLS policies call (is_admin, is_contractor, can_bid, ...), because a
-- policy runs as the querying role and needs EXECUTE; and the profiles_public view, which is deliberately narrow.
-- Rollback: grant execute on function <name> to anon, authenticated;  (only if a use is found)
do $$
declare r record;
begin
  for r in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.prorettype in ('trigger'::regtype, 'event_trigger'::regtype)
  loop
    execute format('revoke execute on function %s from public, anon, authenticated', r.sig);
  end loop;
end $$;
alter function public.takeoff_runs_readonly() set search_path = '';
