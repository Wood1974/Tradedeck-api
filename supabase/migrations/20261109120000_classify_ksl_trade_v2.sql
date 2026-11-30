-- KSL trade classifier, v2.
--
-- jobs.trade for KSL rows is set by trg_auto_classify_ksl_trade, which calls
-- classify_ksl_trade(title, description) on insert/update when trade is null.
-- Both functions existed only in the live database (no migration recorded
-- them); this file makes them the repo's source of truth.
--
-- v1 matched substrings with ilike, so it missed common trade titles
-- ("Painter", "Finish Carpenter", "Trackhoe Operator", "Siding Installer",
-- "Handyman") and misfired on others ("Adjunct Instructor - Electrical
-- Engineering", "Director of Sales - Roofing", anyone named Mason). v2 matches
-- whole words in the title, skips non-trade roles first, and adds Painting and
-- Carpentry. The trade names must match TRADE_CATEGORIES in the frontend's
-- assets/app.js; a name that isn't there is shown under "Other".
--
-- Checked against the live KSL rows on 2026-11-09 before writing: 517 -> 636
-- tagged, every changed or dropped tag reviewed by hand.
--
-- Safe to run more than once. The final UPDATE re-tags every KSL row.

create or replace function public.classify_ksl_trade(p_title text, p_description text)
returns text
language sql
immutable
set search_path = public, pg_temp
as $$
  with x as (select coalesce(p_title, '') as t, coalesce(p_description, '') as d)
  select case
    -- Non-trade roles that mention a trade word.
    when t ~* '\m(collision|auto ?body|automotive|refinish|powersports|dental|nursing|restaurant|instructor|faculty|adjunct|lecturer|professor|paralegal|legal assistant|account manager|director of sales|d2d|window tint|transport driver)' then null
    when t ~* '\msales\M' and t !~* '\m(tech|technician|installer)' then null

    when t ~* '\melectric(al|ian|ians)?\M|\mlight(s|ing)? install'
      or d ~* '\mjourneyman electrician|\mapprentice electrician' then 'Electrical'
    when t ~* '\m(plumb|pipefitter|sewer|drain (tech|clean))'
      or d ~* '\mplumbing (install|repair|work)' then 'Plumbing'
    when t ~* '\m(hvac|refrigeration|furnace|heating\M)|air[- ]?condition'
      or d ~* '\mhvac\M' then 'HVAC'
    when t ~* '\m(concrete|cement|flatwork|masonry|masons?\M|hod tender|stone ?mason|brick ?layer|footing|foundation\M)'
      or d ~* '\m(concrete|flatwork) (finish|form|pour)' then 'Concrete'
    when t ~* '\m(fram(er|ers|ing)\M|truss|deck (builder|install))' then 'Framing'
    when t ~* '\m(roof(er|ers|ing)\M|soffit|fascia|siding|gutter)' then 'Roofing'
    when t ~* '\m(drywall|sheetrock|drywaller|taper)' then 'Drywall'
    when t ~* '\m(excavat|heavy equipment|equipment operator|track ?hoe|underground utilit|pipe ?layer|dozer|backhoe|loader operator|grader operator|grading|demolition|hydro ?vac|hdd|directional drill)' then 'Excavation'
    when t ~* '\m(landscap|irrigation|lawn|garden|turf|grounds ?keep|arborist|tree (trim|climb|service))' then 'Landscaping'
    when t ~* '\m(flooring|tile\M|carpet install|floor install)' then 'Flooring'
    when t ~* '\mpaint(er|ers|ing)\M' then 'Painting'
    when t ~* '\m(carpent|cabinet (install|maker|craftsman)|millwork|(window|door).{0,20}install)' then 'Carpentry'
    when (t ~* '\m(construction (labor|helper|worker|technician)|general labor|laborers?\M|handym[ae]n|insulat|insolacion|foundation repair)'
          and t !~* 'warehouse')
      or d ~* '\mconstruction sites?\M' then 'General Labor'
    else null
  end
  from x
$$;

create or replace function public.auto_classify_ksl_trade()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if new.source = 'ksl' and new.trade is null then
    new.trade := public.classify_ksl_trade(new.title, new.description);
  end if;
  return new;
end;
$$;

drop trigger if exists trg_auto_classify_ksl_trade on public.jobs;
create trigger trg_auto_classify_ksl_trade
  before insert or update on public.jobs
  for each row execute function public.auto_classify_ksl_trade();

-- Re-tag existing KSL rows with v2.
update public.jobs
   set trade = public.classify_ksl_trade(title, description)
 where source = 'ksl'
   and trade is distinct from public.classify_ksl_trade(title, description);
