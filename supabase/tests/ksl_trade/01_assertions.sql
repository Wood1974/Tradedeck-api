-- Assertions for 20261109120000_classify_ksl_trade_v2.sql. Any failure aborts the run.
\set ON_ERROR_STOP on
create temp table cases(title text, description text, want text);
insert into cases values
  ('PAINTER', '', 'Painting'),
  ('Residential & Commercial Painter', '', 'Painting'),
  ('Finish Carpenter', '', 'Carpentry'),
  ('Lead Cabinet Installer', '', 'Carpentry'),
  ('Window & Door Replacement Installer', '', 'Carpentry'),
  ('Trackhoe Operator', '', 'Excavation'),
  ('Utility Pipe Layer - Salt Lake County', '', 'Excavation'),
  ('Underground Utility Foreman', '', 'Excavation'),
  ('Siding Installer', '', 'Roofing'),
  ('Block / Brick Mason', '', 'Concrete'),
  ('Experienced Crew Leader – Residential Footing & Foundation', '', 'Concrete'),
  ('Handyman / Exterior Repair Technician', '', 'General Labor'),
  ('Construction Laborer', '', 'General Labor'),
  ('Heating & Air-Conditioning Installer', '', 'HVAC'),
  ('HVAC SERVICE TECH, $32-$38 hr plus sales commission', '', 'HVAC'),
  ('Journeyman Electrician', '', 'Electrical'),
  ('Permanent Light Installer', '', 'Electrical'),
  ('Pipefitter/Welder', '', 'Plumbing'),
  ('Artificial Turf Installer', '', 'Landscaping'),
  ('Subcontractor - Carpet Installer', '', 'Flooring'),
  ('Deck Installer', '', 'Framing'),
  ('Laborer', 'Work on an active construction site', 'General Labor'),
  -- Must stay untagged.
  ('Adjunct Instructor - Electrical & Computer Engineering', '', null),
  ('Director of Sales - Roofing', '', null),
  ('Gutter Sales D2D', '', null),
  ('Window Tint Installer - Residential Flat Glass', '', null),
  ('Flat Rate Technician body man painter Collision Repair', '', null),
  ('Class A CDL Side Dump / Heavy Equipment Transport Driver', '', null),
  ('Warehouse Laborer', '', null),
  ('Line Cook', '', null),
  ('Masonic Lodge Receptionist', '', null),
  (null, null, null);

do $$
declare r record; got text; bad int := 0;
begin
  for r in select * from cases loop
    got := public.classify_ksl_trade(r.title, r.description);
    if got is distinct from r.want then
      raise warning 'FAIL % -> % (want %)', r.title, got, r.want; bad := bad + 1;
    end if;
  end loop;
  if bad > 0 then raise exception 'FAIL % classifier cases', bad; end if;
end $$;

-- Trigger: tags new KSL rows, leaves an explicit trade and non-KSL rows alone.
insert into public.jobs(title, source) values ('Finish Carpenter', 'ksl');
insert into public.jobs(title, source, trade) values ('Finish Carpenter', 'ksl', 'Framing');
insert into public.jobs(title, source) values ('Finish Carpenter', 'tradedeck');
do $$ begin
  if (select array_agg(trade order by id) from public.jobs where id > 3)
     is distinct from array['Carpentry','Framing',null] then
    raise exception 'FAIL trigger %', (select array_agg(trade order by id) from public.jobs where id > 3);
  end if;
end $$;

-- Backfill (rows 1-3 were inserted by run.sh before the migration ran).
do $$ begin
  if (select array_agg(trade order by id) from public.jobs where id <= 3)
     is distinct from array['Painting', null, 'Concrete'] then
    raise exception 'FAIL backfill %', (select array_agg(trade order by id) from public.jobs where id <= 3);
  end if;
end $$;

select 'PASSED';
