-- Assertions for 20261113110000 and 20261113120000. Any failure aborts the run.
\set ON_ERROR_STOP on
\set O '''00000000-0000-0000-0000-00000000000a'''
\set W '''00000000-0000-0000-0000-00000000000b'''
\set L '''00000000-0000-0000-0000-00000000000c'''
\set X '''00000000-0000-0000-0000-00000000000d'''
\set J '''00000000-0000-0000-0000-0000000000f1'''
\set H '''aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'''

insert into auth.users values (:O,'owner@x.test'),(:W,'worker@x.test'),(:L,'lender@x.test'),(:X,'outsider@x.test');
insert into public.profiles(id) values (:O),(:W),(:L),(:X);
insert into public.jobs(id, owner_id, title) values (:J, :O, 'Kitchen remodel');
insert into public.draw_schedules(id, job_id, owner_id, contract_value) values
  ('00000000-0000-0000-0000-0000000000e1', :J, :O, 1);
insert into public.draws(job_id, percentage, amount_cents, status) values
  ('00000000-0000-0000-0000-0000000000e1', 40, 1, 'pending'),
  ('00000000-0000-0000-0000-0000000000e1', 60, 7, 'released');
insert into storage.objects(bucket_id, name, owner) values ('draw-photos','d1/a.jpg', :O);

create function pg_temp.as_user(u uuid) returns void language sql as $$
  select set_config('request.jwt.claim.sub', u::text, false); $$;
create function pg_temp.expect_error(sql text, label text) returns void language plpgsql as $$
begin
  begin execute sql; exception when others then raise notice 'ok   %', label; return; end;
  raise exception 'FAIL % succeeded', label;
end $$;
create function pg_temp.check(ok boolean, label text) returns void language plpgsql as $$
begin if not ok then raise exception 'FAIL %', label; end if; raise notice 'ok   %', label; end $$;
grant execute on all functions in schema pg_temp to authenticated;

set role authenticated;

-- Storage fix: an outsider can no longer read another bucket.
select pg_temp.as_user(:X);
select pg_temp.check((select count(*) from storage.objects where bucket_id='draw-photos') = 0,
  'outsider cannot read draw-photos');

-- Only the job owner can start a contract.
select pg_temp.expect_error(format('select create_bid_contract(%L, 100000)', :J), 'non-owner cannot create');
select pg_temp.as_user(:O);
select create_bid_contract(:J, 1234500) as cid \gset
select pg_temp.expect_error(format('select create_bid_contract(%L, 5)', :J), 'one live contract per job');

-- Document: must be uploaded into the folder by the creator, then attached once.
select pg_temp.as_user(:W);
select pg_temp.expect_error(format($q$insert into storage.objects(bucket_id,name) values ('bid-contracts', %L)$q$,
  :'cid' || '/document/bid.pdf'), 'non-creator cannot upload document');
select pg_temp.as_user(:O);
insert into storage.objects(bucket_id, name) values ('bid-contracts', :'cid' || '/document/bid.pdf');
select set_bid_contract_document(:'cid', :'cid' || '/document/bid.pdf', 'bid.pdf', :H);
select pg_temp.expect_error(format($q$insert into storage.objects(bucket_id,name) values ('bid-contracts', %L)$q$,
  :'cid' || '/document/swap.pdf'), 'document cannot be added twice');
with u as (update storage.objects set owner = owner where bucket_id = 'bid-contracts' returning 1)
select pg_temp.check((select count(*) from u) = 0, 'document cannot be replaced');

-- Signers: by email, accounts only; can't open with only the creator.
select pg_temp.expect_error(format('select open_bid_contract_for_signing(%L)', :'cid'), 'needs a second signer');
select pg_temp.expect_error(format('select add_bid_contract_signer(%L, %L)', :'cid', 'nobody@x.test'), 'unknown email refused');
select add_bid_contract_signer(:'cid', 'Worker@X.test');
select add_bid_contract_signer(:'cid', 'lender@x.test');
select open_bid_contract_for_signing(:'cid');
select pg_temp.expect_error(format('select add_bid_contract_signer(%L, %L)', :'cid', 'outsider@x.test'), 'no signers added after opening');

-- Visibility: signers see the contract and the file; an outsider sees nothing.
select pg_temp.as_user(:X);
select pg_temp.check((select count(*) from bid_contracts) = 0, 'outsider sees no contract');
select pg_temp.check((select count(*) from bid_contract_signers) = 0, 'outsider sees no signers');
select pg_temp.check((select count(*) from storage.objects where bucket_id='bid-contracts') = 0, 'outsider cannot read the document');
select pg_temp.expect_error(format('select sign_bid_contract(%L, %L, %L, %L)', :'cid', 'Ex Outsider', :H, repeat('I agree. ', 5)), 'outsider cannot sign');
select pg_temp.as_user(:L);
select pg_temp.check((select count(*) from bid_contracts) = 1, 'signer sees the contract');
select pg_temp.check((select count(*) from bid_contract_signers) = 3, 'signer sees co-signers');
select pg_temp.check((select count(*) from storage.objects where bucket_id='bid-contracts') = 1, 'signer can read the document');
select pg_temp.expect_error($q$update bid_contracts set price_cents = 1$q$, 'no direct writes to contracts');

-- Signing checks.
select pg_temp.expect_error(format('select sign_bid_contract(%L, %L, %L, %L)', :'cid', 'Lee Lender', repeat('b',64), repeat('I agree. ', 5)), 'wrong fingerprint refused');
select pg_temp.expect_error(format('select sign_bid_contract(%L, %L, %L, %L)', :'cid', 'Lee Lender', :H, repeat('I agree. ', 5)), 'signature image required');
select pg_temp.expect_error(format($q$insert into storage.objects(bucket_id,name) values ('bid-contracts', %L)$q$,
  :'cid' || '/signatures/' || :W || '.png'), 'cannot upload someone else''s signature');
insert into storage.objects(bucket_id, name) values ('bid-contracts', :'cid' || '/signatures/' || :L || '.png');
with u as (update storage.objects set owner = owner where name = :'cid' || '/signatures/' || :L || '.png' returning 1)
select pg_temp.check((select count(*) from u) = 1, 'signer can redraw before signing');
select pg_temp.check(sign_bid_contract(:'cid', 'Lee Lender', :H, repeat('I agree. ', 5)) = 'signed', 'lender signs');
with u as (update storage.objects set owner = owner where name = :'cid' || '/signatures/' || :L || '.png' returning 1)
select pg_temp.check((select count(*) from u) = 0, 'signature is fixed once signed');
select pg_temp.expect_error(format('select sign_bid_contract(%L, %L, %L, %L)', :'cid', 'Lee Lender', :H, repeat('I agree. ', 5)), 'cannot sign twice');

select pg_temp.as_user(:W);
insert into storage.objects(bucket_id, name) values ('bid-contracts', :'cid' || '/signatures/' || :W || '.png');
select pg_temp.check(sign_bid_contract(:'cid', 'Wes Worker', upper(:H), repeat('I agree. ', 5)) = 'signed', 'worker signs');
select pg_temp.as_user(:O);
insert into storage.objects(bucket_id, name) values ('bid-contracts', :'cid' || '/signatures/' || :O || '.png');
select pg_temp.check(sign_bid_contract(:'cid', 'Olive Owner', :H, repeat('I agree. ', 5)) = 'executed', 'last signature executes');

reset role;
select pg_temp.check((select status from bid_contracts where id = :'cid') = 'executed', 'status executed');
select pg_temp.check((select contract_value from draw_schedules) = 12345, 'contract value from signed price');
select pg_temp.check((select amount_cents from draws where percentage = 40) = 493800, 'pending draw amount from signed price');
select pg_temp.check((select amount_cents from draws where percentage = 60) = 7, 'released draw untouched');

-- Void: creator only; frees the job for a new contract.
set role authenticated;
select pg_temp.as_user(:W);
select pg_temp.expect_error(format('select void_bid_contract(%L)', :'cid'), 'non-creator cannot void');
select pg_temp.as_user(:O);
select void_bid_contract(:'cid');
select pg_temp.check(create_bid_contract(:J, 999) is not null, 'new contract after void');
reset role;
select 'PASSED';
