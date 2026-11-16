-- Bid contracts: a job's bid document and price, signed by n parties.
--
-- Owner's decisions (Nov 2026):
--   * Only the people signing a contract can see it: its price, its document,
--     who else is signing, and their signatures. Not the public, not other
--     applicants, not the job's other viewers.
--   * Built-in e-signature: each signer draws a signature, types their full
--     name and accepts a consent statement. Every signer is a TradeDeck account.
--   * The signed price sets the milestone amounts. Changing the price or the
--     document means voiding and signing a new contract.
--
-- What a signature records, and what was actually checked:
--   * signed_at is the database clock, not the browser's.
--   * signed_sha256 is the SHA-256 the signer's browser computed over the file
--     it downloaded. sign_bid_contract() refuses it unless it equals the
--     document_sha256 recorded when the document was attached. The database
--     cannot hash the file itself, so this proves the signer's browser saw a
--     file with that fingerprint, not that the server re-read it. The document
--     object can't be replaced afterwards (no update or delete policy).
--   * consent_text is the exact statement the signer accepted.
--
-- Lifecycle: draft (creator attaches the document and adds signers)
--   -> signing (no more changes; signers sign) -> executed (all signed)
--   void is reachable from any state, by the creator only.
-- One live (non-void) contract per job.
--
-- New tables start closed (migration 20261020000000); grants below are explicit.

-- ── tables ──────────────────────────────────────────────────────────────────
create table if not exists public.bid_contracts (
  id              uuid primary key default gen_random_uuid(),
  job_id          uuid not null references public.jobs(id) on delete cascade,
  created_by      uuid not null references public.profiles(id),
  price_cents     bigint not null check (price_cents > 0 and price_cents <= 100000000000),
  document_path   text,
  document_name   text,
  document_sha256 text check (document_sha256 ~ '^[0-9a-f]{64}$'),
  status          text not null default 'draft'
                  check (status in ('draft', 'signing', 'executed', 'void')),
  created_at      timestamptz not null default now(),
  opened_at       timestamptz,
  executed_at     timestamptz,
  voided_at       timestamptz
);
create unique index if not exists bid_contracts_one_live_per_job
  on public.bid_contracts (job_id) where status <> 'void';

create table if not exists public.bid_contract_signers (
  contract_id    uuid not null references public.bid_contracts(id) on delete cascade,
  user_id        uuid not null references public.profiles(id),
  added_at       timestamptz not null default now(),
  signed_at      timestamptz,
  signed_name    text,
  signed_sha256  text,
  signature_path text,
  consent_text   text,
  primary key (contract_id, user_id)
);

alter table public.bid_contracts enable row level security;
alter table public.bid_contract_signers enable row level security;
revoke all on public.bid_contracts, public.bid_contract_signers from anon, authenticated;
grant select on public.bid_contracts, public.bid_contract_signers to authenticated;
-- No insert/update/delete grants: every write goes through the functions below.

-- ── visibility: signers only ────────────────────────────────────────────────
create or replace function public.is_bid_contract_signer(p_contract_id uuid)
returns boolean language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.bid_contract_signers
                  where contract_id = p_contract_id and user_id = auth.uid());
$$;
revoke all on function public.is_bid_contract_signer(uuid) from public;
grant execute on function public.is_bid_contract_signer(uuid) to authenticated;

drop policy if exists bid_contracts_signers_read on public.bid_contracts;
create policy bid_contracts_signers_read on public.bid_contracts
  for select to authenticated using (public.is_bid_contract_signer(id));

drop policy if exists bid_contract_signers_cosigners_read on public.bid_contract_signers;
create policy bid_contract_signers_cosigners_read on public.bid_contract_signers
  for select to authenticated using (public.is_bid_contract_signer(contract_id));

-- ── storage: private bucket, signers read, write-once ───────────────────────
-- Paths: <contract_id>/document/<file>   and   <contract_id>/signatures/<user_id>.png
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('bid-contracts', 'bid-contracts', false, 10485760,
        array['application/pdf', 'image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update
  set public = false, file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

create or replace function public.bid_contract_folder_id(p_name text)
returns uuid language sql immutable set search_path = public, pg_temp as $$
  select case when split_part(p_name, '/', 1) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
              then split_part(p_name, '/', 1)::uuid end;
$$;

-- Upload checks, as a function so the policy stays readable.
create or replace function public.bid_contract_may_upload(p_name text)
returns boolean language sql stable security definer set search_path = public, pg_temp as $$
  select exists (
    select 1 from public.bid_contracts c
     where c.id = public.bid_contract_folder_id(p_name)
       and (
         -- the creator attaches the one document while drafting
         (split_part(p_name, '/', 2) = 'document'
          and c.created_by = auth.uid() and c.status = 'draft' and c.document_path is null)
         or
         -- a signer uploads their own signature image while signing is open
         (p_name = c.id::text || '/signatures/' || auth.uid()::text || '.png'
          and c.status = 'signing'
          and exists (select 1 from public.bid_contract_signers s
                       where s.contract_id = c.id and s.user_id = auth.uid() and s.signed_at is null))
       ));
$$;
revoke all on function public.bid_contract_may_upload(text) from public;
grant execute on function public.bid_contract_may_upload(text) to authenticated;

drop policy if exists bid_contracts_signers_read_files on storage.objects;
create policy bid_contracts_signers_read_files on storage.objects
  for select to authenticated
  using (bucket_id = 'bid-contracts'
         and public.is_bid_contract_signer(public.bid_contract_folder_id(name)));

drop policy if exists bid_contracts_upload_files on storage.objects;
create policy bid_contracts_upload_files on storage.objects
  for insert to authenticated
  with check (bucket_id = 'bid-contracts' and public.bid_contract_may_upload(name));
-- A signer may redraw (overwrite) their own signature image until they sign,
-- so a failed signing attempt doesn't strand an image they didn't mean.
create or replace function public.bid_contract_may_redraw(p_name text)
returns boolean language sql stable security definer set search_path = public, pg_temp as $$
  select exists (
    select 1 from public.bid_contracts c
      join public.bid_contract_signers s on s.contract_id = c.id and s.user_id = auth.uid()
     where c.id = public.bid_contract_folder_id(p_name)
       and p_name = c.id::text || '/signatures/' || auth.uid()::text || '.png'
       and c.status = 'signing' and s.signed_at is null);
$$;
revoke all on function public.bid_contract_may_redraw(text) from public;
grant execute on function public.bid_contract_may_redraw(text) to authenticated;

drop policy if exists bid_contracts_redraw_signature on storage.objects;
create policy bid_contracts_redraw_signature on storage.objects
  for update to authenticated
  using (bucket_id = 'bid-contracts' and public.bid_contract_may_redraw(name))
  with check (bucket_id = 'bid-contracts' and public.bid_contract_may_redraw(name));
-- No delete policy, and no other update: the document and signed signatures are write-once.

-- ── functions ───────────────────────────────────────────────────────────────
create or replace function public.create_bid_contract(p_job_id uuid, p_price_cents bigint)
returns uuid language plpgsql security definer set search_path = public, pg_temp as $$
declare v_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first' using errcode = '42501'; end if;
  if not exists (select 1 from public.jobs where id = p_job_id and owner_id = auth.uid()) then
    raise exception 'Only the job''s owner can start its bid contract' using errcode = '42501';
  end if;
  if exists (select 1 from public.bid_contracts where job_id = p_job_id and status <> 'void') then
    raise exception 'This job already has a bid contract. Void it before starting a new one.';
  end if;
  insert into public.bid_contracts (job_id, created_by, price_cents)
       values (p_job_id, auth.uid(), p_price_cents) returning id into v_id;
  insert into public.bid_contract_signers (contract_id, user_id) values (v_id, auth.uid());
  return v_id;
end $$;

create or replace function public.set_bid_contract_document(
  p_contract_id uuid, p_path text, p_name text, p_sha256 text)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not exists (select 1 from public.bid_contracts
                  where id = p_contract_id and created_by = auth.uid()
                    and status = 'draft' and document_path is null) then
    raise exception 'Only the creator can attach the document, once, while drafting' using errcode = '42501';
  end if;
  if p_path not like p_contract_id::text || '/document/%' then
    raise exception 'Document path must be inside this contract''s folder';
  end if;
  if not exists (select 1 from storage.objects where bucket_id = 'bid-contracts' and name = p_path) then
    raise exception 'Upload the document before attaching it';
  end if;
  update public.bid_contracts
     set document_path = p_path, document_name = left(p_name, 200), document_sha256 = lower(p_sha256)
   where id = p_contract_id;
end $$;

create or replace function public.add_bid_contract_signer(p_contract_id uuid, p_email text)
returns uuid language plpgsql security definer set search_path = public, pg_temp as $$
declare v_user uuid;
begin
  if not exists (select 1 from public.bid_contracts
                  where id = p_contract_id and created_by = auth.uid() and status = 'draft') then
    raise exception 'Only the creator can add signers, while drafting' using errcode = '42501';
  end if;
  if (select count(*) from public.bid_contract_signers where contract_id = p_contract_id) >= 20 then
    raise exception 'A contract can have at most 20 signers';
  end if;
  select id into v_user from auth.users where lower(email) = lower(trim(p_email)) limit 1;
  if v_user is null or not exists (select 1 from public.profiles where id = v_user) then
    raise exception 'No TradeDeck account uses that email. Ask them to sign up first.';
  end if;
  insert into public.bid_contract_signers (contract_id, user_id)
       values (p_contract_id, v_user) on conflict do nothing;
  return v_user;
end $$;

create or replace function public.remove_bid_contract_signer(p_contract_id uuid, p_user_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not exists (select 1 from public.bid_contracts
                  where id = p_contract_id and created_by = auth.uid() and status = 'draft') then
    raise exception 'Only the creator can remove signers, while drafting' using errcode = '42501';
  end if;
  if p_user_id = auth.uid() then raise exception 'The creator always signs'; end if;
  delete from public.bid_contract_signers where contract_id = p_contract_id and user_id = p_user_id;
end $$;

create or replace function public.open_bid_contract_for_signing(p_contract_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not exists (select 1 from public.bid_contracts
                  where id = p_contract_id and created_by = auth.uid() and status = 'draft') then
    raise exception 'Only the creator can open a draft for signing' using errcode = '42501';
  end if;
  if (select document_path from public.bid_contracts where id = p_contract_id) is null then
    raise exception 'Attach the bid document first';
  end if;
  if (select count(*) from public.bid_contract_signers where contract_id = p_contract_id) < 2 then
    raise exception 'Add at least one other signer';
  end if;
  update public.bid_contracts set status = 'signing', opened_at = now() where id = p_contract_id;
end $$;

create or replace function public.sign_bid_contract(
  p_contract_id uuid, p_signed_name text, p_sha256 text, p_consent_text text)
returns text language plpgsql security definer set search_path = public, pg_temp as $$
declare c public.bid_contracts; v_sig text;
begin
  select * into c from public.bid_contracts where id = p_contract_id for update;
  if c.id is null or not public.is_bid_contract_signer(p_contract_id) then
    raise exception 'You are not a signer on this contract' using errcode = '42501';
  end if;
  if c.status <> 'signing' then raise exception 'This contract is not open for signing'; end if;
  if exists (select 1 from public.bid_contract_signers
              where contract_id = p_contract_id and user_id = auth.uid() and signed_at is not null) then
    raise exception 'You have already signed';
  end if;
  if length(trim(coalesce(p_signed_name, ''))) < 2 then raise exception 'Type your full name'; end if;
  if length(trim(coalesce(p_consent_text, ''))) < 20 then raise exception 'Consent statement missing'; end if;
  if lower(coalesce(p_sha256, '')) <> c.document_sha256 then
    raise exception 'The document you checked does not match the one attached to this contract';
  end if;
  v_sig := p_contract_id::text || '/signatures/' || auth.uid()::text || '.png';
  if not exists (select 1 from storage.objects where bucket_id = 'bid-contracts' and name = v_sig) then
    raise exception 'Draw and upload your signature first';
  end if;

  update public.bid_contract_signers
     set signed_at = now(), signed_name = left(trim(p_signed_name), 200),
         signed_sha256 = lower(p_sha256), signature_path = v_sig, consent_text = p_consent_text
   where contract_id = p_contract_id and user_id = auth.uid();

  if not exists (select 1 from public.bid_contract_signers
                  where contract_id = p_contract_id and signed_at is null) then
    update public.bid_contracts set status = 'executed', executed_at = now() where id = p_contract_id;
    -- The signed price sets milestone amounts. Draws already funded or paid keep theirs.
    update public.draw_schedules set contract_value = round(c.price_cents / 100.0)
     where job_id = c.job_id;
    update public.draws d set amount_cents = round(c.price_cents * d.percentage / 100.0)
      from public.draw_schedules s
     where d.job_id = s.id and s.job_id = c.job_id and d.status = 'pending'::draw_status;
    return 'executed';
  end if;
  return 'signed';
end $$;

create or replace function public.void_bid_contract(p_contract_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  update public.bid_contracts set status = 'void', voided_at = now()
   where id = p_contract_id and created_by = auth.uid() and status <> 'void';
  if not found then raise exception 'Only the creator can void this contract' using errcode = '42501'; end if;
end $$;

do $$
declare f text;
begin
  foreach f in array array[
    'create_bid_contract(uuid,bigint)', 'set_bid_contract_document(uuid,text,text,text)',
    'add_bid_contract_signer(uuid,text)', 'remove_bid_contract_signer(uuid,uuid)',
    'open_bid_contract_for_signing(uuid)', 'sign_bid_contract(uuid,text,text,text)',
    'void_bid_contract(uuid)']
  loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to authenticated', f);
  end loop;
end $$;
