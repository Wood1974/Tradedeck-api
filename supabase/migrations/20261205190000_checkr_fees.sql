-- Background-check fee ledger. One row per Stripe Checkout session a contractor paid for a Checkr check.
-- Service-role only (the Flask API): RLS on and NO policies, and no grants to anon/authenticated, so
-- nobody can mark a fee paid from the browser. used_at is set when the check was actually started; refunded_at when the fee was returned (only possible while used_at is null).
create table if not exists public.checkr_fees (
  session_id   text primary key,
  user_id      uuid not null references public.profiles(id) on delete cascade,
  amount_cents integer,
  paid_at      timestamptz not null default now(),
  used_at      timestamptz,
  refunded_at  timestamptz
);
create index if not exists checkr_fees_user_idx on public.checkr_fees (user_id);
alter table public.checkr_fees enable row level security;
revoke all on public.checkr_fees from anon, authenticated;
