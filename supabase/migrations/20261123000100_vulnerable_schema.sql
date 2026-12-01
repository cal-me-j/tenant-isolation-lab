-- Step 01: fresh multi-tenant schema with realistic, INTENTIONALLY VULNERABLE policies.
-- DEMO ONLY. Do not copy to production. Written from scratch.
-- Leaks planted: L1 user_metadata tenant, L2 insert without tenant check,
-- L3 ownership-based update (no tenant pin), L4 view without security_invoker.

create table public.tenants (
  id uuid primary key default gen_random_uuid(),
  name text not null
);

create table public.memberships (
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member',
  primary key (tenant_id, user_id)
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  created_by uuid not null references auth.users(id),
  amount_cents integer not null check (amount_cents > 0),
  status text not null default 'open',
  created_at timestamptz not null default now()
);

create table public.payments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  invoice_id uuid references public.invoices(id),
  amount_cents integer not null check (amount_cents > 0),
  provider_ref text not null,
  created_at timestamptz not null default now()
);

alter table public.tenants enable row level security;
alter table public.memberships enable row level security;
alter table public.invoices enable row level security;
alter table public.payments enable row level security;

-- Explicit grants (independent of Supabase default-exposure behaviour).
grant usage on schema public to authenticated;
grant select on public.tenants, public.memberships, public.payments to authenticated;
grant select, insert, update on public.invoices to authenticated;

-- Correct-by-design policies (baseline)
create policy tenants_member_read on public.tenants
  for select to authenticated
  using (exists (
    select 1 from public.memberships m
    where m.tenant_id = tenants.id and m.user_id = auth.uid()
  ));

create policy memberships_self_read on public.memberships
  for select to authenticated
  using (user_id = auth.uid());

create policy payments_member_read on public.payments
  for select to authenticated
  using (exists (
    select 1 from public.memberships m
    where m.tenant_id = payments.tenant_id and m.user_id = auth.uid()
  ));

-- L1: tenant taken from user_metadata (user-editable claim)
create policy invoices_read_by_metadata on public.invoices
  for select to authenticated
  using (tenant_id = ((auth.jwt() -> 'user_metadata' ->> 'tenant_id'))::uuid);

-- L2: insert only checks authorship, not tenant membership
create policy invoices_insert_any_login on public.invoices
  for insert to authenticated
  with check (created_by = auth.uid());

-- L3: update keyed to ownership; no WITH CHECK, so USING is reused and does not pin tenant_id
create policy invoices_update_own on public.invoices
  for update to authenticated
  using (created_by = auth.uid());

-- L4: view runs with owner rights (security_invoker not set), bypassing RLS
create view public.invoice_totals as
  select tenant_id, sum(amount_cents)::bigint as total_cents, count(*) as invoice_count
  from public.invoices
  group by tenant_id;

grant select on public.invoice_totals to authenticated;
