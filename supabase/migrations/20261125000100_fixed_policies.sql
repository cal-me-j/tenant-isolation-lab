-- Step 04: fixes for L1-L5. Vulnerable migrations stay untouched (tag `vulnerable`).
-- Callback path runs as a dedicated non-bypass role via a SECURITY DEFINER function.

-- L1: tenant from memberships, not user_metadata
drop policy invoices_read_by_metadata on public.invoices;
create policy invoices_member_read on public.invoices
  for select to authenticated
  using (exists (
    select 1 from public.memberships m
    where m.tenant_id = invoices.tenant_id and m.user_id = auth.uid()
  ));

-- L2: insert requires membership in the target tenant
drop policy invoices_insert_any_login on public.invoices;
create policy invoices_member_insert on public.invoices
  for insert to authenticated
  with check (
    created_by = auth.uid()
    and exists (
      select 1 from public.memberships m
      where m.tenant_id = invoices.tenant_id and m.user_id = auth.uid()
    )
  );

-- L3b: explicit USING and WITH CHECK; new row must stay in a tenant the user belongs to
drop policy invoices_update_own on public.invoices;
create policy invoices_member_update_own on public.invoices
  for update to authenticated
  using (
    created_by = auth.uid()
    and exists (
      select 1 from public.memberships m
      where m.tenant_id = invoices.tenant_id and m.user_id = auth.uid()
    )
  )
  with check (
    created_by = auth.uid()
    and exists (
      select 1 from public.memberships m
      where m.tenant_id = invoices.tenant_id and m.user_id = auth.uid()
    )
  );

-- L4: view evaluates RLS as the caller
alter view public.invoice_totals set (security_invoker = true);

-- Tenant coherence enforced by the database, not by handler code
alter table public.invoices
  add constraint invoices_id_tenant_key unique (id, tenant_id);
alter table public.payments
  add constraint payments_invoice_tenant_fk
  foreign key (invoice_id, tenant_id) references public.invoices (id, tenant_id);

-- Idempotency: callbacks are unsigned and can be duplicated or forged
alter table public.payments
  add constraint payments_provider_ref_key unique (provider_ref);

-- L5: tenant resolved from a record written at STK initiation, never from the payload
create table public.payment_attempts (
  checkout_request_id text primary key,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  invoice_id uuid not null,
  amount_cents integer not null check (amount_cents > 0),
  created_at timestamptz not null default now(),
  foreign key (invoice_id, tenant_id) references public.invoices (id, tenant_id)
);
alter table public.payment_attempts enable row level security;
revoke all on public.payment_attempts from anon, authenticated;  -- Supabase default grants

-- Dedicated role (cluster-level, so guard against re-runs after db reset)
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'callback_handler') then
    create role callback_handler nologin;
  end if;
end $$;
grant callback_handler to postgres;  -- needed to hand it function ownership

grant usage on schema public to callback_handler;
grant select on public.payment_attempts, public.invoices to callback_handler;
grant update (status) on public.invoices to callback_handler;
grant insert (tenant_id, invoice_id, amount_cents, provider_ref) on public.payments to callback_handler;

create policy attempts_handler_read on public.payment_attempts
  for select to callback_handler using (true);
create policy invoices_handler_read on public.invoices
  for select to callback_handler using (true);
create policy invoices_handler_mark_paid on public.invoices
  for update to callback_handler
  using (status = 'open') with check (status = 'paid');
create policy payments_handler_insert on public.payments
  for insert to callback_handler with check (invoice_id is not null);

-- Handler: same name/signature as step 03, now definer-owned by the restricted role
create or replace function public.record_mpesa_callback(payload jsonb)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  cb        jsonb := payload -> 'Body' -> 'stkCallback';
  items     jsonb;
  amt_cents integer;
  receipt   text;
  att       public.payment_attempts;
  n         integer;
begin
  if (cb ->> 'ResultCode')::int is distinct from 0 then
    return;
  end if;

  select jsonb_object_agg(i ->> 'Name', i -> 'Value')
    into items
    from jsonb_array_elements(cb -> 'CallbackMetadata' -> 'Item') i;

  amt_cents := ((items ->> 'Amount')::numeric * 100)::int;
  receipt   := items ->> 'MpesaReceiptNumber';

  select * into att
    from public.payment_attempts
   where checkout_request_id = cb ->> 'CheckoutRequestID';

  if not found or receipt is null or att.amount_cents is distinct from amt_cents then
    return;  -- unknown checkout, missing receipt or amount mismatch: ignore
  end if;

  insert into public.payments (tenant_id, invoice_id, amount_cents, provider_ref)
  values (att.tenant_id, att.invoice_id, att.amount_cents, receipt)
  on conflict (provider_ref) do nothing;
  get diagnostics n = row_count;

  if n = 1 then
    update public.invoices set status = 'paid'
     where id = att.invoice_id and tenant_id = att.tenant_id;
  end if;
end $$;

grant create on schema public to callback_handler;
alter function public.record_mpesa_callback(jsonb) owner to callback_handler;
revoke create on schema public from callback_handler;

revoke all on function public.record_mpesa_callback(jsonb) from public, anon, authenticated;
grant execute on function public.record_mpesa_callback(jsonb) to service_role;

-- Hardening (affects table owners; no effect on BYPASSRLS roles)
alter table public.tenants force row level security;
alter table public.memberships force row level security;
alter table public.invoices force row level security;
alter table public.payments force row level security;
alter table public.payment_attempts force row level security;