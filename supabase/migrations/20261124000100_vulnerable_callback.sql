-- Step 03: vulnerable M-Pesa STK callback handler. DEMO ONLY.
-- Leak planted: L5 tenant inferred from payer phone + amount across ALL tenants.
-- The STK callback carries no tenant/invoice reference; a correct handler resolves
-- the tenant from a stored CheckoutRequestID, never from the payload's content.

alter table public.invoices add column customer_phone text;

create function public.record_mpesa_callback(payload jsonb)
returns void
language plpgsql
as $$
declare
  cb      jsonb := payload -> 'Body' -> 'stkCallback';
  items   jsonb;
  amt     numeric;
  receipt text;
  phone   text;
  inv     public.invoices;
begin
  if (cb ->> 'ResultCode')::int <> 0 then
    return;  -- failed/cancelled: nothing to record
  end if;

  select jsonb_object_agg(i ->> 'Name', i -> 'Value')
    into items
    from jsonb_array_elements(cb -> 'CallbackMetadata' -> 'Item') i;

  amt     := (items ->> 'Amount')::numeric;          -- KES
  receipt :=  items ->> 'MpesaReceiptNumber';
  phone   :=  items ->> 'PhoneNumber';

  -- L5: no tenant scoping; oldest matching open invoice in any tenant wins
  select * into inv
    from public.invoices
   where customer_phone = phone
     and amount_cents = (amt * 100)::int
     and status = 'open'
   order by created_at
   limit 1;

  if not found then
    return;
  end if;

  insert into public.payments (tenant_id, invoice_id, amount_cents, provider_ref)
  values (inv.tenant_id, inv.id, (amt * 100)::int, receipt);

  update public.invoices set status = 'paid' where id = inv.id;
end $$;

-- Supabase default privileges grant EXECUTE to anon/authenticated; strip them explicitly.
revoke all on function public.record_mpesa_callback(jsonb) from public, anon, authenticated;
grant execute on function public.record_mpesa_callback(jsonb) to service_role;