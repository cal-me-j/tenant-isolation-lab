-- Step 05: single-use settlement; also drops ON CONFLICT, which needed SELECT on provider_ref
-- (callback_handler has INSERT-only column grants). Only an OPEN invoice can be settled, so a replay or a
-- reused checkout finds nothing to update and returns. A duplicate receipt on a different
-- checkout raises a unique violation, which rolls back the whole call (including the update).
-- CREATE OR REPLACE keeps the owner (callback_handler) and the grants from step 04.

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
    return;
  end if;

  update public.invoices set status = 'paid'
   where id = att.invoice_id and tenant_id = att.tenant_id and status = 'open';
  get diagnostics n = row_count;
  if n = 0 then
    return;  -- already settled (replay) or not open
  end if;

  insert into public.payments (tenant_id, invoice_id, amount_cents, provider_ref)
  values (att.tenant_id, att.invoice_id, att.amount_cents, receipt);
end $$;