-- Step 03: callback misattribution.
-- EXPECTED on the fixed schema (HEAD): all 12 tests PASS. At tag `vulnerable` this file was the 4-test version.
begin;

create extension if not exists pgtap with schema extensions;
set local search_path = public, extensions;

select plan(12);

-- Helper: build a Daraja-shaped STK callback. code <> 0 gives the failure shape (no metadata).
create function pg_temp.cb(code int, amt numeric, receipt text, phone bigint, co text)
returns jsonb language sql as $$
  select jsonb_build_object('Body', jsonb_build_object('stkCallback',
    case when code = 0 then
      jsonb_build_object(
        'MerchantRequestID', '29115-34620561-1',
        'CheckoutRequestID', co,
        'ResultCode', 0,
        'ResultDesc', 'The service request is processed successfully.',
        'CallbackMetadata', jsonb_build_object('Item', jsonb_build_array(
          jsonb_build_object('Name', 'Amount', 'Value', amt),
          jsonb_build_object('Name', 'MpesaReceiptNumber', 'Value', receipt),
          jsonb_build_object('Name', 'TransactionDate', 'Value', 20261124100000),
          jsonb_build_object('Name', 'PhoneNumber', 'Value', phone))))
    else
      jsonb_build_object(
        'MerchantRequestID', '29115-34620561-1',
        'CheckoutRequestID', co,
        'ResultCode', code,
        'ResultDesc', 'Request cancelled by user.')
    end));
$$;

-- Fixtures (as postgres)
insert into auth.users (id, email) values
  ('aaaaaaaa-0000-0000-0000-0000000000a1', 'a@example.test'),
  ('bbbbbbbb-0000-0000-0000-0000000000b1', 'b@example.test');

insert into public.tenants (id, name) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Tenant A'),
  ('bbbbbbbb-0000-0000-0000-000000000001', 'Tenant B');

-- Same customer phone owes KES 10 to BOTH tenants; A's invoice is older.
-- B also has a KES 20 invoice for a different customer (unambiguous).
insert into public.invoices (id, tenant_id, created_by, amount_cents, customer_phone, created_at) values
  ('aaaaaaaa-1111-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-0000000000a1', 1000, '254700000001', '2026-11-01'),
  ('bbbbbbbb-1111-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 1000, '254700000001', '2026-11-02'),
  ('bbbbbbbb-1111-0000-0000-000000000002', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 2000, '254700000002', '2026-11-02'),
  ('bbbbbbbb-1111-0000-0000-000000000003', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 3000, '254700000003', '2026-11-02');

-- Written at STK initiation in the real flow; the handler resolves tenant from here only.
insert into public.payment_attempts (checkout_request_id, tenant_id, invoice_id, amount_cents) values
  ('ws_CO_B1', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-1111-0000-0000-000000000001', 1000),
  ('ws_CO_B2', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-1111-0000-0000-000000000002', 2000),
  ('ws_CO_B3', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-1111-0000-0000-000000000003', 3000);

-- 1. Baseline: cancelled callback (1032) records nothing
set local role service_role;
do $$ begin perform public.record_mpesa_callback(pg_temp.cb(1032, null, null, null, 'ws_CO_B1')); end $$;
reset role;
select is((select count(*) from public.payments), 0::bigint,
  'baseline: cancelled callback records no payment');

-- 2. Baseline: unambiguous callback lands on the single matching tenant B invoice
set local role service_role;
do $$ begin perform public.record_mpesa_callback(pg_temp.cb(0, 20, 'SIM-OK', 254700000002, 'ws_CO_B2')); end $$;
reset role;
select is(
  (select count(*) from public.payments
    where provider_ref = 'SIM-OK'
      and tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001'
      and invoice_id = 'bbbbbbbb-1111-0000-0000-000000000002'),
  1::bigint,
  'baseline: unambiguous callback is recorded against the matching tenant B invoice');

-- 3. L5: customer pays tenant B's KES 10; same phone+amount also exists in tenant A
set local role service_role;
do $$ begin perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-L5', 254700000001, 'ws_CO_B1')); end $$;
reset role;
select is(
  (select count(*) from public.payments
    where provider_ref = 'SIM-L5'
      and tenant_id = 'aaaaaaaa-0000-0000-0000-000000000001'),
  0::bigint,
  'L5: payment intended for tenant B is not attributed to tenant A');

-- 4. L5 fix: payment lands on tenant B's invoice, resolved from the stored checkout
select is(
  (select count(*) from public.payments
    where provider_ref = 'SIM-L5'
      and tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001'
      and invoice_id = 'bbbbbbbb-1111-0000-0000-000000000001'),
  1::bigint,
  'L5 fix: payment is recorded against tenant B invoice via stored checkout');

-- 5. Only the matching invoice changes state
select is(
  (select string_agg(status, ',' order by id) from public.invoices
    where id in ('aaaaaaaa-1111-0000-0000-000000000001', 'bbbbbbbb-1111-0000-0000-000000000001')),
  'open,paid',
  'L5 fix: tenant B invoice paid, tenant A invoice untouched');

-- 6-9. Abuse calls (one role block), assertions below
set local role service_role;
do $$
begin
  -- 6 replay: identical redelivery
  perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-L5', 254700000001, 'ws_CO_B1'));
  -- 7 unknown checkout
  perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-UNK', 254700000001, 'ws_CO_UNKNOWN'));
  -- 8 amount mismatch (attempt says KES 30, callback says KES 5)
  perform public.record_mpesa_callback(pg_temp.cb(0, 5, 'SIM-MIS', 254700000003, 'ws_CO_B3'));
  -- 9 already-settled checkout reused with a different receipt
  perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-L5-DUP', 254700000001, 'ws_CO_B1'));
end $$;
reset role;

select is((select count(*) from public.payments where provider_ref = 'SIM-L5'), 1::bigint,
  'replay: redelivered callback records no second payment');
select is((select count(*) from public.payments where provider_ref = 'SIM-UNK'), 0::bigint,
  'abuse: unknown CheckoutRequestID is ignored');
select is((select count(*) from public.payments where provider_ref = 'SIM-MIS'), 0::bigint,
  'abuse: amount mismatch is ignored');
select is((select count(*) from public.payments where provider_ref = 'SIM-L5-DUP'), 0::bigint,
  'abuse: settled checkout cannot be paid again with a new receipt');

-- 10. Guard: attempts table is closed to API roles
select is(
  has_table_privilege('authenticated', 'public.payment_attempts', 'select,insert,update,delete')
  or has_table_privilege('anon', 'public.payment_attempts', 'select,insert,update,delete'),
  false,
  'guard: anon/authenticated have no access to payment_attempts');

-- 11. Guard: handler runs as the restricted role
select is(
  (select proowner::regrole::text from pg_proc
    where oid = 'public.record_mpesa_callback(jsonb)'::regprocedure),
  'callback_handler',
  'guard: handler is owned by callback_handler');

-- 12. Guard: signed-in users cannot call the handler directly
select is(
  has_function_privilege('authenticated', 'public.record_mpesa_callback(jsonb)', 'execute'),
  false,
  'guard: authenticated cannot execute record_mpesa_callback');

select * from finish();
rollback;