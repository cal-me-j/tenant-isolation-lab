-- Step 05b: least-privilege proof for callback_handler + two handler edge cases.
-- EXPECTED at HEAD: all 9 tests PASS.
begin;

create extension if not exists pgtap with schema extensions;
set local search_path = public, extensions;

select plan(9);

create function pg_temp.cb(code int, amt numeric, receipt text, phone bigint, co text)
returns jsonb language sql as $$
  select jsonb_build_object('Body', jsonb_build_object('stkCallback',
    jsonb_build_object(
      'MerchantRequestID', '29115-34620561-1',
      'CheckoutRequestID', co,
      'ResultCode', code,
      'ResultDesc', 'The service request is processed successfully.',
      'CallbackMetadata', jsonb_build_object('Item', jsonb_build_array(
        jsonb_build_object('Name', 'Amount', 'Value', amt),
        jsonb_build_object('Name', 'MpesaReceiptNumber', 'Value', receipt),
        jsonb_build_object('Name', 'TransactionDate', 'Value', 20261124100000),
        jsonb_build_object('Name', 'PhoneNumber', 'Value', phone))))));
$$;

-- Fixtures (as postgres): tenant B, two open KES 10 invoices, one stored checkout each
insert into auth.users (id, email) values
  ('bbbbbbbb-0000-0000-0000-0000000000b1', 'b@example.test');
insert into public.tenants (id, name) values
  ('bbbbbbbb-0000-0000-0000-000000000001', 'Tenant B');
insert into public.invoices (id, tenant_id, created_by, amount_cents) values
  ('bbbbbbbb-2222-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 1000),
  ('bbbbbbbb-2222-0000-0000-000000000002', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 1000);
insert into public.payment_attempts (checkout_request_id, tenant_id, invoice_id, amount_cents) values
  ('ws_CO_D1', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-2222-0000-0000-000000000001', 1000),
  ('ws_CO_D2', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-2222-0000-0000-000000000002', 1000);

-- 1-6. Grants (privilege introspection, no role switch)
select is(has_table_privilege('callback_handler', 'public.memberships', 'select'), false,
  'grants: callback_handler cannot read memberships');
select is(has_table_privilege('callback_handler', 'public.tenants', 'select'), false,
  'grants: callback_handler cannot read tenants');
select is(has_column_privilege('callback_handler', 'public.invoices', 'amount_cents', 'update'), false,
  'grants: callback_handler cannot update invoices.amount_cents');
select is(has_column_privilege('callback_handler', 'public.invoices', 'tenant_id', 'update'), false,
  'grants: callback_handler cannot update invoices.tenant_id');
select is(has_column_privilege('callback_handler', 'public.invoices', 'status', 'update'), true,
  'grants: callback_handler can update invoices.status (positive control)');
select is(has_table_privilege('callback_handler', 'public.invoices', 'delete'), false,
  'grants: callback_handler cannot delete invoices');

-- 7. Malformed payload: handler returns quietly, records nothing
set local role service_role;
do $$ begin perform public.record_mpesa_callback('{}'::jsonb); end $$;
reset role;
select is((select count(*) from public.payments), 0::bigint,
  'fails closed: malformed payload records nothing');

-- 8-9. Same receipt reused on a different checkout: second call aborts, its update rolls back
set local role service_role;
do $$
begin
  perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-DUP', 254700000009, 'ws_CO_D1'));
  begin
    perform public.record_mpesa_callback(pg_temp.cb(0, 10, 'SIM-DUP', 254700000009, 'ws_CO_D2'));
  exception when unique_violation then
    null;  -- expected: duplicate receipt
  end;
end $$;
reset role;
select is((select count(*) from public.payments where provider_ref = 'SIM-DUP'), 1::bigint,
  'duplicate receipt on another checkout records no second payment');
select is(
  (select status from public.invoices where id = 'bbbbbbbb-2222-0000-0000-000000000002'),
  'open',
  'duplicate receipt: second invoice stays open (update rolled back)');

select * from finish();
rollback;