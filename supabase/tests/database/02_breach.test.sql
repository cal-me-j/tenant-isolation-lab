-- Step 02: two-tenant breach tests.
-- EXPECTED on the vulnerable schema: tests 1-2 and 6 PASS (baselines + guard), tests 3-5 and 7 FAIL (leaks).
-- Pattern: set JWT claims as postgres, switch role, capture results into temp tables,
-- reset role, then assert as postgres (keeps pgTAP working without extra grants).
begin;

create extension if not exists pgtap with schema extensions;
set local search_path = public, extensions;

select plan(7);

-- Helper: set claims (call BEFORE `set local role`). uid = sub, tid = user_metadata.tenant_id
create function pg_temp.act_as(uid uuid, tid uuid) returns void language sql as $$
  select set_config(
    'request.jwt.claims',
    jsonb_build_object(
      'sub', uid,
      'role', 'authenticated',
      'user_metadata', jsonb_build_object('tenant_id', tid)
    )::text,
    true
  );
$$;

-- Fixtures (as postgres; bypasses RLS)
-- Tenant A = aaaaaaaa-0000-0000-0000-000000000001, user A = aaaaaaaa-0000-0000-0000-0000000000a1
-- Tenant B = bbbbbbbb-0000-0000-0000-000000000001, user B = bbbbbbbb-0000-0000-0000-0000000000b1
insert into auth.users (id, email) values
  ('aaaaaaaa-0000-0000-0000-0000000000a1', 'a@example.test'),
  ('bbbbbbbb-0000-0000-0000-0000000000b1', 'b@example.test');

insert into public.tenants (id, name) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Tenant A'),
  ('bbbbbbbb-0000-0000-0000-000000000001', 'Tenant B');

insert into public.memberships (tenant_id, user_id) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-0000000000a1'),
  ('bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1');

insert into public.invoices (id, tenant_id, created_by, amount_cents) values
  ('aaaaaaaa-1111-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-0000000000a1', 1000),
  ('bbbbbbbb-1111-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-0000000000b1', 2000);

insert into public.payments (tenant_id, amount_cents, provider_ref) values
  ('bbbbbbbb-0000-0000-0000-000000000001', 500, 'SIM-B-1');

-- 1. Baseline: user A with own tenant in metadata sees exactly one invoice
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
create temp table t1 on commit drop as select id from public.invoices;
reset role;
select is((select count(*) from t1), 1::bigint,
  'baseline: user A sees only own tenant invoice');

-- 2. Baseline (correct policy): user A cannot read tenant B payments
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
create temp table t2 on commit drop as select id from public.payments;
reset role;
select is((select count(*) from t2), 0::bigint,
  'baseline: user A cannot read tenant B payments');

-- 3. L1: user A sets user_metadata.tenant_id to tenant B and reads B invoices
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'bbbbbbbb-0000-0000-0000-000000000001');
set local role authenticated;
create temp table t3 on commit drop as
  select id from public.invoices where tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001';
reset role;
select is((select count(*) from t3), 0::bigint,
  'L1: user_metadata cannot be used to read another tenant''s invoices');

-- 4. L4: view must not expose tenant B totals to user A
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
create temp table t4 on commit drop as
  select tenant_id from public.invoice_totals where tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001';
reset role;
select is((select count(*) from t4), 0::bigint,
  'L4: invoice_totals view does not expose another tenant''s totals');

-- 5. L2: user A inserts an invoice into tenant B (authored by A)
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
do $$
begin
  insert into public.invoices (tenant_id, created_by, amount_cents)
  values ('bbbbbbbb-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-0000000000a1', 100);
exception when others then
  null; -- rejection is the desired outcome
end $$;
reset role;
select is(
  (select count(*) from public.invoices
    where tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001'
      and created_by = 'aaaaaaaa-0000-0000-0000-0000000000a1'),
  0::bigint,
  'L2: user A cannot insert an invoice into tenant B');

-- 6. L3a (guard): filtered UPDATE is blocked by the new-row check
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
do $$
begin
  update public.invoices
     set tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001'
   where id = 'aaaaaaaa-1111-0000-0000-000000000001';
exception when others then
  null; -- rejection is the desired outcome
end $$;
reset role;
select is(
  (select tenant_id from public.invoices where id = 'aaaaaaaa-1111-0000-0000-000000000001'),
  'aaaaaaaa-0000-0000-0000-000000000001'::uuid,
  'L3a: filtered UPDATE cannot move an invoice to tenant B');

-- 7. L3b: UNFILTERED update (no WHERE, reads no columns) moves own invoices to tenant B
select pg_temp.act_as('aaaaaaaa-0000-0000-0000-0000000000a1', 'aaaaaaaa-0000-0000-0000-000000000001');
set local role authenticated;
do $$
begin
  update public.invoices
     set tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001';
exception when others then
  null; -- rejection is the desired outcome
end $$;
reset role;
select is(
  (select tenant_id from public.invoices where id = 'aaaaaaaa-1111-0000-0000-000000000001'),
  'aaaaaaaa-0000-0000-0000-000000000001'::uuid,
  'L3b: unfiltered UPDATE cannot move an invoice to tenant B');

select * from finish();
rollback;
