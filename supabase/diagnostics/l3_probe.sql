-- Diagnostic (NOT part of the test suite; lives outside supabase/tests).
-- Run: docker exec -i supabase_db_tenant-isolation-lab psql -U postgres < supabase/diagnostics/l3_probe.sql
-- Purpose: show the real outcome of the L3 UPDATE that 02_breach.test.sql test 6 swallowed.
-- Everything is rolled back. Errors/noise after an error line are expected.
-- Tenant A = aaaaaaaa-0000-0000-0000-000000000001, user A = aaaaaaaa-0000-0000-0000-0000000000a1
-- Tenant B = bbbbbbbb-0000-0000-0000-000000000001, user B = bbbbbbbb-0000-0000-0000-0000000000b1
begin;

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

\echo '--- P1: UPDATE with WHERE id = A1, user A, metadata = tenant A'
savepoint p1;
select set_config('request.jwt.claims',
  '{"sub":"aaaaaaaa-0000-0000-0000-0000000000a1","role":"authenticated","user_metadata":{"tenant_id":"aaaaaaaa-0000-0000-0000-000000000001"}}', true);
set local role authenticated;
update public.invoices
   set tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001'
 where id = 'aaaaaaaa-1111-0000-0000-000000000001';
rollback to savepoint p1;

\echo '--- P2: UPDATE with NO WHERE, same user and claims'
savepoint p2;
select set_config('request.jwt.claims',
  '{"sub":"aaaaaaaa-0000-0000-0000-0000000000a1","role":"authenticated","user_metadata":{"tenant_id":"aaaaaaaa-0000-0000-0000-000000000001"}}', true);
set local role authenticated;
update public.invoices
   set tenant_id = 'bbbbbbbb-0000-0000-0000-000000000001';
reset role;
select id, tenant_id from public.invoices order by id;
rollback to savepoint p2;

rollback;