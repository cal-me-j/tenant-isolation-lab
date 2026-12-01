# tenant-isolation-lab

Reproducible demo: a multi-tenant payments schema on Supabase where **RLS is enabled and tenant isolation is still broken**, then fixed in later migrations. Includes a SQL handler for simulated M-Pesa STK Push callbacks.

> Warning: the local Supabase stack binds to 0.0.0.0 with default keys. Run it only on trusted networks.
> The `vulnerable` tag is intentionally insecure. Do not copy it to production.

## What is in it
- Tag `vulnerable`: user_metadata tenant claim, INSERT without tenant check, unfiltered UPDATE moving rows between tenants, view without `security_invoker`, and a callback handler that infers the tenant from payer phone + amount via `service_role`.
- `main`: membership-table policies, `WITH CHECK`, `security_invoker` view, composite FKs, `unique(provider_ref)`, a `SECURITY DEFINER` handler owned by a non-bypass role, tenant resolved from a stored checkout record, single-use settlement.
- `supabase/diagnostics/l3_probe.sql`: manual probe (not part of the test suite) that compares a filtered and an unfiltered `UPDATE` of `tenant_id`. At tag `vulnerable` the filtered one is blocked and the unfiltered one moves the row (Postgres 17.12). Not re-run at `main`.

## Run (needs Docker and pnpm)
```bash
# Current state (passes)
pnpm install --frozen-lockfile
pnpm supabase db reset
pnpm supabase test db

# Vulnerable state (fails by design): swaps only supabase/
git restore --source=vulnerable --worktree -- supabase
pnpm supabase db reset
pnpm supabase test db
git restore --source=HEAD --worktree -- supabase   # back to current
```

## Results
Local Supabase CLI 3.2.0 / Postgres 17.12, and GitHub Actions: tag `vulnerable` fails 4 of 7 (02) and 1 of 4 (03); `main` passes 28 of 28.

## Scope and limits
- M-Pesa is simulated: tests build Daraja-shaped payloads inline, modelled on community-documented callbacks, not checked against Safaricom's docs. No credentials, no real money.
- SQL only. No Edge Function. Daraja callbacks are unsigned (per a community library's docs), so a forged success with a valid CheckoutRequestID and amount is not blocked here.
- `FORCE ROW LEVEL SECURITY` does not bind `BYPASSRLS` roles (`postgres`, `service_role`).
- Grant tests check the listed tables and columns only. This is not a full audit.
- The vulnerable handler's phone + amount match is illustrative: community and press sources report that Safaricom has masked the STK callback phone number since March 2026, so real callbacks may not carry a usable number. The fix does not depend on it.

## Licence
MIT (see `LICENSE`).