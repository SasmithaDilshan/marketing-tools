# ADR-050: amplify-api connects with its own database login

Status: Proposed (2026-12-08). Refines ADR-043; accepted once the DBA creates the production login.

## Context

ADR-043 left one login that owns every table, and every component connects as it. The security review of threat model
v0.6 (AMP-R16) pointed out what that means for the internet-facing component: a compromised amplify-api, or anyone with
its database password, can disable or drop the V021 triggers that keep the points ledger and the audit log
append-only, truncate the ledger, or drop tables, and Phase 2 keeps the Coins issue state in the same database.
ADR-043 noted this and kept the triggers as the compensating control; an owner can switch them off.

ADR-043's constraint was that the DBA would not create roles or let the login switch into them. A second **login**
needs no role switching: the DBA already creates one login per component elsewhere (the scheduler has
`amplify_scheduler_stg_user`), and on staging the Amplify login has CREATEROLE.

## Decision

1. **amplify-api connects as its own login** that owns nothing: staging `amplify_api_stg_user` (created 2026-12-08),
   production a login the DBA creates. Its `dbSchema` is the owner login's schema.
2. **V032 adds `amplify_grant_api_access(login)`**, run by the owner. It rebuilds the login's grants from nothing:
   USAGE on the schema; SELECT, INSERT, UPDATE, DELETE on every table and SELECT on views, except the ledger (SELECT,
   INSERT, UPDATE of the settlement columns), `audit_log` (SELECT, INSERT) and `schema_version` (nothing); the
   sequences; EXECUTE only on the functions amplify-api calls. Every other function loses PUBLIC EXECUTE.
3. **The migrate runner grants after every run** when `apiLogin` is set, so a table a later migration adds is granted
   on the next run. A function amplify-api must call goes into the allow list with a later migration.
4. **amplify-jobs and the migrate runner keep the owner login.** Jobs runs the upkeep, rebuild and erase functions.

## Consequences

- amplify-api can no longer ALTER, DISABLE TRIGGER, DROP or TRUNCATE, rewrite ledger facts or audit rows, or run the
  upkeep, retention, prune, rebuild or erase functions. Checked on staging (PostgreSQL 17) and in the V032 integration
  test.
- amplify-api keeps row access to the tokens table (it seals on connect and revokes on disconnect), as before.
- A new table is open to amplify-api by default (full DML) until the runner's next grant; an append-only table must be
  added to V032's exceptions with a later migration.
- Production needs one DBA action per environment (below), a Choreo secret, and a DB Migrate run with `APILOGIN` set.

## Rollout

1. DBA: `CREATE ROLE <api_login> LOGIN NOINHERIT PASSWORD '<secret>'` and `GRANT CONNECT ON DATABASE amplify TO
   <api_login>`.
2. Run DB Migrate with `APILOGIN=<api_login>` (it applies V032 and grants).
3. Amplify Backend: `DBUSER=<api_login>`, `DBPASSWORD=<secret>`, `DBSCHEMA=<owner login>`; redeploy and check
   `GET /ready`.
4. Rollback: set the Backend back to the owner login; nothing else changes.
