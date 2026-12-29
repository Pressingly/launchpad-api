# launchpad-api

Email verification for the FOSS platform. Users signed in through mPass arrive
with a synthetic address (`<mPass id>@<SYNTHETIC_EMAIL_DOMAIN>`); launchpad-api
collects and verifies their real one, and its `verify-gate` ForwardAuth keeps
them out of the apps until that is done. mpass-auth-proxy then serves the
verified address in place of the synthetic one.

FastAPI + uvicorn, PostgreSQL for state, Valkey/Redis for rate limiting, SMTP for
the verification email.

> This service used to live at `launchpad-api/` inside
> [Pressingly/foss-server-bundle](https://github.com/Pressingly/foss-server-bundle).
> That copy is deprecated. This repository is the source of truth for all new
> development, and its history carries the service's commits from the bundle.

## Endpoints

| Path | Auth in front | Purpose |
|---|---|---|
| `GET /api/health` | none | Liveness and readiness |
| `GET /api/verify` | none | Target of the emailed link; the token is the credential |
| `GET /api/authz` | Traefik ForwardAuth | `verify-gate` target for every app router; also reachable under the mpass-auth `/api/*` router |
| `GET /api/me` | mpass-auth | The caller's mPass id and verification state, for the portal |
| `POST /api/email` | mpass-auth | Submit an address to verify |
| `POST /api/email/resend` | mpass-auth | Resend the verification email |
| `POST /api/dismiss` | mpass-auth | Retired, always 410 |
| `GET /api/smb` | mpass-auth | The caller's SMB and its apps, for the portal. [Shared mode](#shared-mode) only, 404 otherwise |
| `POST /internal/signin/identity` | the broker's bearer token | [Shared mode](#shared-mode) only, 404 otherwise. In-cluster: never route it from outside |
| `POST /webhooks/lago` | Lago's RS256 signature | Appbox seats from Askii's Lago. [Seats](#appbox-seats) only, 404 until `LAGO_WEBHOOK_PUBLIC_KEY` is set. Route it without oauth2-proxy |
| `GET /api/seat` | mpass-auth | The caller's Appbox seat, for the portal. [Seats](#appbox-seats) only, 404 otherwise. Keyed by the Cognito `sub` in `X-Auth-Request-User` |

### Routing: cross-repo invariant

Routes are defined here, but the routers live in each deployment (Traefik labels
for compose and Ansible, HTTPRoutes for Kubernetes). Adding, renaming or removing
a route needs a matching change there. On the portal host the bundle uses:

- `/api/*` at priority 20, behind `mpass-auth`
- `/api/verify` and `/api/health` at priority 30, with no auth
- the landing page's catch-all at priority 5, so it never shadows `/api/*`
- the `verify-gate` middleware as a ForwardAuth to `http://<launchpad-api>:8000/api/authz`,
  appended to each app router when the gate is enabled

## Configuration

Every setting is an environment variable. [.env.example](.env.example) is the
full contract with defaults. The ones a deployment must set:

- `DB_PASSWORD`: the `launchpad_api_user` password.
- `SYNTHETIC_EMAIL_DOMAIN`: must equal the value mpass-auth-proxy uses (the
  bundle derives both from `DEFAULT_EMAIL_DOMAIN`). A mismatch silently waves
  verified users through on their synthetic address.
- `PLATFORM_PROTOCOL`, `PLATFORM_DOMAIN`: the portal host the verification link
  points at.
- `SMTP_*`, `FROM_ADDRESS`, `FROM_NAME`: the mail relay.
- `REDIS_URL`: the rate limiter's store (the bundle uses Valkey DB 11).
- `LAUNCHPAD_RELINK_RUNNER`: what happens after a user clicks the verification
  link.
  - `skip`: the user is completed at once and signed in again with the verified
    address. Only for installs where nobody holds an app account under their
    synthetic address, because the verify-gate was on from their first login.
    Users who used the apps before the gate must be relinked with the ops
    override before they can verify, or every app creates a second account for
    them. When switching an install from `manual` to `skip`, complete any users
    still in `pending_relink` with the override first; nothing completes them
    under `skip`. foss-server-bundle's `platform.sh` does not accept `skip` yet.
  - `manual`: the user is held until an operator relinks their app accounts and
    completes them with the ops override CLI. For installs whose users already
    hold app accounts under their synthetic address.
  - `runner`: exists only for Moneta's retiring relink-runner, which is not part
    of this repository.
  - Empty: nothing completes a user, and the ops override refuses.

## Shared mode

Off by default. `LAUNCHPAD_SHARED_MODE=true` makes one copy serve every SMB, with
the portal at `PLATFORM_DOMAIN` (`appbox.askii.ai`) and apps at
`<app>.<smb>.<PLATFORM_DOMAIN>`. It also needs `LAUNCHPAD_BROKER_TOKEN` (32
characters or more, the value foss-signin-broker has under the same name) and
`SYNTHETIC_EMAIL_DOMAIN`, or the service refuses to start.

**The lock.** Before anything else, `/api/authz` works out the SMB from
`X-Forwarded-Host` and lets a request go on only when `X-Auth-Request-Groups` is
exactly that SMB's corporate ID and the SMB is active. Otherwise 403
`smb_access_denied` (the log says why), or 503 when the list cannot be read. An
SMB read from the database is remembered for `GATE_CACHE_TTL_SECONDS`, so pausing
one takes up to that long at the gate.

**What the shared chart's CI must assert.** The gate cannot detect all of these
itself. On the rendered manifests, for **every** router that has `verify-gate`:

1. `verify-gate` has `trustForwardHeader: false`. With `true`, Traefik v3.2.0
   passes on the `X-Forwarded-Host` the client sent, because its entry point
   trusts the load balancer's addresses, and a client could name its own SMB's
   host while opening another's. The gate answers 503 `gate_misconfigured` when
   it sees the address chain this setting produces, but not for a request that
   arrives without `X-Forwarded-For`.
2. Its middlewares include, in this order: one that empties the client's
   `X-Auth-Request-Groups`, `-Preferred-Username`, `-Email`, `-User` and
   `-Access-Token`; the oauth2-proxy ForwardAuth; `verify-gate`.
3. That ForwardAuth lists all five headers in `authResponseHeaders`. If
   `X-Auth-Request-Groups` is missing there and is not emptied first, the gate
   believes the value the client sent.
4. Its rule names exactly one host, `<app>.<smb>.<PLATFORM_DOMAIN>`, and its
   service is that same SMB's app. The gate checks the host, not where the
   router sends the request.

And for every router on an app host **without** `verify-gate`: it is on a reviewed
list of public routes, and it empties the same five headers. The gate does nothing
there. oauth2-proxy also needs `OIDC_GROUPS_CLAIM=custom:corporate_id`.

**The portal's question.** `GET /api/smb` answers
`{"name": "Acme", "apps": {"plane": "https://pm.acme.appbox.askii.ai"}}` for the SMB whose
corporate ID is in `X-Auth-Request-Groups`. It reads nothing else of the request, so a
browser cannot ask for another SMB. No active SMB with that ID: 403 `smb_access_denied`.
The list cannot be read: 503. Like `/api/me`, it believes the header, so its router needs
the first and second step of point 2 above.

**The SMB list** is the `smbs` table, filled from a reviewed JSON file:

```bash
MIGRATE_DATABASE_URL=... python -m src.sync_smbs smbs.json          # shows the changes
MIGRATE_DATABASE_URL=... python -m src.sync_smbs smbs.json --apply
# [{"key": "acme", "corporate_id": "<uuid>", "name": "Acme", "active": true,
#   "apps": {"plane": "pm", "twenty": "crm"}}]
```

`apps` names each app and the first label of its address: `pm.acme.<PLATFORM_DOMAIN>`.
It is only what the portal page shows; which hosts open is the lock's decision.

An SMB missing from the file is paused and keeps its corporate ID, so a rename must
also list the old key, paused, with another value. A file, because SMBs are added by a
reviewed deployment change and foss-portal has no such feed today; a table,
because then every replica agrees and pausing needs no restart. The service reads
it only through `SmbDirectory` ([src/smbs.py](src/smbs.py)), and its own database
role cannot write it.

**The broker's question** is answered per
[the contract](tests/contracts/launchpad-signin-identity.openapi.yaml), a copy of
the file in foss-signin-broker. Change it there first.

**Merging the tenants' people** into the shared database:

```bash
MERGE_TARGET_DATABASE_URL=... ACME_DSN=... BYTETECH_DSN=... \
  python -m src.merge_tenants --source acme=ACME_DSN --source bytetech=BYTETECH_DSN
```

It reports people found in two SMBs, addresses verified by two people, and
addresses that are someone else's synthetic address, and writes nothing without
`--apply`, which refuses while any conflict is left. It also lists every verified
address on `SYNTHETIC_EMAIL_DOMAIN`: check that each is the person's own mailbox,
because the script cannot recognise the mPass ID of somebody who is in no database.

Only `foss_users` moves. Keep the tenants' databases, which still hold
`foss_users_audit` (the consent record) and `buzz_identities` and `buzz_agents`
(whose key is whose, and which keys are **revoked**). Do not turn Buzz on against
the shared database before those two are moved: a revoked key would be unknown there.

## Appbox seats

Off until `LAGO_WEBHOOK_PUBLIC_KEY` is set. Askii's Lago then sends
`subscription.started` and `subscription.terminated` to `POST /webhooks/lago`, and
each subscription to a plan starting with `SEAT_PLAN_CODE_PREFIX` (`appbox_`)
becomes a row in `seats`.

- `LAGO_WEBHOOK_PUBLIC_KEY`: what `GET /api/v1/webhooks/json_public_key` on that
  Lago returns (base64 of the PEM), or the PEM. Public, not a secret. The
  endpoint must use the `jwt` signature algorithm.
- `LAGO_WEBHOOK_ISSUER` (optional): that Lago's `LAGO_API_URL`; a webhook signed
  by any other Lago is then refused.
- On the Lago side, give the endpoint `included_plan_code_prefixes: ["appbox_"]`
  and the two event types, so nothing else is sent.

A seat belongs to the Lago customer's `external_id`, which on Askii's Lago is the
Cognito `sub`: not the `cognito:username` that `foss_users.synthetic_id` holds.
`GET /api/seat` is the read side, for the portal: it returns the signed-in
person's seat (`active`, `ended` or `none`), keyed by the Cognito `sub` that
oauth2-proxy forwards as `X-Auth-Request-User` -- not the mPass id `/api/me`
returns. Set `APPBOX_GET_URL` and `APPBOX_MANAGE_URL` to have it return the
Askii "Get Appbox" and "Manage" links; each is omitted until set.

A retry (same `X-Lago-Unique-Key`) is acknowledged and not applied twice, and a
terminated seat is never reopened. Answers: 200 for anything verified (`applied`,
`duplicate`, or `ignored` for other events and plans), 401 for a bad signature,
400 for an unusable seat webhook, 503 when the database is down so Lago retries.

## Database

Two steps, in this order, on every deploy. Both are idempotent.

1. **Bootstrap (superuser, owned by the deployment).** Creates the `launchpad`
   database and the LOGIN roles `launchpad_api_user` (read+write) and
   `mpass_auth_user` (for mpass-auth-proxy: read-only on three columns of
   `foss_users`; it binds Buzz keys in `buzz_identities` and enrolls, re-grants
   and revokes Buzz agent keys in `buzz_agents`), and
   resets both passwords. It refuses empty passwords, because Postgres accepts
   `PASSWORD ''` silently and that would take every login down.

   ```bash
   LAUNCHPAD_DB_PASSWORD=... LAUNCHPAD_MPASS_DB_PASSWORD=... \
     sh sql/bootstrap.sh "postgresql://postgres:<pw>@<host>:5432/postgres"
   ```

   The DSN must name the maintenance database (`postgres`), since `launchpad`
   does not exist on the first run. Needs `psql` and `setsid`, as in the postgres
   images. The passwords reach the server only as hashes; running `bootstrap.sql`
   alone creates the roles but sets no password.

   Where the platform manages roles itself (for example CloudNativePG managed
   roles), create the same database, roles and `CONNECT` grant there instead.

2. **Schema (from the image).** Applies [sql/schema.sql](sql/schema.sql) in one
   transaction: tables, constraints, indexes and grants, including upgrades of
   older databases. It refuses, without changing anything, when existing rows
   would violate a constraint, when connected to a database other than
   `DB_NAME` (default `launchpad`), or when either role is missing. Concurrent
   runs wait on an advisory lock, and a run gives up after 10 seconds waiting
   for a table lock rather than stall logins.

   ```bash
   docker run --rm -e MIGRATE_DATABASE_URL=postgresql://<role>:<pw>@<host>:5432/launchpad \
     <image> python -m src.migrate
   ```

   `MIGRATE_DATABASE_URL` is read only by this command, never by the service.
   The role must own the launchpad tables (on a fresh database, the database
   owner) or be a superuser, and should be the same role on every run:
   `ALTER TABLE` needs ownership. Databases built by foss-server-bundle have
   tables owned by `postgres`.

   In Kubernetes this is a Job or an init container running the same image
   with `command: ["python", "-m", "src.migrate"]`.

## Running locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-test.txt
cp .env.example .env   # then fill in the values
uvicorn src.main:app --reload --port 8000
```

## Tests

The suite needs PostgreSQL, Mailpit and Valkey, reachable as `postgres`,
`mailpit` and `valkey`. CI ([.github/workflows/tests.yml](.github/workflows/tests.yml))
builds the schema exactly as a deployment does, bootstrap then migrate, and
runs `python -m pytest`. `TEST_ADMIN_DSN` points the schema and grant tests at a
superuser connection.

`tests/test_traefik_forwardauth.py` runs a real Traefik v3.2.0. CI downloads it;
elsewhere put the binary in `TRAEFIK_BIN`, or the file is skipped. Change the
version there together with the deployed one.

## Docker

```bash
docker build -t launchpad-api .
docker run --rm -p 8000:8000 --env-file .env launchpad-api
```

The container listens on port `8000`, runs as a non-root user, and writes no
access log, because `/api/verify` carries the raw token in its query string.

## Operations

`src/ops_override.py` lets an operator set a user's address and complete their
relink on their own authority. Run it inside the container:

```bash
docker exec -it launchpad-api python -m src.ops_override --help
```

## Releases

Tags trigger Cloud Build, as for the other FOSS services. Push the `release/<tag>`
branch at the release commit first, then the annotated tag:

- `vX.Y.Z-rc.N` on `foss-sandbox` publishes to the sandbox Artifact Registry
  (`foss-launchpad-api-sbx-trigger`). Staging pins the image by its short commit SHA.
- `vX.Y.Z` on `foss-main` publishes to the production Artifact Registry once DevOps
  approves the build.

The image path is `<registry>/foss-launchpad-api/launchpad-api`. Deployments pin
`launchpad-migrate` and `launchpad-api` to the same image, so move both pins together.

## License

GPL-3.0. See [LICENSE](LICENSE).
