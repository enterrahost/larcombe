# ADR 0009 — Audit hash chain, per-tenant encryption, deployment hardening and backups

- Status: accepted
- Date: 2026-12-30
- Deciders: product owner, architecture, security, backend engineering, operations
- Scope: binds G7 and every later deployment path that writes audit rows, encrypts tenant fields, rotates keys, exposes Larcombe through a shared-host reverse proxy, backs up data or restores it
- Related: ADR 0003 (schema, tenancy, ledgers, audit columns), ADR 0004 (auth, client IP, audit, config), ADR 0007 (worker API, Sender App, deploy assets), ADR 0008 (replies, unsubscribe, DNS), `docs/IMPLEMENTATION-PLAN.md` G7, G8 acceptance §13

## Context

G1–G6 built tenant isolation, ledgers, audit snapshots, field encryption and
the worker/public routes. G7 closes the operational gaps that remain:

- `audit_log` is append-only through a trigger and a grant, but rows are not
  cryptographically chained. A database superuser or a stolen backup can
  rewrite or truncate rows without detection.
- Every encrypted field currently uses the single master key. A copy of the
  database plus the master key exposes all tenants; there is no per-tenant
  data key, no rotation path and no envelope that tells a future reader which
  key was used.
- The application is served from a shared host with co-hosted sites. The
  administrative portal, tenant worker API and public unsubscribe capability
  have different exposure needs; a single blanket allowlist is not sufficient.
- There is no supported encrypted backup/restore procedure, no key-recovery
  documentation and no single control-plane doctor.

The constraints are as important as the features:

- Existing encrypted rows under the legacy master-key format must remain
  readable.
- Existing staging and CI databases must survive the upgrade without a
  destructive rebuild.
- A shared reverse proxy must not be restarted, its global body/rate-limit
  settings must not be changed, and co-hosted sites must not be broken.
- Keys and secrets must never be stored in the database or in a database
  backup. A backup without its keys is recoverable only in the sense that the
  ciphertext is intact; losing the keys loses the data.
- Public output and documentation must not contain real hostnames, operator
  addresses, personal data, credentials or internal working notes.

## 1. Invariants and vocabulary

1. **Audit is tamper-evident, not tamper-proof against the database owner.**
   The chain plus a head table detects ordinary tampering and truncation of
   rows; detection of an owner who also rewrites the head requires an
   external anchor from a backup or export. No claim is made beyond that.
2. **One chain per tenant and one global chain.** Tenant rows are chained
   independently; tenant-less global rows use the global chain. A row cannot
   be moved from one chain to another without invalidating its hash.
3. **Audit writes stay in the caller's transaction.** An audited change and
   its audit row commit or roll back together. The chain head is updated in
   that same transaction.
4. **Tenant data is encrypted under a per-tenant data-encryption key (DEK).**
   The DEK is wrapped by the master key with AES-256-GCM and authenticated
   associated data. The master key never enters the database.
5. **Legacy ciphertext remains readable.** New ciphertexts carry an envelope;
   old `nonce || ciphertext` values are decrypted with the legacy master key.
6. **Global identity fields are platform data.** `users.email_enc` and
   `totp_secrets.secret_enc` are encrypted with the legacy master-key format
   and use the `global` AAD. They are not tenant DEK rows. See §3.4.
7. **The blind-index key is separate and is not rotated in place at G7.**
   Existing `email_hash` values and ledger keys are unversioned; changing the
   blind-index key would require an offline reindex of every dependent row.
8. **The public unsubscribe path is the only public application surface.**
   The portal and worker API remain authenticated; the public surface is
   narrowed at nginx and enforced again by the application.
9. **Backups are encrypted before they leave the database process.** A
   plaintext dump is never left on disk, never placed in `/tmp`, and never
   logged. Off-host copies are verified before a backup is called successful.
10. **No default/development key is accepted outside a local/test origin.**
11. **No secret is passed in argv, written to logs, committed, or copied into
    a backup directory.** A discovered stray copy is an incident: remove it
    and rotate every affected secret.

Vocabulary:

- **Audit key ring**: the active audit HMAC key plus retained previous
  versions needed to verify old rows.
- **DEK**: a random 32-byte tenant data-encryption key, generated inside the
  control plane, wrapped by the master key and stored as a row in
  `tenant_data_keys`.
- **Legacy key**: the configured master key used by pre-G7 ciphertexts and
  by global identity fields.
- **Anchor**: a recorded `(chain_key, last_id, last_hash, row_count)` record
  captured outside the live database (backup manifest, export trailer or
  anchor file).
- **Shared host**: a host serving other applications/vhosts in addition to
  Larcombe. Its global configuration is not Larcombe's to rewrite.

## 2. Audit hash chain

### 2.1 Storage: migration `0005_g7_audit_chain`

`audit_log` already has `prev_hash bytea NULL` and `hash bytea NULL` (ADR
0003) and an append-only trigger. G7 adds:

- `audit_log.hash_key_version integer NULL` — which audit HMAC key version
  produced `hash`; `NULL` exactly when the row is unchained.
- `audit_log` check:
  - all of `prev_hash`, `hash`, `hash_key_version` are `NULL`, or
  - all are non-`NULL`, `octet_length(prev_hash) = 32`,
    `octet_length(hash) = 32` and `hash_key_version > 0`.
- Index `ix_audit_log_chain_id` on `(tenant_id, id)` already exists as
  `ix_audit_log_tenant_id_id`; add a partial global index on `(id) WHERE
  tenant_id IS NULL` for the global-chain read path.
- `audit_chain_heads` (one row per chain, created lazily):

  | Column | Type / rule |
  |---|---|
  | `chain_key` | `text PRIMARY KEY`; `'global'` or `'tenant:<uuid>'` |
  | `tenant_id` | `uuid NULL REFERENCES tenants(id)` |
  | `last_id` | `bigint NULL` |
  | `last_hash` | `bytea NULL` |
  | `row_count` | `bigint NOT NULL DEFAULT 0 CHECK (row_count >= 0)` |
  | `updated_at` | `timestamptz NOT NULL DEFAULT now()` |

  Check: `row_count = 0` means head columns are `NULL`; `row_count > 0`
  means `last_id` is non-`NULL` and `octet_length(last_hash) = 32`.
  Check: `tenant_id IS NULL AND chain_key = 'global'`, or
  `tenant_id IS NOT NULL AND chain_key = 'tenant:' || tenant_id::text`.

  RLS is enabled and forced. Policy:
  `USING (tenant_id IS NULL OR tenant_id = larcombe.current_tenant_id())`
  with the same `WITH CHECK`. This deliberately permits any authenticated
  tenant session to see the global head: the global chain contains no
  tenant data. `larcombe_app` receives `SELECT` only; the `SECURITY DEFINER`
  audit trigger advances the head. `larcombe_audit`/admin roles receive the
  head read/write grants needed by `init`/`anchors`. No `DELETE`; a guard
  trigger rejects `DELETE` and prevents `last_id`, `last_hash` or `row_count`
  from moving backwards. The head is opaque (ids/hashes/count only).
- `audit_meta` (singleton, RLS-exempt; no tenant data):

  | Column | Rule |
  |---|---|
  | `id` | `smallint PRIMARY KEY CHECK (id = 1)` |
  | `initialized` | `boolean NOT NULL DEFAULT false` |
  | `initialized_at` | `timestamptz NULL` |
  | `audit_key_version_at_init` | `integer NULL` |

  `larcombe_app` gets `SELECT` only. Migration 0005 inserts the one row and
  sets `initialized = true` only when the migration can establish that
  `audit_log` is empty: a fresh database is ready immediately, while an
  existing database with any audit row is left `initialized = false` and
  requires `larcombe audit init` (§2.4). Because the migration runs as the
  table owner and `audit_log` has forced RLS, the migration performs that
  emptiness check inside its own transaction with a temporary owner-only
  `NO FORCE ROW LEVEL SECURITY`/`FORCE ROW LEVEL SECURITY` pair (or an
  equivalent owner-only check), restoring FORCE before commit. It must not
  infer emptiness from RLS-filtered counts or planner estimates. Nothing in
  the application may set `audit_meta` directly.
- Optional `audit_anchors` (only if the implementation wants durable
  in-database anchors): append-only rows `(chain_key, last_id, last_hash,
  row_count, captured_at, source)` with `INSERT`-only grants and no update/
  delete. Anchor files in backup manifests and exports are required
  regardless; a database anchor alone is not external evidence because a
  database owner can rewrite it with the rows.
- `audit_log` trigger is changed from the generic `forbid_mutation` to
  `guard_audit_log` — a `SECURITY DEFINER` trigger owned by the migration
  role with a pinned `search_path` (see §2.4) — so the one-way backfill can
  set hashes on previously unchained rows and so the trigger, not the
  application, advances the chain head. Other append-only tables keep
  `forbid_mutation`.
- `audit_log` grants remain `SELECT, INSERT` for `larcombe_app`; there is no
  `UPDATE` or `DELETE`. The global-row insert policy and tenant RLS policy
  are unchanged.

Migration 0005 does **not** hash existing rows: it has no audit key and a
migration must not read one. Existing rows stay unchanged, all `NULL`, until
the operator runs `larcombe audit init` in a maintenance window (services
stopped; the trigger rejects unchained inserts once the migration is in
place, so old writers cannot run against the half-upgraded state).

### 2.2 Canonical row and hash

`prev_hash` and `hash` are 32-byte HMAC-SHA256 outputs.

- `GENESIS = b"\x00" * 32`.
- A chain key is `"global"` or `"tenant:<lowercase-uuid>"`.
- Canonical row input is the ADR 0003 field set:

  `id, tenant_id, actor_type, actor_id, action, target_type, target_id,
  before_json, after_json, reason, request_id, ip, user_agent, created_at`.

  Serialization is exact and versioned:

  - JSON object with sorted keys, separators `(",", ":")`, UTF-8 output,
    `ensure_ascii=False`, `allow_nan=False`;
  - `id` as an integer; `tenant_id` as canonical lowercase UUID text or
    `null`;
  - string fields as strings or `null`;
  - `before_json` and `after_json` as decoded JSON values (object/array/
    scalar/`null`), with nested object keys sorted; `null` stays `null`.
    G7 audit snapshots must not contain floating-point or other non-integer
    numbers: the audit snapshot validator rejects `float`, `Decimal` and
    non-integer numeric values, so canonicalization is exactly reproducible
    between the application and PostgreSQL JSONB. Booleans, integers,
    strings, arrays and objects are allowed. Existing rows are backfilled
    only if they satisfy this rule; a legacy row with a float fails init
    loudly for operator correction rather than being silently rounded;
  - `ip` as `str(ipaddress.ip_address(value))` or `null`; IPv4/IPv6
    compression is therefore stable and does not depend on PostgreSQL's
    inet text rendering;
  - `created_at` as UTC ISO-8601 `YYYY-MM-DDTHH:MM:SS.ffffffZ` (microsecond
    precision; PostgreSQL timestamps are microsecond precision).
- `canonical_row = json.dumps(row, sort_keys=True, separators=(",", ":"),
  ensure_ascii=False, allow_nan=False).encode("utf-8")`.
- `hash = HMAC-SHA256(audit_key[version],
  b"larcombe-audit-row-v1\n" + prev_hash + b"\n" + canonical_row)`.
- The chain key is not a separate HMAC input: the canonical row already
  contains `tenant_id` (`null` for global), and verification requires each
  row's `tenant_id` to match the chain. Moving a row between chains changes
  that field and fails authentication.
- `hash_key_version` selects the audit key version for the row. Key rotation
  changes the key used for **new** rows; old rows keep their version and are
  verified with the retained key. The previous-row hash remains a raw hash,
  so chains continue across a key-version change.

A single canonicalization helper is used by `write_audit`, `audit init`,
`verify`, `export` and tests. Golden test vectors pin the representation for
nulls, Unicode, booleans, integers, IP addresses and timestamps. The helper
fails closed on floats/NaN/Infinity, non-scalar values and any unexpected
field.

### 2.3 Writing audit rows (`write_audit`)

All application audit writes continue to call `write_audit` in the caller's
open transaction. There is no public update/delete helper.

The G7 helper:

1. Validates actor type, owner binding and snapshots exactly as today
   (the snapshot allowlist, tenant binding and email-shape rejection are
   unchanged).
2. Computes `chain_key` from `tenant_id` (`global` when `NULL`).
3. Takes the chain's transaction advisory lock:
   `pg_advisory_xact_lock(hashtextextended('larcombe:audit:' || chain_key, 0))`.
   A transaction that writes more than one chain takes locks in a fixed order
   (`global` before tenant chains) so two transactions cannot deadlock.
   The lock is held until commit/rollback; it serializes chain writes without
   blocking unrelated tenants.
4. Reads `audit_meta.initialized`. If not initialized, raises a secret-free
   `AuditChainUninitialized` error; a G7 application refuses to write audit
   rows until the operator has initialized the chain. A fresh empty database
   is auto-initialized by migration 0005; existing databases require the
   operator init in §2.4.
5. Reads the current `audit_chain_heads` row for `chain_key` and uses its
   `last_hash` (or `GENESIS` when absent/`row_count=0`) as `prev_hash`.
6. Allocates the audit id from the identity sequence with
   `nextval(pg_get_serial_sequence('audit_log','id'))`, takes
   `created_at = clock.now().astimezone(UTC)` truncated to microseconds,
   normalizes `ip`, computes `hash` and inserts with explicit
   `id`/`created_at` using `INSERT ... OVERRIDING SYSTEM VALUE` (the column
   remains `GENERATED ALWAYS`; no migration changes identity type).
7. The `guard_audit_log` trigger (SECURITY DEFINER, §2.4) verifies
   `NEW.prev_hash` against the current head, then advances the head row in
   the same statement/transaction: `last_id = id`, `last_hash = hash`,
   `row_count = previous + 1`, `updated_at = now`, `tenant_id = canonical
   tenant or NULL`. The application does not directly update the head; the
   trigger is the authority for continuity and the head update, so a buggy
   writer cannot leave rows ahead of the head.
8. Returns the inserted id.

The application-role write path uses raw parameterized SQL for both tenant
and global rows because global rows are deliberately invisible to the
tenant's SELECT policy (a `RETURNING` clause on a global insert cannot read
the row). The id is known from `nextval`, so no `RETURNING` is required.
The old `SELECT currval(...)` workaround is removed.

Because the lock is transaction-scoped and both row and head are inserted
in the caller's transaction, a rollback leaves neither. A crash after commit
leaves both; a crash before commit leaves neither. The advisory lock key is
derived from the chain key, not from a global singleton, so tenants do not
serialize against each other. The global chain is the only cross-tenant
serialization point.

`write_audit` obtains the audit key ring from a process-configured
`AuditKeyRing` (or an explicitly injected ring in tests/CLI). Every entry
point that can write audit rows must configure it: web app startup, admin
bootstrap, dispatcher/CLI, seed scripts and test fixtures. A missing ring is
a startup/doctor failure, not a reason to emit an unchained row. The current
key version and previous versions are configured as described in §2.7.

### 2.4 Chain initialisation and backfill (`larcombe audit init`)

Migration 0005 sets `audit_meta.initialized = true` for a fresh empty
database and leaves it `false` when any pre-existing audit row is present.
An existing database therefore requires the operator to stop the web and
dispatcher services and run:

`larcombe audit init --all`

using `LARCOMBE_ADMIN_DATABASE_URL` with a privileged audit-capable role
(§2.6) and the audit key ring. The command:

- requires the services to be stopped; the trigger rejects every unchained
  insert after migration 0005, so no old writer can add rows during the
  maintenance window. It refuses if `audit_meta.initialized` is already
  true (use `verify` instead);
- takes the same per-chain advisory locks (all chains, deterministic order)
  and a transaction-wide maintenance lock;
- requires every existing `audit_log` row to be unchained (all three hash
  columns `NULL`), otherwise fails with a mixed-state error rather than
  guessing;
- walks rows per chain in ascending `id` order, starting at `GENESIS`,
  computes `prev_hash`, `hash` and `hash_key_version = current audit key
  version`, and sets only those three columns through the one-way trigger;
- inserts/updates the matching chain head rows and sets
  `audit_meta.initialized = true`, `initialized_at`, and
  `audit_key_version_at_init`;
- commits as one transaction; any failure rolls the hashes, heads and flag
  back together.

The `guard_audit_log` trigger is `SECURITY DEFINER` (owner: migration role;
`SET search_path = public, pg_temp`) and is the authority for chain
continuity and head advancement:

- raises on every `DELETE`;
- on `UPDATE` rejects unless `OLD.hash IS NULL`, `NEW.hash IS NOT NULL`,
  `NEW.prev_hash`/`NEW.hash_key_version` are non-`NULL`, and the only
  changed columns are `prev_hash`, `hash`, `hash_key_version`. It does not
  check the caller by role name; the boundary is that `larcombe_app` has no
  `UPDATE` grant on `audit_log`, while the owner/audit-capable role used by
  `init` does;
- on `INSERT` always requires `audit_meta.initialized = true` and all three
  hash fields present/valid; it rejects a NULL-hash or uninitialized insert
  (there is no "legacy write" window after the migration);
- on `INSERT` reads the current head for `NEW.tenant_id`'s chain, requires
  `NEW.prev_hash` to equal `last_hash` or `GENESIS`, and advances/inserts the
  head row to `NEW.id`/`NEW.hash`/`row_count + 1` in the same transaction;
  a stale `prev_hash` or a head that does not match is rejected even if the
  application miscomputed it;
- never computes HMAC itself (the database has no audit key); verification is
  the job of `larcombe audit verify`.

`larcombe audit init` is idempotent only in the sense that a second run
after success reports "already initialized" and exits 0; it never rewrites
hashes. A fresh database is already initialized by the migration, so no
explicit init is needed before its first chained write (CI/test fixtures
configure the audit key ring and may assert the flag). On an existing
staging database the operator stops the services, runs migration 0005 and
init, verifies, then starts the G7 services. No G7 audit row is written
before init; the old G6 services are stopped before the migration so they
never encounter the initialized trigger.

### 2.5 Verification (`larcombe audit verify`)

`larcombe audit verify [--tenant <uuid|slug>] [--global] [--all]
[--anchor-file FILE] [--json] [--strict]`

- `--tenant` verifies one tenant chain; `--global` the tenant-less chain;
  `--all` every tenant chain plus the global chain. With no selector the
  command defaults to `--all` and reports the list of chains checked.
- `--tenant` may use the runtime `LARCOMBE_DATABASE_URL` with an explicit
  tenant binding (the runtime role can read its own tenant's rows/head) or
  the privileged admin URL. `--all`/`--global` require a role that can read
  all audit rows (a BYPASSRLS/superuser role) via
  `LARCOMBE_ADMIN_DATABASE_URL`; the CLI checks the connected role for
  `rolsuper`/`rolbypassrls` and rejects a runtime or other unprivileged URL
  before `--all`/`--global` verify, export, anchor or `init`. It never
  silently elevates a runtime URL, and single-tenant operations always bind
  the requested tenant. The deployment uses the dedicated `larcombe_audit`
  role (§2.6): `LOGIN NOSUPERUSER BYPASSRLS`, explicit read grants and
  audit-table writes for `init`; there is no database-superuser shell or
  sudoers path. A chain with rows but no head, or a missing/unreadable
  requested chain, fails rather than reporting an empty successful verify.
- For each chain it reads rows ordered by `id`, recomputes the canonical row
  and HMAC using the key version named on each row, and checks:
  1. `prev_hash` equals `GENESIS` for the first row, otherwise the previous
     row's `hash`;
  2. `hash` equals the recomputed HMAC;
  3. `hash_key_version` is present in the configured key ring;
  4. every row's `tenant_id` belongs to the chain;
  5. row count and highest id equal `audit_chain_heads.row_count` and
     `last_id`, and `last_hash` equals the last row's `hash`;
  6. no unchained row exists after a chained row and no partial row exists.
- A pre-G7 chain that has not been initialized, or any unchained row, is
  reported as `chain_uninitialized`/`unchained_row` and fails by default.
  `--allow-unchained` may be used only for a read-only diagnostic; it
  reports the exact unchained segment and never treats it as verified.
- An anchor file (or `--anchor-file`) contains one or more records
  `{chain_key, last_id, last_hash, row_count, captured_at}`. Verify requires
  that the chain contains the anchored row at `last_id` with `last_hash` and
  that the current head is at or after the anchor (a prefix check). This
  detects tail truncation below the anchor even if a superuser also rewrote
  or removed the head table. `--require-head` makes the anchor an exact-head
  check for a restore drill. Without an external anchor, an owner who
  truncates both rows and head is not detectable; this limitation is
  documented, not hidden.
- Exit codes:
  - `0` — every requested chain verified (and, with `--strict`, no warnings);
  - `1` — verification failed: hash/prev mismatch, missing key version,
    count/id/head mismatch, truncation, unchained rows (without the
    diagnostic flag), or anchor not contained;
  - `2` — command could not run: usage error, missing/invalid key ring,
    missing/unreadable anchor, database connection/permission error.

  The first failure is reported with chain key, row id, reason code,
  expected hash and actual hash (hashes are keyed MACs, not secrets) and the
  command exits non-zero. `--json` emits a machine-readable
  `{ok, chains:[{chain_key, rows_checked, chained_start_id, last_id,
  last_hash, anchor, first_error}...]}` document containing no row content or
  secrets; `--strict` treats warnings (e.g. an anchor for a longer chain)
  as failures.
- Direct-SQL tamper tests use a superuser/owner to disable the trigger or
  `session_replication_role`, then modify a row, delete a middle row, insert
  a forged row, or delete the tail; `verify` must detect each. A test that
  deletes the tail and the head row verifies that the external anchor, not
  the head table alone, detects the truncation.

### 2.6 Export, anchors and audit database role

`larcombe audit export --tenant <uuid|slug> --format jsonl [--output FILE]`
(and `--global`) writes chain rows in ascending id order. Each JSONL row
contains the audit columns, `chain_key`, `prev_hash` and `hash` as lowercase
hex, and `hash_key_version`. The final line is a typed trailer:

`{"type":"audit_chain_head","chain_key":...,"last_id":...,"last_hash":...,
"row_count":...,"captured_at":...}`

The export is written to stdout or a 0600 file; it never contains the audit
key, database credentials, decrypted field data or a SQL dump. The CLI
reads the chain and builds the output in memory; very large chains therefore
require memory proportional to chain size (a documented residual limitation,
not a row-by-row stream). Exporting one tenant does not include global rows.

`larcombe audit anchor [--all|--tenant|--global] --output FILE` writes the
same head metadata as an anchor file without audit rows; it is used by the
backup script and restore drill. The anchor is not a secret.
`anchor` and `export` do not require the audit key ring; `init` and `verify`
do. An explicit-chain `anchor`/`export` requires an existing head whose row
count matches the chain and fails if the head is missing or unreadable;
`anchor --all` refuses when a chain with rows has no head and checks the
expected chains rather than emitting an empty result. The backup job carries
no audit key, so its anchor capture depends on this keyless behavior.

`--all`/`--global` audit reads/writes use `LARCOMBE_ADMIN_DATABASE_URL` (a
dedicated `larcombe_audit` role URL); a single-tenant `verify`/`export`/
`anchor` may use the runtime URL with an explicit tenant binding, or the
same admin URL. `init` and any all-tenant/global operation require the
privileged URL and fail closed on an unprivileged role. The final role is
`larcombe_audit` (`LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE`),
with explicit `SELECT` on `tenants`, `audit_log`, `audit_chain_heads`,
`audit_meta`, `tenant_data_keys` and `alembic_version`, and `INSERT`/`UPDATE`
on `audit_log` and `audit_chain_heads` plus `UPDATE` on `audit_meta` for
`init`. It has no `DELETE`, no `CREATEDB`, no `pg_read_all_data` membership
and no general table-read grant beyond that explicit set. `larcombe_app`
remains the only runtime role and is never promoted for audit operations.
The audit URL and audit key ring belong in the operator-only environment
(0600), not in application logs or argv.

### 2.7 Audit key configuration and rotation

- `LARCOMBE_AUDIT_KEY` (base64 of 32 random bytes) or
  `LARCOMBE_AUDIT_KEY_FILE` (regular file mode 0600 containing the same
  base64); setting both is a configuration error.
- `LARCOMBE_AUDIT_KEY_VERSION` positive integer, default `1`.
- `LARCOMBE_AUDIT_PREVIOUS_KEYS` optional JSON object mapping integer version
  strings to base64 keys (or the equivalent `_FILE`), for verification of
  rows written under older versions. Keys are retained, never deleted, while
  any chained row references their version.
- The audit key must be 32 bytes and distinct from master, blind-index,
  session and worker-token secrets. Missing key, duplicate version, invalid
  base64/length, unknown version and a development/default audit key outside
  a local/test origin are startup/doctor failures.
- Rotation: generate a new 32-byte key; add it as the new current version
  and move the previous current key/version into the previous-key ring.
  New rows use the new version; old rows verify with their retained key.
  No rehash or chain reset is required because `prev_hash` carries the
  previous hash. Verification with a missing old key fails closed with
  "unknown audit key version"; do not re-version or rewrite old rows.
- Key files live outside the repository and web root, owned by the service/
  operator account, directory 0700, file 0600. Key material is never written
  to the database, backups, logs or audit rows.

## 3. Per-tenant encryption

### 3.1 `tenant_data_keys` and migration `0006_g7_encryption`

Table:

| Column | Rule |
|---|---|
| `tenant_id` | `uuid NOT NULL REFERENCES tenants(id)` |
| `key_version` | `integer NOT NULL CHECK (key_version > 0)` |
| `wrapped_key` | `bytea NOT NULL CHECK (octet_length(wrapped_key) = 60)` |
| `wrap_key_id` | `text NOT NULL` — KEK/master key id used for the wrap |
| `wrap_key_version` | `integer NOT NULL CHECK (wrap_key_version > 0)` |
| `state` | `text NOT NULL CHECK (state IN ('active','retired'))` |
| `created_at` | `timestamptz NOT NULL DEFAULT now()` |
| `activated_at` | `timestamptz NULL` |
| `retired_at` | `timestamptz NULL` |
| `created_by` | `uuid NULL` |

- Primary key `(tenant_id, key_version)`.
- Partial unique index `uq_tenant_data_keys_active` on `(tenant_id) WHERE
  state = 'active'` — at most one active DEK per tenant.
- Check `(state = 'active' AND retired_at IS NULL) OR (state = 'retired' AND
  retired_at IS NOT NULL)`.
- `wrapped_key` length 60 is `12-byte wrap nonce || 32-byte key + 16-byte
  GCM tag`. The wrap AAD is
  `tenant_id | "tenant_data_keys" | key_version | "wrap" | wrap_key_id |
  wrap_key_version` encoded exactly as
  `f"{tenant_id}|tenant_data_keys|{key_version}|wrap|{wrap_key_id}|{wrap_key_version}"`.
  The KEK is the legacy master key with its configured `key_id`/`key_version`;
  the `wrap_key_*` columns let a future master-key rewrap find the KEK. No
  master-key rotation is attempted or claimed at G7.
- RLS enabled and forced with the tenant policy; `larcombe_app` receives
  `SELECT, INSERT, UPDATE` only; no `DELETE`. The runtime app needs lazy
  first-key creation; `bootstrap`/CLI uses the admin URL.
- A guard trigger rejects `DELETE`, makes `tenant_id`, `key_version`,
  `wrapped_key`, `wrap_key_id`, `wrap_key_version`, `created_at` immutable,
  allows only `active -> retired` (never the reverse), and makes
  `retired_at`/`activated_at` one-way. Old
  keys are retained; they are the decryption path for existing ciphertexts.
- Migration 0006 does not generate DEKs and does not add any evidence-
  rewrite function. Existing and fresh tenants get keys through provisioning
  or lazy creation. Append-only reply evidence is never re-encrypted by the
  G7 rotation (§3.5).
- `tenant_data_keys` rows are included in database backups as wrapped
  ciphertext only. Without the master key they do not reveal data.

### 3.2 Envelope format and legacy compatibility

Existing ciphertext format (G1–G6) is `nonce (12) || AES-GCM ciphertext+tag`
with AAD `f"{tenant_id}|{table}|{column}|{row_id}"`. This format is never
rewritten in place by the upgrade and stays valid for decryption.

New tenant ciphertexts use a self-describing envelope:

```
magic        = b"LC2"                         (3 bytes; envelope v2)
key_version  = uint32 big-endian
key_id_len   = uint16 big-endian
key_id       = UTF-8 bytes (G7: "tenant-dek")
nonce        = 12 random bytes
ciphertext   = AES-256-GCM ciphertext+tag (AES-256)
```

- AAD for the envelope is
  `f"{tenant_id}|{table}|{column}|{row_id}|dek|{key_id}|{key_version}"`.
  The location binds tenant/table/column/row; the envelope `key_id` and
  `key_version` are authenticated by the AAD as well as used to select the
  key. Changing either header field fails authentication.
- Encryption uses a fresh random 96-bit nonce; AES-256-GCM; the key is the
  tenant's active DEK. Decryption parses the envelope, selects the DEK for
  `(tenant_id, key_version)` — active **or retired** — and decrypts.
- A value without the magic is treated as legacy:
  `nonce || ciphertext` under the legacy master key with the legacy AAD.
  Legacy rows keep their existing `key_id`/`key_version` columns. The
  probability of a legacy random nonce colliding with the 3-byte magic is
  negligible; a magic-prefixed value that fails envelope parsing fails
  closed rather than falling back to legacy.
- Global identity fields (`users.email_enc`, `totp_secrets.secret_enc`) keep
  the legacy format and `key_id`/`key_version` from the legacy configuration.
  They are platform identity data, not tenant data; a user can belong to
  multiple tenants and cannot have a single tenant DEK. A future platform DEK
  can wrap them without changing this envelope or the tenant table.
- Row columns `key_id` and `key_version` remain authoritative metadata for
  operators/scans/rotation: tenant-owned rows use `key_id = "tenant-dek"` and
  the DEK version; global/legacy rows use the configured legacy `key_id`.
  Decryption uses the envelope version, not the row column, but rotation and
  verification assert they agree.

### 3.3 `FieldCipher`, key provider and construction

`FieldCipher` keeps the existing `encrypt(plaintext, *, tenant_id, table,
column, row_id)` / `decrypt(value, *, tenant_id, table, column, row_id)`
signatures so the many call sites do not gain per-call key arguments.

- Constructor gains optional `key_store: TenantKeyStore | None`. The legacy
  constructor and `FieldCipher.from_settings(settings)` without a store remain
  as the legacy/test path: UUID-tenant encrypt/decrypt uses the master key in
  the legacy format; `"global"` always uses the legacy path. This preserves
  G1–G6 unit tests and makes old ciphertext readable before a store is wired.
- Runtime construction uses `build_field_cipher(settings, engine)` (or
  `FieldCipher.from_settings(settings, key_store=..., legacy_only=False)`)
  in the web app, bootstrap, CLI/seed and tests that exercise runtime paths.
  `TenantKeyStore` holds the master key, an engine/session factory and a
  bounded cache of unwrapped DEKs keyed by `(tenant_id, version)`.
- `FieldCipher.key_metadata(tenant_id)` returns `("tenant-dek", active_version)`
  for a tenant with a store, or `(legacy key_id, legacy key_version)` for
  global/legacy paths. Tenant-owned row creation (`contacts`, `messages`,
  `reply_events`) uses that reference instead of the single
  `cipher.key_id`/`key_version`. Existing global identity creation keeps
  `cipher.key_id`/`key_version`.
- `TenantKeyStore.load(tenant_id, version, create_active=False)` opens a
  short session, binds `tenant_id`, selects the key row (active for new
  encrypt, active or retired for decrypt), unwraps with the master key and
  verifies the wrap AAD. RLS is satisfied by the tenant binding. A missing
  version is an error; missing active on encrypt with `create_active` creates
  version 1 under a per-tenant advisory lock and unique constraint; a race
  re-reads the winner. A missing key on decrypt never generates a key.
- Cache entries are bounded and never cross tenants. Key rotation is an
  offline maintenance operation (§3.5); services are restarted afterwards so
  no process holds a stale "active" version. The store never logs key bytes,
  unwrapped keys or plaintext.
- Callers that currently use `cipher.key_id` when creating tenant rows are
  updated; a code review/test checks every insert into the encrypted tenant
  tables uses `key_metadata`. A runtime path that accidentally falls back to the
  legacy path for tenant rows is a finding; `larcombe doctor` cannot prove
  every call site, so tests scan rows and assert `key_id = "tenant-dek"` for
  newly created tenant data.

### 3.4 Which rows use which key

| Data | AAD tenant | Key |
|---|---|---|
| `users.email_enc` | `global` | legacy master key |
| `totp_secrets.secret_enc` | `global` | legacy master key |
| `contacts.email_enc`, `first_name_enc`, `last_name_enc`, `company_enc` | tenant UUID | tenant DEK |
| `messages.subject_enc`, `body_enc` | tenant UUID | tenant DEK |
| `reply_events.body_enc`, `from_email_enc`, `subject_enc` | tenant UUID | tenant DEK |
| `tenant_data_keys.wrapped_key` | tenant UUID (wrap AAD) | master key wrap |

Legacy rows in any tenant table keep their original ciphertext and are
decrypted through the legacy path; a row can be mixed with new rows in the
same table. `key_id`/`key_version` columns let an operator count legacy vs
DEK rows. A dry-run `larcombe keys rotate` reports those counts; the upgrade
does not force an immediate rewrite of all historical ciphertext.

### 3.5 Provisioning and rotation

**Provisioning.**
- Lazy creation on first tenant-owned encryption (or a first `admin`/
  bootstrap call) creates version 1 as `active` with a random DEK, wrapped
  under the master key. Fresh tenants therefore work without a separate
  migration step; fresh CI works with the same path.
- `larcombe keys init --tenant <id|slug>|--all` is an optional eager
  provisioning command for operators who want the key present before traffic.
  It is idempotent and never replaces an existing active key.
- The runtime app role can create its own tenant's key through RLS; the
  wrapping master key is in process memory, never in the database.

**Rotation CLI.**

`larcombe keys rotate --tenant <uuid|slug> [--dry-run] [--resume] [--batch N]`
and `--all`. A normal invocation always advances to the next key version
(v1→v2, v2→v3, ...): it creates the next active DEK, retires the previous
active key and moves mutable rows to the new version. `--resume` instead
continues an interrupted run on the current target active key without
creating another version; it requires an existing active key and is
idempotent when no rows remain. A plain rerun after an interruption is
therefore a new rotation, not a resume; operators use `--resume` to finish
the interrupted target. `--dry-run` reports counts by table/current version
and writes nothing (it creates no key and rotates no row). It uses
`LARCOMBE_ADMIN_DATABASE_URL` as the owner/migrator
(NOSUPERUSER, subject to RLS; it binds each tenant before selecting/updating
that tenant's rows) and refuses the runtime role. Services for the affected
tenant(s) are stopped for the maintenance window; the runbook requires a
backup before rotation.

Algorithm:

1. For a normal rotation, verify the tenant has one active DEK and create the
   next version as active while marking the previous active `retired` in one
   transaction. For `--resume`, verify the active key exists and use it as
   the target without creating another version. The retired key remains
   available to decrypt existing rows; its wrapped key is never changed or
   deleted.
2. Re-encrypt the mutable tenant-owned field-encrypted columns to the new
   active version: `contacts` (`email_enc`, `first_name_enc`, `last_name_enc`,
   `company_enc`) and `messages` (`subject_enc`, `body_enc`) in bounded
   batches ordered by primary key. Each row is decrypted with its own
   envelope (or legacy master path), re-encrypted with the target version,
   updated together with `key_id`/`key_version`, and verified by decrypting
   the new value before commit. `--dry-run` reports counts by table and
   current key version and writes nothing.
3. **`reply_events` immutable evidence is deliberately not re-encrypted in
   G7.** Its append-only trigger forbids logical or ciphertext updates.
   Existing replies remain decryptable under their creation DEK version (or
   the legacy master key), and all new replies use the active DEK. Every
   DEK version that still has `reply_events` rows is retained as `retired`;
   rotation never drops or replaces those keys. `--dry-run` and the rotation
   summary report the retained immutable row counts per version. This is the
   chosen G7 scope; there is no owner-only evidence
   rewrite function at G7. A future archival re-encryption would need its
   own approved design and would still have to preserve the evidence chain.
4. After all mutable rows for the tenant verify under the new version (the
   immutable reply rows remain readable under their retained versions), the
   rotation is complete.
   Old keys remain `retired` forever (or until a separately approved
   archival decision); they are the rollback/read key. Rows already on the
   target active version are skipped, so `--resume` is idempotent when the
   run already finished; a normal rerun intentionally advances to the next
   version and migrates the rows to it.
5. Failure mid-run is safe: both key versions exist and every ciphertext has
   its own envelope, so rows remain readable. Rerun with `--resume` to
   continue on the interrupted target key; a plain rerun creates yet another
   active version, which is also safe but leaves an extra retained retired
   key. Rollback before completion is either `--resume`/a rerun or restoring
   the pre-rotation backup; there is no destructive in-place downgrade.
   `--all` performs the same process tenant by tenant and continues/reports
   failures per tenant.

New writes during a maintenance window are blocked by the stopped services;
the runbook forbids running rotation against a live writer. If an operator
nevertheless does, any row written under the other version is still
decryptable and a rerun catches it; the final verification reports residual
counts. No key is ever deleted by rotation.

**Master key.** Rotation of `LARCOMBE_MASTER_KEY` itself (rewrapping every
DEK and the global legacy rows) is not a G7 operation. The master key must be
retained in separate custody for the lifetime of the data. A future change
can use `wrap_key_id`/`wrap_key_version` and a rewrap command; G7 does not
claim that command. Changing the master key without rewrap makes DEKs and
legacy rows unreadable; the runbook says so.

### 3.6 Blind-index key and versioning constraints

The blind index remains a separate HMAC-SHA256 key, never equal to the
master, audit or session/worker secrets. It is configured as
`LARCOMBE_BLIND_INDEX_KEY` / `LARCOMBE_BLIND_INDEX_KEY_FILE`; the deployment
may record a key-version label in the environment
(`LARCOMBE_BLIND_INDEX_KEY_VERSION`) for operator inventory, but no hash output
is changed.

G7 deliberately does **not** rotate the blind-index key in place:

- every `email_hash` column is an unversioned lowercase-hex HMAC value used
  in unique indexes, tenant lookups and audit snapshots;
- ledger keys are `e:<email_hash>` for free-mail/non-corporate recipients and
  corporate `d:` keys plus alias-class keys are derived alongside them;
- consents, holds, never-mail rows, marks, reply events and audit/evidence
  rows reference those values. A new key would make every old hash lookup
  fail and would split the ledger unless every row were rehashed in a
  coordinated, externally visible migration.

Changing the blind-index key therefore requires a separate offline reindex
project (read old key, compute new hashes for every relevant table/ledger
key, verify uniqueness and rewrite affected audit/evidence references); it
is not part of G7 and is not safe to improvise. The key must be backed up
separately and restored with the database: losing it loses exact-email
lookup and the linkage of existing ledger rows, even if ciphertext is
intact. The guard/doctor verifies presence, length, distinctness from the
master/audit secrets and file permissions; it does not offer a false
"rotation" button. If a versioned hash/dual-write design is later approved it
must carry the version in the stored value and migrate all dependants in one
approved change; G7 does not add half a scheme.

### 3.7 Key files, dev-key guard and key recovery

- Each of master, blind-index and audit keys accepts either the environment
  variable or a `_FILE` path (`LARCOMBE_MASTER_KEY_FILE`,
  `LARCOMBE_BLIND_INDEX_KEY_FILE`, `LARCOMBE_AUDIT_KEY_FILE`); setting both
  forms for one secret is an error. The file is base64/ASCII text with a
  trailing newline allowed, a regular file (not a symlink to an untrusted
  target), mode `0600` (no group/world bits), owned by the service/operator
  account, outside the web root and repository. The loader resolves and
  checks the path and mode before reading; errors name the setting/path, not
  the value.
- `LARCOMBE_KEY_ID` / `LARCOMBE_KEY_VERSION` identify the legacy/global key.
  In non-local deployment (`LARCOMBE_ORIGIN` is not loopback and the
  deployment is not explicitly test/local), the default `dev-key-1`, test
  key IDs, and known development/test key bytes are refused at startup and
  by doctor. A local loopback/test origin may use deterministic test keys.
  There is no non-local bypass environment variable; staging/production must
  use generated keys and a real key id.
- Distinctness: master, blind-index and audit keys must be pairwise
  different as decoded 32-byte values; session and worker-token secrets must
  differ from them. Secrets are `SecretStr`/file-loaded and never appear in
  repr, logs, error text, command lines or `doctor --json` detail.
- Key recovery is separate from database backup: store the master, blind
  index and audit keys (and the age/GPG backup private key) in different
  custody from the database and its backups. The database backup contains
  encrypted field values and wrapped DEKs; restoring it without the master
  key yields unwrapped inaccessible data; restoring keys without a database
  yields no ledgers, audit or one-shot history. Losing the audit key ring
  makes old chained audit rows unverifiable; losing a retired DEK makes rows
  encrypted under it unreadable even if they were not yet rotated. The
  runbook gives the recovery checklist; keys are never "recovered" from the
  database or a backup.

### 3.8 Raw-data checks

The G7 raw-data scan test creates known plaintext values (contact names,
email addresses, message subject/body, reply body/from/subject) in at least
two tenants and asserts that raw SQL over every encrypted column, the
wrapped-key column and the audit snapshots does not contain the plaintext.
It also asserts the two tenants' DEKs/wrapped keys differ and that moving a
ciphertext between tenants, rows or columns fails authentication. This test
is separate from the existing API-level tests and runs against real
PostgreSQL as the app role.
The backup/restore test additionally asserts that the encrypted dump has no
plaintext prefix/trailer and repeats the raw scan on the restored database;
the dump is ciphertext before it is published.

**Reply metadata caveat.** `reply_events.headers_json` (the allowlisted
`Message-ID`, `In-Reply-To`, `References`, `Auto-Submitted`, `X-Autoreply`,
`Precedence`, `X-Msg-Ref` values) and `provider_message_id` are provider
metadata, not field-encrypted columns. A `Message-ID` or reference can
contain `@`, a domain or an email-like local part; `messages.provider_message_id`
is our generated `<uuid@tenant-domain>` value. These values are never
written to audit snapshots or logs, and G7's raw scan/review explicitly
includes them (the scan must not falsely claim every `@`-bearing column is
encrypted). They are retained for reply matching/deduplication and evidence
and are documented as accepted provider metadata at G7; if the product
classifies Message-ID domains as personal data, a future migration must
store a keyed digest for dedupe/matching plus an encrypted raw value (with
the same evidence/immutability rules). G7 does not silently delete or
rewrite reply evidence for this.

## 4. Deployment hardening

### 4.1 Shared-host shape and service account

The reference host is a shared Linux host with multiple co-hosted sites,
vhosts and database clusters. G7 must be additive:

- Do not edit the global nginx configuration or other sites' vhosts. Add a
  Larcombe-only include/snippet and a small limits include; back up the
  snippet before editing; validate with `nginx -t`; reload (not restart) the
  shared nginx; keep a timed automatic revert while testing. A global
  directive change or restart is prohibited because of the co-hosted blast
  radius.
- Application checkout, virtualenv and web assets are readable by the
  service account but not writable by it. Configuration and keys are outside
  the web root and repository. Logs are the only app-writable directory in
  the hardened web unit.
- The repo systemd units use two generic dedicated unprivileged accounts
  (`larcombe` and `larcombe-backup` in the examples); the host operator may
  adapt names to local policy. Moving from a shared host account to the
  dedicated accounts is part of the G7 host rollout. `larcombe` has no sudo
  and no shell login and runs the web and dispatcher units only, with
  `NoNewPrivileges=true`, an empty `CapabilityBoundingSet=` and the
  hardening in §4.2. `larcombe-backup` is a separate no-login/no-sudo
  account that owns the backup/work directories, the 0600 backup environment
  and the public-only backup GPG keyring and runs backup and restore; it is
  added to the `larcombe` group read-only only so it can execute the
  installed CLI for keyless anchor capture. Neither service account has a
  sudoers entry.
- Environment directory mode `0750`, env file mode `0600`; directory owner
  appropriately restricted; systemd reads `EnvironmentFile` as root before
  dropping privileges. Key files `0600` (service/operator account); backup
  directory `0700`; backup files `0600`. No `.env`/`app.env` copies exist in
  backups, logs or the web root. A stale copy (including one left by an
  earlier deployment) is removed and, if it could have been read by an
  unintended party, every secret in it is rotated as an incident.
- Disk capacity and `/tmp`: shared hosts may mount a small tmpfs `/tmp`;
  dumps, restores, GPG temporary files and key material must use a root-disk
  work directory (mode 0700), never `/tmp` and never the web root. The backup
  work directory is on the same filesystem as the backup destination; restore
  uses a separate root-disk restore work directory outside `BACKUP_LOCAL_DIR`
  so a decrypted plaintext dump is never created inside the backup
  directory. Check free space before dump and restore.

### 4.2 systemd units

The generic web unit keeps `Type=exec`, unprivileged `User=/Group=`,
`WorkingDirectory`, `EnvironmentFile`, loopback bind (`127.0.0.1:8000`),
`UMask=0027`, `NoNewPrivileges=true`, `PrivateTmp=true`,
`ProtectSystem=strict`, `ProtectHome=true`, and `ReadWritePaths` limited to
the log directory (the web process needs no database or key writes). The
dispatcher one-shot unit keeps its timer-driven invocation, loopback database
use, same account, and only its optional log directory writable. G7 adds,
where the host's systemd supports them without breaking Python/psycopg/SSL:

- `ProtectKernelTunables=true`, `ProtectKernelModules=true`,
  `ProtectControlGroups=true`, `ProtectClock=true`, `ProtectHostname=true`,
  `ProtectKernelLogs=true`, `RestrictSUIDSGID=true`, `LockPersonality=true`,
  `PrivateDevices=true`, `CapabilityBoundingSet=` (empty), `RestrictNamespaces`
  and `RestrictRealtime=true`;
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (the app talks to
  loopback Postgres/HTTP and local Unix sockets; do not include netlink
  unless the runtime needs it);
- `SystemCallFilter=@system-service` plus architecture defaults, or the
  host's approved equivalent; verify Uvicorn, psycopg, OpenSSL and the
  dispatcher start under it;
- `UMask=0027`, `TimeoutStopSec`, restart policy and log paths unchanged.

`MemoryDenyWriteExecute` is not enabled by default: Python/C extensions and
OpenSSL can require executable mappings. `ProtectProc`/`ProcSubset` may be
added only after a smoke test. There is no root backup helper and no sudoers
file. The backup timer/service runs as the dedicated no-login/no-sudo
`larcombe-backup` account with its own 0600 environment,
`NoNewPrivileges=true`, an empty `CapabilityBoundingSet=` and the compatible
hardening above (including `ReadWritePaths` for the backup/work directory and
read-only access to the installed app/venv/CLI); it does not share the app
environment file. The web and dispatcher units run as `larcombe` with
`NoNewPrivileges=true` and the hardening above. The repo units remain generic
and contain no host-specific account or path.

### 4.3 nginx

Larcombe is mounted at a configurable root path (`ROOT_PATH`, e.g.
`/larcombe`). All locations below are shown relative to that root; the
public URLs remain `https://<canonical-host><ROOT>/u/<token>` and the
application sees the stripped `/u/<token>`. nginx must strip `<ROOT>` before
forwarding for `/u/`, the portal (`/`), `/api/v1/` and `/healthz`, with
`X-Forwarded-Prefix <ROOT>` passed for URL generation. Passing
`<ROOT>/u/...` unchanged is incorrect: the app's middleware IP-allowlist
exemption and its routes are keyed on `/u/...`, so public traffic would be
treated as admin-only portal traffic. The one exception is
`^~ <ROOT>/static/`: it preserves the `<ROOT>` prefix because the app's
`StaticFiles` mount at `/static` under URL `root_path` only matches when the
raw upstream path includes the prefix (host smoke: a stripped `/static/...`
returns the app's 404, while the prefixed path returns 200 for an
admin/loopback client). PortalMiddleware checks the raw path, and the
static location is admin/loopback-only, so this does not widen access.

Required Larcombe-only locations:

1. **`^~ <ROOT>/u/` — public unsubscribe capability.** No `allow/deny`
   restriction (explicitly `allow all;` so it does not inherit the portal
   allowlist). Proxy to the app with the prefix stripped, preserving the
   token in the path. Permit only GET and POST (`limit_except GET POST
   { deny all; }`; HEAD remains implicit for GET). `limit_req
   zone=larcombe_u burst=10 nodelay;` (`limit_req_status 429`) and
   `client_max_body_size 16k`. The app's public
   CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, robots
   header, frame/nosniff headers are preserved. No third-party assets or
   `Referrer-Policy` widening are added here. The token-scoped theme/style
   and any public logo asset are served under the same public location.

   **Public page must be self-contained under `<ROOT>/u/`.** Because
   `/static/` is not public in G7, the public unsubscribe template must not
   reference `/static/css/style.css` or a `/static/`-only logo. G7 updates
   the public base template/theme route so the needed base + tenant styles
   are served from `<ROOT>/u/` (merge the public base CSS into the token
   theme route, or add a capability-scoped public stylesheet), and any
   tenant logo used on that page is served through a capability-scoped
   `<ROOT>/u/...` route (or omitted). The G7 public-page test loads the
   page with `/static/` denied to an anonymous client and confirms it renders
   with its styles; this is an explicit change to the G6 public template.
2. **`^~ <ROOT>/static/` — admin/loopback-only static assets.** Same-origin
   read-only app assets for the authenticated portal (CSS/JS), not for the
   public unsubscribe page. `allow <admin CIDRs>; allow 127.0.0.1; allow ::1;
   deny all;`, no directory listing, no repository/secrets exposure. Proxy
   with the `<ROOT>` prefix preserved (`proxy_pass http://127.0.0.1:8000;`)
   so the `StaticFiles` mount under `root_path` matches; the location's
   admin/loopback allowlist is the access gate, and `/static/` is never
   public in G7.
3. **`= <ROOT>/healthz` — admin/loopback-only minimal health response.**
   Only the health endpoint; it must not include version, configuration,
   database or credential detail beyond the existing minimal response.
   Same admin/loopback allow rule; external monitoring must be on the
   allowlist.
4. **`^~ <ROOT>/api/v1/` — tenant worker API, restricted to admin + worker
   CIDRs.** `allow <admin CIDRs>; allow <worker egress CIDRs>; allow
   127.0.0.1; allow ::1; deny all;`. It is **not public**. The operator adds
   every tenant Sender App egress IP/range to the worker allowlist; staging
   uses loopback/allowlisted test clients. Authentication remains the
   worker bearer token, the per-token tenant IP allowlist and the rate limit
   in the app. nginx sets a modest body limit (e.g. 128k, above the app's
   64 KiB cap), proxies with the real client IP and does not cache. A
   tenant whose Sender App moves to a new egress IP must be added by the
   operator; dynamic/public Sender App access is not provided at G7.
5. **`^~ <ROOT>/` — portal and all other paths.** `allow <admin CIDR>;
   allow 127.0.0.1; allow ::1; deny all;` with the operator-supplied admin
   addresses. This includes login, settings, replies, follow-ups, audit UI
   and any non-public route. The app's `ADMIN_ALLOWED_IPS` is the second,
   application-level enforcement; both must agree. The actual admin
   addresses are owner-supplied deployment values and are not written into
   this public ADR/repository; the host snippet and 0600 environment file
   carry them. A request from a non-allowed address is refused at nginx and,
   if it reaches the app, refused by the app.
6. **HTTP to HTTPS** for the Larcombe canonical host only; do not redirect
   other hostnames or add a `default_server` to a shared vhost. If the
   shared host needs a default server, leave the existing one untouched.

The `limit_req_zone $binary_remote_addr zone=larcombe_u:10m rate=20r/m;` is
defined in an `http`-context `conf.d/larcombe-limits.conf` (new file only),
not in the global vhost. Existing global `client_max_body_size 100M` and
existing rate-limit zones are not changed; the per-location body limits and
zone are additive. No `limit_req` is applied to authenticated admin or
worker routes beyond the app's own limits. Proxy headers for Larcombe:

- `X-Forwarded-For` must be **overwritten** with `$remote_addr` (not
  `$proxy_add_x_forwarded_for`) so a client-supplied header cannot poison the
  app's trusted-proxy parse; `X-Real-IP`, `X-Forwarded-Proto` and
  `X-Forwarded-Host` are set consistently. `proxy_redirect off`; no caching
  of authenticated or public-capability responses; `proxy_http_version 1.1`.
- `TRUSTED_PROXY_IPS` in the app is the loopback nginx address(es) only.
  nginx is the only trusted hop; the app's client IP resolver must never see
  an untrusted forwarded chain.
- Security headers set by the app are not duplicated or widened by nginx.
  The shared vhost may add server-level headers for other sites; Larcombe
  locations use a location-level `add_header` block so inherited shared
  headers do not conflict with the app's `Referrer-Policy`, CSP,
  `Cache-Control` or `X-Robots-Tag`. The public `/u/` location hides the
  upstream security headers and re-adds the HTML values
  (`default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self';
  form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`); the portal hides and re-adds
  `Cache-Control`/`X-Robots-Tag` while the app's CSP and referrer policy pass
  through. The `/u/` location selects its CSP by upstream content type
  through the `$larcombe_u_csp` map defined with the rate-limit zone in
  `larcombe-limits.conf` (installed alongside the snippet): HTML pages and
  nginx-generated 429/error responses (no upstream content type) get the
  public page CSP above, while `text/css` (theme CSS) gets `default-src
  'none'`. The app's theme CSS response omits nosniff/frame headers, so
  nginx adds nosniff and frame-deny uniformly. The deployment smoke test
  checks the public `/u/` page and theme CSS headers plus the portal
  headers.
- HSTS is set for the Larcombe host only if Larcombe owns the hostname (all
  paths on it are HTTPS) or the product owner confirms co-hosted paths are
  all HTTPS; a host-wide HSTS on a shared HTTP site would break co-hosted
  sites and is not enabled by default.
- `nginx -t` must pass before reload; reload only, never restart the shared
  service. Keep a backup of the pre-change snippet and a timed automatic
  revert for staged tests.

### 4.4 Cloudflare, real IP and proxy modes

If the Larcombe hostname is behind a CDN/reverse proxy (for example a
Cloudflare-proxied DNS record):

- where host/firewall policy permits, the origin accepts 443 only from the
  CDN's published ranges or uses authenticated origin pull. On the shared
  host, firewall rules are not changed in G7 (port 443 remains shared); a
  direct-origin request must still pass the same nginx portal/worker
  allowlists and application authentication, so it is not a bypass around
  the portal allowlist. The residual direct-origin exposure is recorded for
  the owner;
- nginx uses the CDN's real-IP module (`CF-Connecting-IP` /
  `real_ip_recursive` with the CDN ranges) and upstream proxies only from
  those ranges; `$remote_addr` at nginx is then the real visitor;
- nginx overwrites `X-Forwarded-For` with `$remote_addr` as in §4.3; the app
  trusts only loopback nginx. Do not also configure `TRUSTED_PROXY_IPS` with
  public CDN ranges; that would let direct clients spoof headers;
- if Larcombe is not proxied by a CDN, none of the CDN headers (`CF-Connecting-IP`
  etc.) are trusted; clients connect directly and nginx uses the socket
  address.

The canonical browser host must be one hostname: `LARCOMBE_ORIGIN` and
`LARCOMBE_RP_ID` must match it, and the other spelling (apex vs `www`)
redirects to it. A staging configuration with an apex origin/RP but a `www`
HTTP redirect is corrected before G7 sign-off; otherwise WebAuthn/session
origin checks can fail inconsistently.

### 4.5 Firewall and PostgreSQL

- Do not make port 443 admin-only: the host serves the public `/u/`
  capability and co-hosted sites. Admin restriction is at the Larcombe
  portal location (nginx) and the app allowlist, not by closing shared 443.
- Port 8000 (Uvicorn) binds loopback only. PostgreSQL listens on loopback
  and/or a private interface only; 5432 is never public. Existing host
  firewall rules for other services are not changed; a pre-check records
  that 8000/5432 are not internet-reachable and that 80/443 are the only
  Larcombe-relevant inbound ports.
- `larcombe_app` has `NOSUPERUSER`, `NOBYPASSRLS`, no table ownership and
  no DDL. The migration owner is `NOSUPERUSER`/`NOBYPASSRLS` as well; it is
  used for Alembic, bootstrap and tenant DEK rotation and is subject to
  forced RLS. It is never used for a full dump or all-chain audit read: a
  dump as the owner fails part-way at `audit_log` and can leave a partial
  file.
- There is no `deploy/sudoers.example`, no database-superuser sudoers entry
  and no `postgres` shell. Backup and restore connect directly through libpq
  as the dedicated `larcombe_backup` database role: `LOGIN NOSUPERUSER
  CREATEDB BYPASSRLS`, member of `pg_read_all_data` and with read-only
  table/sequence grants for `pg_dump` and restore checks. It has no table
  writes on the live database; `CREATEDB` is used only for fresh
  `larcombe_restore_*` drill databases, which it owns. Audit and doctor
  privileged reads use `larcombe_audit`: `LOGIN NOSUPERUSER BYPASSRLS
  NOCREATEDB NOCREATEROLE`, with explicit `SELECT` on `tenants`,
  `audit_log`, `audit_chain_heads`, `audit_meta`, `tenant_data_keys` and
  `alembic_version`, plus `INSERT`/`UPDATE` on `audit_log` and
  `audit_chain_heads` and `UPDATE` on `audit_meta` for `init`. It is not a
  member of `pg_read_all_data`, has no `DELETE` and no `CREATEDB`.
- Database credentials are supplied through a 0600 `PGPASSFILE` or protected
  `PG*` environment/`BACKUP_DB_URL` parsed into the environment, never in
  argv or logs. `backup.sh` rejects a non-empty `BACKUP_SUDO` and
  `restore.sh` rejects a non-empty `RESTORE_SUDO`; neither script has a sudo
  path. The target database name is derived
  from `BACKUP_DB_NAME`/`PGDATABASE`/`BACKUP_DB_URL`/
  `LARCOMBE_ADMIN_DATABASE_URL` and conflicting values are refused.
  `scripts/setup_app_role.sql` creates/refreshes all three roles and resets
  the exact grants for every G1–G7 table and sequence; migrations grant
  conditionally when a role already exists. Scripts fail closed on any
  non-zero `pg_dump`/`pg_restore`.

### 4.6 Staging-safe rollout and owner inputs

Before the G7 host checkpoint the product owner/operator confirms:

- the product owner has supplied the portal/admin IP addresses and the
  operator supplies the worker egress IPs/CIDRs permitted at nginx for
  `/api/v1/` (tenant worker IPs are still enforced per token in the app).
  The actual admin addresses are kept out of this public ADR/repository;
  they are placed in the host snippet and 0600 env and mirrored into
  `ADMIN_ALLOWED_IPS` from the same owner-approved list;
- the canonical browser hostname and confirmation that its TLS certificate
  covers it;
- the GPG backup keypair generated on the host, the public-key fingerprint
  used as the recipient, and custody of the private key (0600, outside the
  backup directory, handed to the owner for offline custody; restore uses a
  separate copy/keyring);
- the configurable backup destination: a customer-defined local directory
  and/or remote `rsync`/`scp`/`sftp` destination with username, auth key
  (and optional password via a safe helper if available), copies/retention,
  schedule time and backup type. The staging host has no remote destination
  supplied; it runs an encrypted local backup and validates restore, and
  records remote destination as owner-configurable for production;
- the two no-sudo OS accounts (`larcombe` for web/dispatch and
  `larcombe-backup` for backup/restore), the three database roles
  (`larcombe_app`, `larcombe_audit`, `larcombe_backup`) provisioned by
  `scripts/setup_app_role.sql` with 0600 `PGPASSFILE`/protected environment
  credentials, and removal of any stray secret copy. No sudoers file or
  database-superuser/postgres shell is created;
- a separate root-disk restore work directory outside `BACKUP_LOCAL_DIR`
  (0700, owned by `larcombe-backup`) and 0600 restore GNUPGHOME/passphrase
  files for drills.

If an input is unavailable, the G7 host checkpoint is blocked; the default
is not left open. Staging may temporarily retain an open allowlist only
while testing and must close it before sign-off; this is recorded as an
exception, not silently accepted. No global nginx, firewall or PostgreSQL
configuration changes are made as part of the G7 rollout; only the
Larcombe-only includes, units, roles, keys and application configuration
are added.

## 5. `larcombe doctor`

`larcombe doctor [--json] [--strict]` is a read-only control-plane check
(separate from the existing `larcombe-sender doctor`). It exits
non-zero for failures and never prints secrets. It checks, where applicable:

- **Configuration/identity**: origin is HTTPS outside loopback, RP ID
  matches origin, root path valid, cookie secure, session secret length,
  worker-token secret dedicated/recommended, no dev/test key ID or known
  dev key bytes outside a local/test origin.
- **Keys**: master, blind-index and audit keys present, decodable 32 bytes,
  pairwise distinct and different from the session/worker secrets, from
  env/file, file mode 0600 and outside web root, audit key version/previous
  ring valid; a missing origin is not treated as local and dev/test key IDs
  or known weak dev key bytes are refused outside a local/test origin.
  Errors name the setting, not the value.
- **Database**: runtime URL connects and `assert_runtime_role` passes
  (non-superuser, non-BYPASSRLS, not the table owner); migration revision
  matches the code's Alembic head and is read with the privileged
  `larcombe_audit` URL (which grants `alembic_version` read); the privileged
  audit/admin URL connects; RLS is enabled/forced on the tenant tables;
  required G7 tables exist. Tenant DEK status (missing active DEK, malformed
  wrapped-key length) is checked through that privileged URL; a tenant with
  no active DEK yet (lazy creation) is a warning, so strict sign-off requires
  provisioning DEKs (`larcombe keys init --all`) or accepting the warning.
  It never mutates schema or data.
- **Audit**: `audit_meta.initialized` true; chain heads exist for chains
  that have rows; verify (`audit verify --all`) succeeds using the
  `larcombe_audit` BYPASSRLS URL and the audit key ring; an unprivileged or
  tenant-invisible URL, uninitialized chain or missing key is a failure, not
  a warning, for production.
- **HTTP/TLS**: origin health endpoint answers with the expected minimal
  response; certificate expiry is at least 21 days (warning below 45,
  failure below 21 or handshake failure); HTTPS certificate verification is
  not disabled. This is a loopback/local check and does not bypass the
  admin allowlist.
- **IP/access config**: `ADMIN_ALLOWED_IPS` is non-empty and not a wildcard
  (`0.0.0.0/0`, `::/0`) in production; trusted proxies are loopback/known
  proxy addresses; root path/allowlist categories are coherent. Doctor does
  not parse the installed nginx snippet; `/u/`, portal/static/health/API
  allowlists, prefix stripping and headers are verified with the host's curl
  smoke tests.
- **Filesystem**: app/venv/env/log directories have safe ownership/modes;
  the app env file is 0600 and owned by the service/operator account; key
  dir is 0700; backup dir is 0700 and contains no stray env/key copies;
  optional `LARCOMBE_ENV_FILE` (0600) and `LARCOMBE_KEY_DIR` (0700) checks
  run when those operator variables are set; free disk on the app/backup
  filesystem is at least 10 GiB (warning below, failure below a configured
  minimum).
- **Backups**: latest successful manifest exists, is less than 26 hours old,
  references a non-empty encrypted file, checksum matches, manifest records
  a configured GPG recipient and an audit anchor; the manifest's configured
  destination type is informational and doctor checks only the local backup
  directory. If `RESTORE_GNUPGHOME` is supplied, doctor decrypt-tests the latest
  ciphertext; otherwise it reports "not decrypt-tested" (a warning, which
  `--strict` turns into a failure — a strict-green staging check needs a
  temporary operator restore keyring). Backup directory permissions and
  partial-file absence are checked. Missing/failed/partial backup is a
  failure for G7 sign-off. Doctor checks the local backup directory; remote
  destination status (`*.remote.json`)/off-host copies are not proven by
  doctor and are reviewed/alerts observed separately. A local-only staging
  configuration with no remote destination is an owner-configurable
  exception, not silent success for a required remote copy.
- **Services**: `larcombe-web`, `larcombe-dispatch.timer` and
  `larcombe-backup.timer` are active (where systemd is available); a
  missing/inaccessible systemd query is a warning in containers/local runs
  and a failure on the reference host. The Uvicorn port is loopback-only; a
  readable Postgres/connection config is reported without credentials.

Statuses are `pass`, `warn`, `fail`; checks are individual and named in the
JSON. Exit codes: `0` = no failures (warnings allowed; `--strict` treats
warnings as failures); `1` = at least one failure; `2` = the doctor could
not run (bad arguments, import/config exception, inability to produce a
report). The JSON contains setting names, paths, status codes and safe
detail only; secrets, connection passwords, key bytes, tokens and full
connection URLs are redacted. The command never writes files or database
rows (apart from read-only queries); it may perform the HTTPS health/TLS
probe and backup checksum read. `--strict` is used for the all-green G7
checkpoint.

## 6. Backups, restore and recovery

### 6.1 Encryption tool choice

G7 uses **GPG** for backup encryption on the reference host because a modern
GPG is available and no age tool/key is provisioned; the script is written so
that an age backend can be added without changing the manifest format, but
G7 acceptance tests and the runbook use GPG. Requirements:

- a dedicated backup encryption key pair generated on the host; the public
  key/fingerprint is pinned on the host (`BACKUP_GPG_FINGERPRINT`), the
  private/decryption key is exported to a 0600 file outside the backup
  directory and outside the application/web root and handed to the owner
  for offline custody (the host copy is removed or restricted to the
  operator's restore keyring according to policy); it is not stored in the
  application directory, database or any backup;
- `GNUPGHOME` is 0700; host keyring contains the public key only (plus any
  operator-approved key material); no passphrase is passed on a command
  line, in argv, environment logs or shell history;
- `gpg --batch --yes --trust-model always --cipher-algo AES256 --recipient
  <fingerprint> --output <partial> --encrypt <dump>` (AES-256; GPG's
  integrity protection). The recipient fingerprint is validated before use;
  unknown/expired keys fail the backup.
- The restore host/operator uses a separate GNUPGHOME with the private key;
  automated restore tests use an ephemeral test key, never a real key.

If an operator chooses a different approved encryptor later, it must provide
authenticated encryption, a pinned recipient/identity, no secret in argv and
the same atomic/manifest/checksum rules. The G7 contract is the encrypted
artifact + manifest + anchor, not the tool name.

### 6.2 `scripts/backup.sh`

Generic repository script, configured only from the dedicated 0600
`larcombe-backup` account environment file (not the app env copy):

- `BACKUP_LOCAL_DIR` (customer-defined absolute directory; default
  `/opt/larcombe/backups`; mode 0700) and `BACKUP_WORK_DIR` (root-disk, mode
  0700, same filesystem/space-checked, not `/tmp`). An existing customer
  backup directory may be used: Larcombe writes its own timestamped
  encrypted files/manifests there and retention considers only
  manifest-referenced Larcombe filenames; unrelated/other-application
  backups in that directory are never modified or deleted. Off-host copy
  reads the new encrypted file from this directory;
- direct libpq database dump/restore as the dedicated `larcombe_backup`
  database role (`LOGIN NOSUPERUSER CREATEDB BYPASSRLS`, read-all for
  `pg_dump` and restore checks, no table writes on the live database); no
  sudo, no sudoers entry and no superuser shell. The owner role `larcombe`
  is never used for a dump (it fails on forced-RLS `audit_log` and can
  leave a partial file). `backup.sh` rejects a non-empty `BACKUP_SUDO` and
  has no sudo path; credentials come from a 0600 `PGPASSFILE` or protected
  `PG*` environment/`BACKUP_DB_URL` parsed into the environment and are
  never passed in argv, logged or copied into the app env. Connection
  identity/database is read from the 0600 backup env, never app.env; the
  database name is derived from `BACKUP_DB_NAME`/`PGDATABASE`/
  `BACKUP_DB_URL`/`LARCOMBE_ADMIN_DATABASE_URL` and conflicting sources are
  refused. `PG*` settings are inherited/forwarded (`BACKUP_PGHOST` maps to
  `PGHOST`); the script runs as the no-login/no-sudo `larcombe-backup` OS
  account, never as the web account;
- `BACKUP_GPG_FINGERPRINT` and `GNUPGHOME`; `BACKUP_RETENTION_COUNT` (number
  of recent Larcombe backups kept; default 14) and optional
  `BACKUP_RETENTION_DAILY=14`, `_WEEKLY=8`, `_MONTHLY=3`; `BACKUP_TIME_UTC`
  (default `02:15`; the installer/drop-in renders `OnCalendar`);
  `BACKUP_TYPE=full` (G7 supports full custom `pg_dump -Fc` only; reject
  unknown types); `BACKUP_ENCRYPTION=gpg`;
- destination: `BACKUP_DESTINATION_TYPE=local|rsync|scp|sftp` (or both local
  plus remote), `BACKUP_REMOTE_HOST`, `BACKUP_REMOTE_USER`,
  `BACKUP_REMOTE_PORT` (default 22), `BACKUP_REMOTE_PATH`,
  `BACKUP_REMOTE_SSH_KEY` (mode 0600), optional
  `BACKUP_REMOTE_PASSWORD_FILE` (0600; only used via `sshpass -f`/
  `SSH_ASKPASS` if that helper is installed; never passed in argv, env
  logs or command output; key auth is preferred; with password auth
  `BatchMode` is disabled and password/keyboard-interactive auth selected).
  Remote host/user/port/absolute path are validated (no leading `-`, no
  shell metacharacters/`..`); the SSH key/password file is 0600;
  `BACKUP_REMOTE_KNOWN_HOSTS` (if set) enables `StrictHostKeyChecking=yes`
  against a pre-populated file, otherwise accept-new/TOFU applies; rsync's
  remote-shell string is assembled with shell-quoted options/paths.
  `BACKUP_ALERT_CMD`/`BACKUP_OFFHOST_CMD` hooks are optional; the remote
  mode itself performs copy + checksum + marker;
- `LARCOMBE_ADMIN_DATABASE_URL` pointing at the `larcombe_audit` role
  (BYPASSRLS, explicit read grants) for keyless read-only anchor capture,
  or an explicit pre-captured anchor file. The backup environment carries
  no application/session/master/blind-index/audit key material; `larcombe
  audit anchor`/`export` run without the audit key ring (`init`/`verify`
  need it), so anchor capture works without putting the audit key in
  backup.env. The dump itself does not need the audit key.

Behaviour:

1. `set -euo pipefail`; `umask 077`; acquire a lock (`flock`) so overlapping
   timers cannot collide; check free disk/work dir; refuse to run if the work
   dir or backup dir is writable by group/world or is under the web root;
   remove only its own stale temp files older than a safe age, never a live
   other run.
2. Create a timestamped work path (UTC, e.g. `larcombe-YYYYMMDDTHHMMSSZ`),
   run `pg_dump -Fc --no-password` (custom format) into a temp file on the
   root-disk work dir, directly as the dedicated `larcombe_backup` database
   role via libpq environment/`PGPASSFILE` (no sudo, no superuser). Any
   non-zero exit, signal or missing output aborts; the partial is removed by
   a trap and is never promoted or counted as a backup.
3. Capture an audit anchor file (`larcombe audit anchor --all --output ...`)
   before/around the dump using the `larcombe_audit` connection. Anchor
   capture is keyless: no audit key is present in the backup environment.
   The anchor is a prefix check: the dump snapshot is at or after the
   captured head; restore verification accepts the anchor and any later
   rows. The anchor records no secrets.
4. Compute the dump's SHA-256 and size, then encrypt the **temp dump** with
   GPG to a temp encrypted file; encrypt before moving anything into the
   final backup directory; verify GPG exit status and that the encrypted
   output is non-empty. Remove the plaintext temp immediately (shred if the
   filesystem does not guarantee overwrite); never leave a plaintext dump
   for a later step.
5. Atomically rename the encrypted file to its final timestamped name
   (`larcombe-YYYYMMDDTHHMMSSZ.dump.gpg`, mode 0600), write the manifest
   (`...manifest.json`, mode 0600) atomically with format version, filename,
   size, SHA-256, UTC time, database name/version, GPG recipient
   fingerprint, anchor file/content summary, and retention class. Update a
   `latest` pointer only after the manifest is present. Never publish a
   partial as latest.
6. Copy to the configured destination. For local-only, the final file is
   already in `BACKUP_LOCAL_DIR`; for `rsync`/`scp`/`sftp`, use the
   configured username/auth key (optional password only via the safe
   helper), copy atomically to the remote path, verify the remote SHA-256
   and write a success marker. `rsync`/`scp` run a remote `sha256sum -c`
   over the uploaded ciphertext. `sftp` has no remote command execution: it
   uploads the archive, checksum file and marker, then fetches the checksum
   file back and compares it, and fetches the uploaded archive back and
   hashes the fetched bytes locally against the expected SHA-256 (so the
   actual remote artifact is verified, at the cost of downloading it again;
   the fetched copy is removed after verification). The remote status is
   recorded as verified only after these checks pass. A non-zero
   copy/verification leaves the local backup
   but marks the remote copy failed and invokes the alert hook; the backup
   is not "green" until remote verification succeeds. An optional
   `BACKUP_OFFHOST_CMD` may perform a customer-specific equivalent with the
   same checksum/marker contract. If no remote destination is configured on
   a host where one is required, the status is `local_only` and the G7
   production checkpoint records that as an owner-configurable exception,
   not silent success.
7. On success, apply retention: by default keep the latest
   `BACKUP_RETENTION_COUNT` (14) Larcombe encrypted files/manifests, or the
   configured daily/weekly/monthly tiers (default 14 daily, 8 weekly on
   Sunday, 3 monthly on the first day);
   never delete the most recent successful backup or anything referenced by
   the `latest` pointer. Retention acts only on known Larcombe backup
   names/manifests in `BACKUP_LOCAL_DIR`; it never touches unknown files,
   co-hosted data, keys or env copies. Off-host retention is the hook/
   operator's responsibility, with the same or a longer policy.
8. Log only timestamp, outcome, sizes, checksum, recipient fingerprint and
   sanitized error codes. Do not log the dump content, connection string,
   password, key, SQL errors containing values or recipient personal data.
   `BACKUP_ALERT_CMD` (if used) receives only a sanitized summary.

The script must not rely on `/tmp` for dumps/restores; the work directory is
on the root disk and cleaned in a trap on any exit. A failed backup never
replaces the last good manifest. The backup timer/service runs separately
from the app and does not share its environment file. `scripts/backup.sh
--dry-run` validates configuration, connectivity, destinations/remote
permissions and free space without dumping; `--verify <manifest>` checks the
manifest/checksum/encryption structure (and decrypts only when the restore
key is supplied). The script is configurable for local/remote destination,
retention/copies, schedule time and backup type as above; G7 implements
full custom-format dumps and documents the other options as configuration/
future types.

### 6.3 `scripts/restore.sh` and restore drill

`scripts/restore.sh <backup-manifest-or-file> [--keep] [--yes]`:

1. Run as the dedicated no-login/no-sudo `larcombe-backup` OS account and
   connect as the dedicated `larcombe_backup` database role through libpq
   `PG*`/`PGPASSFILE` (or `BACKUP_DB_URL` parsed into the environment); no
   sudo, no sudoers entry and no superuser shell. A non-empty `RESTORE_SUDO`
   is rejected and no password or password-bearing URL is placed in argv or
   logs. The script refuses to
   run without an explicit fresh target; it creates a new database named
   `larcombe_restore_<UTC>_<pid>` (regex `^larcombe_restore_[a-z0-9_]+$`)
   owned by `larcombe_backup` using its `CREATEDB` privilege, and refuses
   an existing database, a production/staging/system database name or any
   target that is not a new temporary name. It never restores over the live
   staging database unless the operator separately performs a documented
   incident procedure; the normal G7 drill is fresh-DB only.
2. Verify the manifest format, file exists, size, SHA-256 and anchor, and
   verify the GPG recipient/fingerprint with the separate restore GNUPGHOME.
   Any checksum, decryption or manifest error aborts before creating the DB
   or cleans up the temporary DB.
3. Decrypt once to a 0600 plaintext work file in a 0700 root-disk restore
   work directory that is separate from and outside `BACKUP_LOCAL_DIR` (never
   the backup work directory, `/tmp` or the web root), before any database is
   created. `chmod 600`, verify the output is non-empty, then run
   `pg_restore --no-password --exit-on-error --no-owner --dbname=<fresh>`
   from that file against the fresh DB as `larcombe_backup`; objects are
   owned by that role and ACLs from the dump are restored, with no superuser
   and never `larcombe_app` and never the RLS-subject owner. The plaintext
   file is shredded/removed immediately after `pg_restore` and by the EXIT
   trap on every failure path. Restore is not a stream-decrypt pipeline.
4. Run `alembic current` (migration URL against the fresh DB) and assert the
   expected G7 head using the fresh `larcombe_audit`/admin URL (or the
   restore role's own PG* env), never the original owner URL by default; run
   count checks for tenants, contacts, lists, ledger tables
   (`ledger_one_shot`, `ledger_never_mail`, `ledger_send_hold`,
   `ledger_consent`, `ledger_marks`) and `audit_log`; compare against the
   manifest/operator expectations. Verify the restored chain with
   `larcombe audit verify --all --anchor-file <manifest anchor>` using the
   fresh `larcombe_audit` URL and the audit key ring in the operator
   environment (the anchor records the expected chain heads/prefix; a pure
   restore drill may use `--require-head` when the dump is from a quiesced
   database). Verify the runtime `larcombe_app` can connect and read its own
   tenant rows (without printing data), proving RLS grants survived.
5. On success, report checks and leave the restored DB only with `--keep`
   for operator inspection; otherwise drop the temporary database and remove
   the work files. On any failure, drop the temporary DB and work files in a
   trap, and exit non-zero. The live database is never modified.

**Restore drill (manual G7 checkpoint):** take a backup with the production
script, copy it through the configured destination, restore it into a fresh DB,
confirm `alembic current`, ledgers/audit counts, audit verify with anchor,
runtime-role smoke, then drop the temporary DB and cleanup. Record commands
and results in the checkpoint log. A quiesced-window dump may use exact-head
verification; an online dump uses the prefix-anchor rule.

**Automated test:** an integration test creates an ephemeral GPG key in a
temporary GNUPGHOME (no real secrets), runs the backup script against the
test database with a temp backup/work directory and the keyless
`LARCOMBE_AUDIT_KEY`-unset environment (the dedicated backup role's PG*
environment on a non-superuser cluster, or the CI superuser test role),
verifies the encrypted file and manifest are produced and no plaintext dump
remains, runs the restore script into a fresh temporary database using the
same test cluster with a separate restore work directory, checks migration
head, ledger/audit counts, audit verify with the captured anchor and the
audit key ring, and drops the database and work files. It skips only if
`pg_dump`/`pg_restore`/`gpg` are unavailable, which is a failure for the G7
host gate. Tests never use a real key or a production database.

### 6.4 Schedule and retention

The repository provides generic `deploy/larcombe-backup.service` (oneshot)
and `deploy/larcombe-backup.timer` examples:

- default daily at 02:15 UTC (`OnCalendar=*-*-* 02:15:00 UTC`),
  `Persistent=true`, `RandomizedDelaySec=15m`, `AccuracySec=1m`; the
  operator-configurable `BACKUP_TIME_UTC` is rendered into a systemd
  drop-in/timer by the install helper (or edited in the unit example), and
  a 6-hourly schedule may be selected. The doctor's 26-hour freshness
  threshold accommodates the default randomized delay; other schedules
  configure the freshness threshold consistently;
- the service runs as the dedicated no-login/no-sudo `larcombe-backup` OS
  account (not a root helper and not the web account), with its own 0600
  environment file, `NoNewPrivileges=true`, an empty
  `CapabilityBoundingSet=`, and `ReadWritePaths` for
  `BACKUP_LOCAL_DIR`/`BACKUP_WORK_DIR` (plus read-only access to the
  installed app/venv/CLI); there is no sudoers entry or `sudo` shell. The
  backup environment contains no app settings and no master/blind-index/
  audit/encryption keys; it carries only the `larcombe_audit` URL needed
  for keyless read-only anchor capture. Restore runs as the same OS account
  with the `larcombe_backup` DB role and a separate restore work directory
  outside the backup directory;
- retention defaults `BACKUP_RETENTION_COUNT=14` (or the 14 daily/8 weekly/
  3 monthly tiers) as in §6.2; the operator may configure the number of
  copies/retention but must not silently disable retention or delete the
  latest backup; keep at
  least one off-host copy and verify restoration of the latest backup on a
  scheduled drill (at least before each release and after key/config
  changes);
- alert on backup failure/off-host failure; doctor surfaces latest age and
  failure state. A backup job that never ran is a failure, not an empty
  pass.

### 6.5 Key recovery and data-loss boundaries

The database backup and key backup are separate artifacts. The runbook
records:

- **master key lost**: every tenant DEK cannot be unwrapped and all
  tenant-owned encrypted fields plus legacy/global encrypted fields are
  unreadable; the database may still contain ledgers/audit but not the
  plaintext data. Restore the master key from offline custody; do not attempt
  to regenerate and expect old data to decrypt.
- **retired/active tenant DEK lost**: rows under that version are
  unreadable; the wrapped DEK row in the database backup is useless without
  the master key. Never delete retired keys; restore the pre-rotation key
  material/custody.
- **blind-index key lost**: ciphertext may decrypt, but exact-email lookups
  and linkage of `email_hash`/ledger `e:` keys are lost; no G7 reindex is
  claimed.
- **audit key version lost**: old chained rows cannot be verified (HMAC
  mismatch/unknown version); retain every version that has rows.
- **database lost**: audit history, one-shot claims, holds, consents,
  suppressions and marks are lost even if keys remain; a database backup is
  the only recovery. Keys alone do not restore state.
- **backup encryption private key lost**: encrypted backups cannot be
  restored; store it separately with dual custody/offline copies and test
  restore.
- **exposed secret**: remove the copy, rotate the affected secret(s) and
  follow the incident runbook; for the master key this is a full re-key
  project outside G7 (suspend/stop sending, preserve evidence, notify per
  policy). Do not simply delete the file and continue.

## 7. Security matrix and CI gates

G7 adds a security matrix test suite and CI checks:

1. **Cross-tenant read/update/delete matrix**: for each tenant-owned
   resource class (tenant settings/aliases, contacts, lists/memberships,
   policies/campaigns/messages, replies, unsubscribe tokens/rate limits,
   ledgers, audit, worker tokens/allowlist) attempt read, update and delete
   via portal/API where such operations exist and via the repository/direct
   SQL as the runtime role; assert 404/403/rowcount zero/RLS error and no
   data leakage. Owner/superuser direct-SQL tests confirm RLS/grants are the
   enforcement boundary, not UI checks.
2. **Worker surface**: token bearer required; each required scope;
   revoked/rotated token; IP allowlist empty/deny/allow; tenant suspension;
   per-token rate limit; body caps/JSON/header allowlist; no redirect/cookie
   and `no-store`; sender-side correlation.
3. **Portal surface**: non-allowlisted IP refused before auth; allowlisted
   proxy/real-IP behaviour; session fixation (new session id on auth),
   idle/absolute expiry, revocation/logout; step-up; CSRF on every mutation;
   origin checks; rate limits/lockout; upload/import caps and custom CSS
   validation; no raw secrets in cookies/URLs/logs.
4. **Unsubscribe/public surface**: only `/u/` routes public; invalid/expired
   tokens generic; GET no state; POST idempotent/permanent; rate limit
   before lookup; `/u/` CSP/referrer/no-store; no tenant data on invalid.
   Public page styling/logo loads without `/static/`. Host nginx checks
   mirror the app: `/u/` reachable publicly; `/static/` and `/healthz`
   denied to anonymous/non-admin clients; `/api/v1/` reachable only from an
   allowlisted admin/worker/loopback address (not from a random public
   address); portal denied from non-allowed IP; headers preserved. nginx
   proxies `/u/`, portal, `/api/v1/` and `/healthz` with the `<ROOT>` prefix
   stripped; `^~ <ROOT>/static/` preserves the prefix for the StaticFiles
   mount and is admin/loopback-only (a prefixed `/u/` path fails the app's
   `/u/` allowlist exemption; a stripped `/static/` path returns 404).
   The `/u/` location-level header block preserves the
   HTML CSP/no-referrer/no-store/robots/nosniff/frame-deny values; the
   content-type `$larcombe_u_csp` map keeps `default-src 'none'` for theme
   CSS while HTML and nginx-generated error/429 responses get the public
   page CSP.
5. **Rate limits and uploads**: public/IP/token/login/step-up limits; body
   caps; custom CSS size; file import/upload limits; no unbounded temporary
   file or plaintext dump path.
6. **Dependency/secret/lint**: CI audits the locked dependency set with
   `pip-audit -r <exported locked requirements>` and fails on any known
   vulnerability unless it is an explicitly documented, time-bounded
   accepted-risk entry. The accepted G7 entry is the moderate pytest 8.4.2
   advisory (`PYSEC-2026-1845` / `CVE-2025-71176` /
   `GHSA-6w46-j5rx-g56g`, local predictable-tmpdir handling, fixed in
   9.0.3): CI passes `--ignore-vuln PYSEC-2026-1845` and additionally
   hard-fails after 2027-01-31; the ignore and expiry are removed with the
   pytest bump. The repository secret scan is `python3
   deploy/secret-scan.py` (run in CI and recorded; fast tracked-file
   pattern scan, not a full-history scanner, and output prints only
   path/line/pattern, never matched values). `uv run ruff check .` is clean.
   A transient network failure is recorded, not silently treated as clean.
7. **Migration/upgrade checks**: migration 0005/0006 upgrade from G6 on
   fresh and seeded staging-like data; downgrade only in a maintenance test
   with a backup, including a populated chain downgrade→upgrade cycle;
   app/audit/backup-role grants; RLS forced; triggers; backup/restore
   automated test; audit/crypto unit/integration tests.

## 8. `SECURITY.md` and `docs/runbook.md`

- **SECURITY.md** is updated to be current and public-safe: remove stale
  gate wording and internal-only host/contact references; state the private
  disclosure channel approved by the product owner (repository private
  security advisory flow and/or a product-owned security contact), what to
  include, no real secrets/personal data in reports, safe-testing rules,
  scope/out-of-scope, and that there is no bug bounty at v0.1 with best-effort
  acknowledgement. Do not publish an internal hostname or personal address.
- **docs/runbook.md** is a public operator runbook with these sections:
  prerequisites and owner inputs; host layout/service account; key/key-file
  provisioning and custody (audit, master, blind index, backup encryption);
  role setup via `scripts/setup_app_role.sql` (runtime `larcombe_app`,
  owner/migrator `larcombe`, read-only audit/doctor `larcombe_audit`, and
  backup/restore `larcombe_backup`; no sudoers file or postgres shell; two
  no-login/no-sudo OS accounts `larcombe` and `larcombe-backup`);
  clean deploy/update order (migrations → audit init → keys provisioning →
  units → nginx reload → doctor/smoke); backup schedule/off-host; restore
  drill; audit verify/export/anchor; audit-key rotation; DEK rotation;
  rollback (schema/backup restore, forward-only audit chain, no destructive
  downgrade); incident/abuse (suspend tenant, stop sending, preserve
  evidence, secret exposure, key loss); co-hosted-site safety and nginx
  revert; doctor troubleshooting. Commands use placeholders for hosts,
  addresses, roles and key paths; no real secret is printed or passed in
  argv. The runbook must be usable without the internal working notes.

## 9. Migrations, compatibility and rollout order

- **Order:** stop old writers in the maintenance window → take a verified
  backup → deploy G7 code and venv → `alembic upgrade head` as owner
  (`0005_g7_audit_chain`, `0006_g7_encryption`) → create/refresh the runtime,
  audit and backup roles plus the owner with
  `scripts/setup_app_role.sql` (all table/sequence grants; no sudoers file,
  no database-superuser shell) → on an existing database run
  `larcombe audit init --all` with the `larcombe_audit` URL and the audit
  key ring (backfills existing audit rows, sets initialized); a fresh empty
  database is already initialized → provision tenant DEKs with `larcombe
  keys init --all` (or rely on lazy creation, in which case doctor's DEK
  warning means `--strict` needs eager provisioning) → optional `larcombe
  keys rotate --all --dry-run` then rotate if the owner wants legacy
  ciphertext re-encrypted (normal rotation advances active→next, `--resume`
  continues without a new key) → `larcombe doctor --strict` (uses the
  runtime URL and the `larcombe_audit` URL) → start units (web as
  `larcombe`; `larcombe-dispatch.timer`; backup unit/timer as
  `larcombe-backup`) → nginx snippet/limits with `nginx -t` + reload → smoke
  `/u/` (prefix stripped), admin portal from allowed/disallowed IP, worker
  API, audit verify, doctor all green.
- **Fresh CI/test:** migration creates empty audit/encryption tables; test
  fixtures configure a deterministic test audit ring; the empty database is
  auto-initialized by migration 0005, so no separate audit init is needed
  before app writes (fixtures may assert the flag). Runtime cipher/DEK
  creation is lazy, so no separate encryption init is required.
  Test settings use a loopback origin and may use test keys.
- **Existing staging:** existing audit rows are all NULL-hash before init;
  `audit init` backfills them in one transaction. Existing field ciphertexts
  remain legacy and decrypt with the master key; new tenant rows use DEKs
  after lazy creation. The upgrade never rewrites existing ciphertext rows
  unless the operator runs a verified rotation; old rows remain readable.
  Key ID/version in staging env must be real (no dev/test guard failure)
  and admin allowlist closed before sign-off.
- **Downgrade/rollback:** 0006 downgrade drops tenant DEKs; only safe if no
  DEK ciphertext remains and is not a normal rollback. 0005 downgrade drops
  the chain guard trigger, sets `audit_log` to `NO FORCE ROW LEVEL SECURITY`
  only for the maintenance update, nulls `prev_hash`, `hash` **and**
  `hash_key_version` on every row, restores `FORCE ROW LEVEL SECURITY` and
  the generic `forbid_mutation` trigger, then drops the G7 heads/meta,
  constraint and `hash_key_version` column. It loses chain history; a
  populated-chain downgrade therefore works only as the tested maintenance/
  rollback path (never as a normal live operation). Re-upgrading leaves
  those rows unchained legacy rows, so the operator must run `larcombe audit
  init --all` again before starts; a fresh empty database auto-initializes.
  The supported rollback is restore the pre-upgrade backup with pre-G7
  code/keys; alternatively keep G7 code forward. Do not run a destructive
  downgrade on live data without a verified backup. The runbook states this
  explicitly.
- **Migration test expectations:** 0005/0006 upgrade/downgrade on a copy,
  including a populated-chain 0005 downgrade→upgrade cycle (nulls all three
  chain fields, then re-init/verify); existing G1–G6 table grants/RLS
  preserved; new tables RLS/grants; audit rows and encrypted rows from G6
  remain usable after upgrade; schema head reported by `alembic current`.

## 10. Gate G7 tests and manual checklist

Automated (`pytest -m gate_g7 -q` plus full suite):

- audit: canonical/hash golden vectors; write chain per tenant and global;
  serialized concurrent inserts; rollback atomicity; trigger rejects
  update/delete; one-way backfill; init idempotence/uninitialized refusal;
  verify success and mismatch detection for modified/missing/inserted/tail
  rows via superuser/trigger bypass; head mismatch/truncation; anchor prefix/
  exact; key-version rotation/verification; export JSONL/head trailer; CLI
  exit codes; audit-key ring/config validation; `anchor`/`export` work
  without the audit key while `init`/`verify` require the ring; --all/global
  reject an unprivileged URL; a tenant-bound runtime role verifies its own
  chain; global audit rows are invisible to a tenant-bound app role; missing
  heads/unreadable chains fail; anchor files missing fields/empty chains
  fail.
- encryption: DEK wrap/unwrap AAD mismatch/wrong tenant; envelope tamper;
  legacy ciphertext decrypt; new rows use tenant DEK; correct row
  `key_id`/version; lazy creation/race; rotation dry-run/run;
  a normal second rotation advances v2→v3; `--resume` continues on the
  active key without creating another; dry-run writes nothing; retired key
  retention; reply-event evidence remains on its creation key
  version and immutable while a new reply uses the active version; raw DB
  plaintext scan across all encrypted columns; dev-key guard; key file
  modes/distinctness; global user/TOTP legacy path.
- migration/backup: 0005/0006 upgrade/downgrade including a populated-chain
  0005 downgrade→upgrade→re-init→verify cycle (all three chain fields
  nulled under the NO FORCE maintenance step); backup script creates
  encrypted dump+manifest+anchor atomically and never leaves partial latest;
  keyless anchor capture; database-name derivation/mismatch refusal;
  non-empty BACKUP_SUDO (backup) / RESTORE_SUDO (restore) rejected; restore
  script into a fresh DB with a separate restore work dir, migration head,
  ledger/audit counts,
  audit verify, runtime-role smoke, cleanup and no plaintext left; failure
  paths (bad checksum/wrong key/missing anchor) abort; automated test uses
  ephemeral GPG key and test DB only.
- security matrix: cross-tenant API/repo/SQL read/update/delete; worker
  scope/IP; portal IP; session fixation/revocation; CSRF; rate limits; upload
  caps; public `/u/` isolation; nginx prefix stripping and location headers;
  dependency/secret/lint commands recorded.
- doctor: config/key/db/audit/backup/IP/disk/service checks with fakes and
  real local fixtures; `larcombe-web`, `larcombe-dispatch.timer` and
  `larcombe-backup.timer`; privileged `larcombe_audit` role for
  DB/migration/DEK/audit checks; exit codes 0/1/2, `--strict`, `--json`,
  redaction.

Manual host checkpoint (record commands/results, no secrets in log):

- backup the pre-G7 DB; apply migrations; run audit init and verify; confirm
  existing audit/ledger rows and encrypted rows survive; restore drill from
  encrypted dump to fresh DB passes; latest backup is encrypted and the
  configured local/remote copy is verified (or the owner-approved staging
  local-only exception recorded); the anchor capture works without an audit
  key; restore decrypts to the separate restore work dir, shreds/removes it
  and leaves no plaintext in the backup directory;
- nginx: admin portal works from allowed IPs, denied from non-allowed;
  public `/u/` works without admin allowlist (upstream sees `/u/...`, not
  `<ROOT>/u/...`) and renders its styles without `/static/`; `/static/` and
  `/healthz` are denied to anonymous clients (static preserves the `<ROOT>`
  prefix upstream because the StaticFiles mount needs it); `/static/` works
  for an allowlisted admin;
  worker API reachable from an allowlisted tenant Sender App/loopback but
  denied from a random public address; `/u/` headers
  exactly app CSP/no-referrer/no-store/robots; co-hosted sites unaffected;
  `nginx -t`/reload only; canonical host/origin/RP consistent;
- host: two no-sudo OS accounts (`larcombe`, `larcombe-backup`),
  permissions, env 0600, key files 0600, backup dir 0700/no stray env
  copies, no `deploy/sudoers` or postgres shell, Postgres/8000 not public,
  all three DB roles provisioned by `scripts/setup_app_role.sql`, systemd
  units active, `larcombe doctor --strict` all pass (with active DEKs, the
  operator restore keyring/`RESTORE_GNUPGHOME` and optional
  `LARCOMBE_ENV_FILE`/`LARCOMBE_KEY_DIR` checks as applicable); raw SQL
  shows only ciphertext and wrapped keys; key recovery documentation exists;
  successful restore drill and audit verify recorded.

## 11. Decisions, accepted risks and owner inputs

Decisions frozen here:

1. Audit chain is per tenant plus one global chain; sha/JSON canonicalization
   and HMAC domain above; additive `hash_key_version`; per-chain advisory
   locks; chain-head table; one-way backfill via `larcombe audit init`;
   anchor/head truncation detection with documented head-only limitation.
2. `larcombe_app` remains least privilege; there is no sudoers file and no
   database-superuser/`postgres` shell. Web and dispatcher run as the
   no-sudo `larcombe` OS account; backup/restore run as the separate
   no-login/no-sudo `larcombe-backup` OS account. Backup/restore use the
   dedicated `larcombe_backup` DB role (`LOGIN NOSUPERUSER CREATEDB
   BYPASSRLS`, read-all for `pg_dump`, no writes on the live DB); audit and
   doctor use `larcombe_audit` (`LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB
   NOCREATEROLE`, explicit read grants on audit/heads/meta/tenants/
   tenant_data_keys/alembic_version and audit-table writes for `init`, no
   `pg_read_all_data`, no `DELETE`). `pg_dump` never uses the RLS-subject
   owner role; credentials are PGPASSFILE/protected env only, never argv or
   logs.
3. Per-tenant DEK table wrapping under the master key; self-describing
   envelope; legacy master-key ciphertexts remain decryptable; lazy
   provisioning; offline maintenance rotation with retained retired keys;
   reply evidence is immutable and not re-encrypted (retained key versions);
   no master-key or blind-index rotation at G7; global identity rows remain
   legacy master-key.
4. GPG backup encryption on the reference host; root-disk work dirs (not
   `/tmp`); custom-format `pg_dump` as `larcombe_backup`; atomic encrypted
   file + manifest + keyless anchor; configurable local customer folder or
   remote rsync/scp/sftp destination verified before success (sftp verifies
   by fetching the uploaded artifact back and hashing it locally, at the
   cost of an extra download); configurable retention/copies,
   backup time/type; default daily 02:15 UTC timer; restore only to a fresh
   `larcombe_restore_*` DB owned by `larcombe_backup` with
   `pg_restore --no-owner`, decrypting once to a 0600 work file under a
   separate restore work dir outside the backup dir, shredded/removed on
   success and by trap, then audit verify via the fresh `larcombe_audit`
   URL.
5. Shared-host nginx additive locations only: public `/u/` only; `/static/`
   and `/healthz` admin/loopback; `/api/v1/` admin + operator-supplied
   worker egress CIDRs; admin portal allowlist at nginx + app; no 443
   closure; real-IP handling; no global config changes/restarts; co-hosted
   safety. Public `/u/` assets are served under `/u/`, not `/static/`.
   `/u/`, portal, `/api/v1/` and `/healthz` proxy_pass strip the `<ROOT>`
   prefix (upstream `/u/...`, etc.); `^~ <ROOT>/static/` preserves it for
   the StaticFiles mount and is admin/loopback-only (a stripped static path
   returns 404). The `/u/` location-level header block preserves the HTML
   CSP/no-referrer/no-store/robots/nosniff/frame-deny values, with the
   content-type `$larcombe_u_csp` map giving theme CSS `default-src 'none'`
   and HTML/429 responses the public page CSP.
6. Public-safe SECURITY/runbook and security matrix; no real secrets in tests
   or docs.
7. `larcombe audit anchor` and `export` are keyless; `init` and `verify`
   require the audit key ring. `larcombe doctor` checks `larcombe-web`,
   `larcombe-dispatch.timer` and `larcombe-backup.timer` and uses the
   documented privileged `larcombe_audit` URL for DB/migration/DEK/audit
   checks. CI runs the repository secret scan (`deploy/secret-scan.py`) and
   a locked-requirements `pip-audit` with the time-bounded accepted pytest
   advisory (hard expiry 2027-01-31). Migration 0005's populated-chain
   downgrade is maintenance-only and nulls all three chain fields safely
   before dropping them.

Accepted risks/caveats (stated, not hidden):

- A database owner/superuser can still alter both rows and chain head; only
  an external anchor detects that. The chain is tamper-evident, not against
  an unrestricted DBA with the audit key.
- Audit `before_json`/`after_json` remain allowlisted snapshots; they are not
  a copy of full business state.
- The audit key ring and master key are single points of failure if lost;
  they are not escrowed in the database/backups.
- The master-key rotation, a platform DEK for global identity rows, and
  blind-index rotation are not provided by G7; they require a future
  approved design/migration.
- `reply_events` immutable evidence is never re-encrypted in G7; it remains
  decryptable under its creation DEK/legacy key, so every DEK version that
  has reply rows must be retained indefinitely (or until a future approved
  evidence-re-encryption design).
- Audit export is not streamed: the CLI reads the chain and builds the JSONL
  output in memory, so exporting a very large chain requires process memory
  proportional to the chain size. The 0600 output file/trailer contract and
  no-secret content rules are unaffected.
- The `sftp` remote destination verifies the uploaded artifact by fetching
  it back and hashing the fetched bytes locally (plus comparing the uploaded
  checksum file), whereas `rsync`/`scp` run a remote `sha256sum -c` without a
  second transfer. SFTP verification therefore verifies the actual remote
  content but costs an extra download of the archive; this is an efficiency
  limitation, not a verification gap.
- The nginx `/u/` location-level headers select CSP with the content-type
  `$larcombe_u_csp` map (defined with the limit zone in
  `larcombe-limits.conf`, installed alongside the snippet): HTML and
  nginx-generated 429/error responses get the public page CSP, and
  `text/css` (theme CSS) gets `default-src 'none'`. The host smoke checks
  the public page and theme CSS headers; shared-vhost header handling still
  needs that smoke after any nginx change, as with any snippet.
- Existing legacy rows may remain on the legacy key until an operator runs
  rotation; encryption at rest is still present, but per-tenant key
  separation for those rows is achieved only after rotation.
- `/u/` tokens necessarily appear in web-server access logs (opaque,
  single-purpose; protect/redact logs; ADR 0008 caveat remains).
- `reply_events.headers_json`/`provider_message_id` can contain `Message-ID`
  or domain/email-like metadata that is not field-encrypted; G7 includes it
  in the review/scan and documents it as accepted provider metadata, not as
  encrypted PII. A future product/legal decision may require encrypted
  metadata plus a keyed digest.
- Only `/u/` is public at nginx; tenant Sender App worker access requires
  operator-added egress IPs/CIDRs on the host, and public unsubscribe assets
  must be served under `/u/` rather than `/static/`. Existing deployments
  that relied on public `/static/` or public `/api/v1/` must update.
- Shared-host firewall cannot close 443; security depends on nginx + app
  allowlists and correct real-IP configuration. If the canonical host or
  admin IPs are wrong, portal exposure is a failure of the host checkpoint.
- Existing staging allowlist must be closed and any stray env copy removed/
  rotated before G7 sign-off; the G7 host checkpoint is blocked on the
  product-owner inputs in §4.6 and backup key/destination decisions. The
  staging host has no remote backup destination supplied; it may run an
  encrypted local backup and validate restore, with remote destination
  recorded as owner-configurable for production.

No commit/push is made by the ADR author; implementation is G7.
