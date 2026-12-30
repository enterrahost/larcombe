# Self-hosted installer (Ubuntu 24.04)

`scripts/install.sh` installs Larcombe on a dedicated Ubuntu 24.04 host from a
git clone or an extracted release ZIP. It is deliberately conservative on
shared hosts: it manages only Larcombe paths, the configured database/roles,
Larcombe systemd units and a standalone Larcombe nginx site/snippet/limits
file. It does **not** edit `/etc/nginx/nginx.conf`, PostgreSQL configuration,
firewall rules or other sites.

Top-level README/CONTRIBUTING links to this guide are maintained by the
frontend documentation work and are not yet added (that work is paused); this
guide is self-contained.

> **Honest testing limit.** The installer's `bash -n`, `--dry-run`, config
> validation, upgrade/refusal paths and static nginx/systemd rendering have
> been tested by the project. A **full install has not been run by the authors
> on a fresh Ubuntu 24.04 host**. Test it on a disposable Ubuntu 24.04 host
> (including DNS, TLS, first login, first send in a test setup, backup and a
> restore drill) before production use. See [Testing and limits](#testing-and-limits).

## Requirements

- **Ubuntu 24.04** with systemd. Real installs check `/etc/os-release`; other
  distributions are refused. `--dry-run` can be run elsewhere to inspect the
  plan (it warns and changes nothing).
- **root** (`sudo bash scripts/install.sh ...`). The installer creates system
  users, installs packages, runs `sudo -u postgres`, writes `/etc/systemd/system`
  and `/etc/nginx`.
- Outbound network during install for **Ubuntu 24.04 archive apt packages**
  (the installer adds no external apt repository and uses the distribution's
  package versions; PostgreSQL client/server major 16 is verified), the
  **pinned `uv==0.14.0` wheel from PyPI** (installed with `pip
  --only-binary=:all:` into a dedicated venv over TLS — no `curl | sh`
  installer), and Python toolchain/venv sync. Distribution package revisions
  track the host's Ubuntu 24.04 repositories; PostgreSQL/uv major/version are
  checked/pinned by the installer.
- A hostname whose DNS points at the host. `--no-tls` is supported for
  loopback/local testing or for an external TLS terminator / certificate
  bootstrap; see [TLS](#tls-certificates-and-certbot).
- Root-disk space for the app, venv, Python and (if enabled) backups, plus a
  little room for `/var/backups/larcombe-install` file backups. The backup and
  restore work directories are on the root disk, never `/tmp`.

Run the installer **from the source checkout or extracted ZIP root** (the
directory containing `pyproject.toml` and `scripts/install.sh`), not from
`/opt/larcombe/app`. The source tree and install directory must not overlap
(neither may contain the other), and the install directory must be a
canonical dedicated directory under `/opt`, `/srv`, `/mnt` or `/data`.

## Quick start

```bash
git clone https://github.com/enterrahost/larcombe.git
cd larcombe

# 1. Inspect the plan first. The example config uses public-safe placeholders.
sudo bash scripts/install.sh --dry-run --config scripts/install.conf.example

# 2. Copy the example outside the repo and replace every placeholder.
sudo install -m 0600 scripts/install.conf.example /root/larcombe-install.conf
sudoedit /root/larcombe-install.conf

# 3. Validate the real config, then install non-interactively.
sudo bash scripts/install.sh --dry-run --config /root/larcombe-install.conf
sudo bash scripts/install.sh --config /root/larcombe-install.conf
```

An extracted release ZIP works the same way: `unzip larcombe-*.zip`, `cd`
into the extracted directory and run the same commands. `git` is installed if
missing. Copying into `/opt/larcombe/app` is a clean copy excluding `.git`,
`.venv`, caches, `documents/`, local `install.conf`, `.env*`, `secrets/`,
`backups/`, custody/GPG dirs and local `*.pem`/`*.key`/`*.pgpass`/`*.asc`
files.

The installer never prints generated secrets. At the end of a fresh install it
prints the **one-time owner invite URL once**; copy it then, because it is not
stored in any env file or on disk. If you lose it, issue another invite using
`larcombe admin bootstrap` (see the [tenant guide](tenant-guide.md)).

### Configuration

`scripts/install.conf.example` documents every key. Values are public-safe
placeholders (`larcombe.example`, documentation IP ranges); replace them on
the host and never commit real addresses, email addresses or secrets.

| Key | CLI flag | Default | Notes |
| --- | --- | --- | --- |
| `INSTALL_DIR` | `--install-dir` | `/opt/larcombe` | Dedicated canonical absolute directory under `/opt`, `/srv`, `/mnt` or `/data`; no symlink components, `.`/`..`, system/tmp/home/root/backup/web paths; must not overlap the source tree. |
| `DOMAIN` | `--domain` | required | Canonical browser hostname (A/AAAA/CNAME must point here). |
| `ROOT_PATH` | `--root-path` | `/larcombe` | Non-root URL prefix; must match the app's `LARCOMBE_ROOT_PATH`. |
| `APP_PORT` | `--port` | `8000` | Loopback Uvicorn port (1024–65535). |
| `DB_NAME` | `--db-name` | `larcombe` | Lowercase PostgreSQL identifier. |
| `ADMIN_TENANT_SLUG` | `--admin-slug` | `larcombe` | First tenant slug (`^[a-z0-9][a-z0-9-]{0,62}$`). |
| `ADMIN_EMAIL` | `--admin-email` | required on fresh install or `--bootstrap` | First owner email address. |
| `ADMIN_DISPLAY_NAME` | `--admin-display-name` | `Larcombe Owner` | Display name for the first owner. |
| `ADMIN_CIDRS` | `--admin-cidrs` | required | Comma-separated admin/operator IPs/CIDRs; loopback is always added. Host-only `/32` (IPv4) or `/128` (IPv6) is recommended. Wildcards such as `0.0.0.0/0` are refused. |
| `WORKER_CIDRS` | `--worker-cidrs` | empty | Optional Sender App egress IPs/CIDRs for `/api/v1/`; loopback is always allowed. |
| `TLS_CERT`, `TLS_KEY` | `--tls-cert`, `--tls-key` | empty | Existing fullchain and private-key files. Strict absolute path chars `[A-Za-z0-9._/-]` only; no whitespace/quotes/`;`/control or `.`/`..` segments; must be readable non-empty regular files (certbot live symlinks to regular files are allowed). Rendered quoted in nginx. |
| `NO_TLS` | `--no-tls` | false | HTTP-only nginx site (see [TLS](#tls-certificates-and-certbot)). On upgrade `--no-tls`/`NO_TLS=true` clears previously loaded TLS paths. |
| `NO_NGINX` | `--no-nginx` | false | Skip nginx install/configuration; use your own reverse proxy. |
| `NO_BACKUP` | `--no-backup` | false | Skip GPG backup key/config/timer. The backup database role is still provisioned. |
| `ENABLE_BACKUP` | `--enable-backup` | false | Upgrade-only explicit opt-in to generate a new backup key/config when none exists (for installs made with `--no-backup`). Never rotates existing keys; mutually exclusive with `NO_BACKUP`. |
| `BOOTSTRAP` | `--bootstrap` | false | Upgrade-only recovery: explicitly run first-owner bootstrap for a partial fresh install. Requires `ADMIN_EMAIL`; may issue one invite; normal upgrades never issue invites. |
| `BACKUP_TIME_UTC` | `--backup-time` | `02:15` | Daily backup time (UTC, `HH:MM`). |
| `CUSTODY_DIR` | `--custody-dir` | `/root/larcombe-backup-key-custody` | Dedicated root-owned `0700` canonical directory under `/root`, `/opt`, `/srv` or `/var/lib` on the root disk; not `/tmp`, `/var/backups`, the web root, inside `INSTALL_DIR` or inside backup dirs. Existing wrong owner/mode fails closed. |

Config format is one `KEY=VALUE` per line; `#` comments must be on their own
line (no inline comments after values). Unknown keys are an error. CLI options
override config values and environment defaults. `--tls-cert`/`--tls-key`
override `NO_TLS=true` from a config file, which is useful when upgrading an
HTTP-only bootstrap install to TLS. Conversely `--no-tls`/`NO_TLS=true` clears
previously loaded TLS paths so an upgrade can switch to HTTP-only. The
installer does not adopt existing `larcombe`/`larcombe-backup` accounts with a
login shell, UID 0 or privileged groups (`sudo`/`admin`/`wheel`/`root`/`docker`/
`lxd`/`disk`) — it fails closed. `--non-interactive` never prompts: supply
`DOMAIN`, `ADMIN_EMAIL` and `ADMIN_CIDRS` (plus TLS or `--no-tls`) via config
or flags. `--help` lists all flags.

For a non-interactive local test on a disposable host:

```bash
sudo bash scripts/install.sh --dry-run --non-interactive \
  --domain localhost --no-tls --admin-cidrs 127.0.0.1/32 \
  --admin-email owner@example.test
```

(`localhost` with `--no-tls` uses an `http` origin; any other domain with
`--no-tls` keeps an `https` origin and expects a TLS terminator in front.)

## What the installer does

`--dry-run` validates the source, config, OS warning and existing-install
refusal rules, prints the plan, and changes nothing (no files, users, roles,
databases, services or nginx files). A real install performs these steps:

1. **Prerequisite check/install (apt, only if missing):** PostgreSQL 16
   (`postgresql-16`, `postgresql-client-16`), nginx (unless `--no-nginx`),
   `gnupg`, `git`, `curl`, `openssl`, `python3`/`python3-venv`, `rsync`, `sudo`
   and `ca-certificates` from the host's configured Ubuntu 24.04 repositories
   (no external apt repository is added; distribution package versions are
   accepted pins). It verifies the client and server are major 16,
   starts PostgreSQL (`postgresql@16-main` or `postgresql`) if needed, and does
   not edit PostgreSQL configuration. If a different PostgreSQL major is
   installed, it errors rather than silently mixing clients.
2. **Accounts:** validates any existing `larcombe`/`larcombe-backup` accounts
   and **fails closed** if one has a login shell, UID 0 or a privileged group
   (`sudo`, `admin`, `wheel`, `root`, `docker`, `lxd`, `disk`); creates missing
   accounts as `nologin` system users with no sudo and adds `larcombe-backup`
   to the `larcombe` group. **Users are created before directories** (the
   critical clean-install order).
3. **Directories, pinned uv and application copy:** creates
   `$INSTALL_DIR/{app,venv,python,tools,env,logs,theme}` with `venv` mode
   `0750 larcombe` (not group-writable; an existing venv is corrected to
   `0750`), `env` mode `0750 root:larcombe`, `tools` mode `0700` and `0600`
   env files. With backups enabled it creates `backups`, `backups/.work`,
   `restore-work` and `gpg-backup` for `larcombe-backup` (mode `0700`). It
   installs **pinned `uv==0.14.0`** from the PyPI wheel into the dedicated venv
   `$INSTALL_DIR/tools/uv-venv` using `python3 -m venv` and `pip install
   --only-binary=:all:` as `larcombe` over TLS (no `curl | sh` installer; an
   existing venv is reused only when it reports the pinned version). Then it
   clean-copies the source to `$INSTALL_DIR/app` (excluding `.git`, `.venv`,
   caches, `documents/`, local `install.conf`, `.env*`, `secrets/`,
   `backups/`, custody/GPG dirs and local key/pem/pgpass files; source and
   install paths must not overlap) and runs
   `$INSTALL_DIR/tools/uv-venv/bin/uv sync --all-packages --dev --locked`
   into `$INSTALL_DIR/venv`. The `tools/uv-venv/bin/uv` path matches the
   runbook and deploy README.
4. **Secrets and env files:** generates strong random values for the master,
   blind-index and audit keys, session and worker-token secrets, key id, and
   owner/app/audit/backup role passwords. Values are never printed. Files:
   - `$INSTALL_DIR/env/app.env` (`0600 larcombe`) — runtime env and app URL;
   - `$INSTALL_DIR/env/operator-owner.env` (`0600 larcombe-backup`) — owner
     URL plus migration URL for migrations/bootstrap/keys;
   - `$INSTALL_DIR/env/operator-audit.env` (`0600 larcombe-backup`) — audit
     role URL for audit commands and doctor;
   - `$INSTALL_DIR/env/backup.pgpass` (`0600 larcombe-backup`) — `larcombe_backup`
     libpq credentials.
5. **Database:** refuses a fresh install if any of the `larcombe`,
   `larcombe_app`, `larcombe_audit` or `larcombe_backup` roles, or the chosen
   database, already exist in the local cluster. Otherwise creates the owner
   role `larcombe` and the database owned by it.
6. **Migrations:** runs `alembic upgrade head` as `larcombe` using the owner
   URL from `operator-owner.env`, and verifies `alembic current` is
   `0006_g7_encryption`. Migrations are role-guarded and do not require the
   runtime/audit/backup roles to exist yet.
7. **Roles and grants:** runs `scripts/setup_app_role.sql` as `postgres` with
   the three role passwords passed via environment (never argv) **after**
   migrations have created the tables. The SQL creates the runtime app role,
   audit role (explicit grants, **no** `pg_read_all_data`) and backup role
   (member of `pg_read_all_data`), and applies least-privilege grants/RLS
   setup. Running it before migrations would fail on the concrete table
   grants.
8. **Audit init:** runs `larcombe audit init --all` and
   `audit verify --all --json` with the audit URL/key ring to verify the
   chain. An existing audit chain is reported as already
   initialized; this step is safe on upgrade.
9. **First owner:** fresh installs run `larcombe admin bootstrap --tenant
   <slug> --email <email> --role owner --display-name <name>` and hold the
   returned one-time invite URL only in memory until the final summary.
   Upgrades preserve existing users and issue no new invite; only an explicit
   `--upgrade --bootstrap` (recovery for a partial fresh install) runs
   bootstrap again. Bootstrap fails rather than issuing an invite if the owner
   already has a confirmed passkey/TOTP.
10. **Tenant keys:** runs `larcombe keys init --all` with the owner URL
    **after** the first-owner bootstrap, so the newly created first tenant
    gets its data-encryption key (DEK) provisioned. Existing tenants without a
    DEK are provisioned on upgrade; the command is idempotent.
11. **Backups (unless `--no-backup`):** generates a passphrase-protected RSA
   4096 GPG key (signing primary + encryption subkey). The **public key only**
   is imported into `$INSTALL_DIR/gpg-backup` for `larcombe-backup`; the
   private key and passphrase are written `0600` under `CUSTODY_DIR` (root
    only). Writes `$INSTALL_DIR/env/backup.env` (`0600`): libpq/PGPASSFILE
    settings for `larcombe_backup`, audit-role URL for read-only anchor capture,
    local destination `$INSTALL_DIR/backups`, work dir `.work`, retention 14,
    `BACKUP_TIME_UTC`. An existing `CUSTODY_DIR` must already be a real
    root-owned `0700` directory (wrong owner/mode fails closed); private key
    and passphrase are created `0600` there. The backup job env holds no
    audit/private keys. On an upgrade, missing backup key/config is an error
    unless `--enable-backup` explicitly asks to generate a new one.
12. **systemd units:** adapts the released units from `deploy/` to
    `$INSTALL_DIR` and `APP_PORT` (the units already contain hardening:
    `ProtectSystem=strict`, empty capability sets, syscall/namespace
    restrictions, `PrivateTmp`, `ReadWritePaths`, etc.) and installs
    `larcombe-web.service`, `larcombe-dispatch.service/.timer` and, unless
    `--no-backup`, `larcombe-backup.service/.timer`. A non-default
    `BACKUP_TIME_UTC` is written as a timer drop-in
    `/etc/systemd/system/larcombe-backup.timer.d/10-time.conf`; the drop-in is
    removed when the time is `02:15`. Existing Larcombe units/files are backed
    up first. It runs `systemctl daemon-reload`, enables/starts/restarts the
    services and timer, and runs the first backup service (failure is reported
    and makes the installer exit non-zero after printing the summary).
13. **nginx (unless `--no-nginx`):** installs a standalone Larcombe site
    (`/etc/nginx/sites-available/larcombe.conf` plus an
    `/etc/nginx/sites-enabled` symlink when nginx includes that directory, or
    `/etc/nginx/conf.d/larcombe-site.conf` otherwise), the Larcombe-only
    snippet `/etc/nginx/snippets/larcombe.conf` and
    `/etc/nginx/conf.d/larcombe-limits.conf`, plus
    `/var/www/larcombe/maintenance.html`. Routing is generated from
    `deploy/nginx/larcombe-staging.conf.example` and `larcombe-limits.conf.example`:
    - `ROOT_PATH/u/` is the **only public application surface** (GET/POST,
      rate-limited, 16 KiB body cap); the prefix is stripped so upstream sees
      `/u/<token>`.
    - `ROOT_PATH/static/` is admin/loopback only and **preserves** the
      `ROOT_PATH` prefix (the app's StaticFiles mount expects it).
    - `ROOT_PATH/healthz` is admin/loopback only and strips the prefix.
    - `ROOT_PATH/api/v1/` allows admin CIDRs, optional worker CIDRs and
      loopback (prefix stripped).
    - The portal under `ROOT_PATH/` is admin/loopback only.
    - Security headers, CSP selection for `/u/` (HTML vs `theme.css`),
      X-Forwarded-For overwrite with `$remote_addr`, and maintenance-page error
      handling are adapted from the released template.
    - Before writing, the installer checks existing nginx config for the
      domain. If another config already references it, it refuses with
      guidance instead of adding a duplicate server block or editing a
      co-hosted site. It backs up existing Larcombe nginx files (including the
      maintenance page and sites-enabled symlink), runs `nginx -t`, and
      restores the previous Larcombe files if `nginx -t`, `systemctl reload
      nginx`, `systemctl enable --now nginx` or the active check fails; it
      reloads nginx if active, otherwise starts it. TLS certificate/key
      directives are quoted and paths are strictly validated. It never edits
      `nginx.conf`, other sites or Cloudflare real-IP config.
14. **Doctor summary:** runs `larcombe doctor --json` (non-strict) as
    `larcombe-backup` with `operator-audit.env`, prints each check and continues
    even when doctor exits non-zero. Expected warnings are listed below.
15. **Summary and next steps:** prints paths, listener, allowlists, TLS mode,
    backup fingerprint, the one-time invite URL (fresh only), next steps and
    manual rollback/uninstall notes.

### What is created (summary)

| Path | Purpose / mode |
| --- | --- |
| `/opt/larcombe/app` | application source copied from the checkout/ZIP (`larcombe`). |
| `/opt/larcombe/tools/uv-venv` | dedicated pinned `uv==0.14.0` venv (created by `python3 -m venv` + PyPI wheel, no curl\|sh). |
| `/opt/larcombe/venv` | locked uv environment (`0750`, not group-writable). |
| `/opt/larcombe/env/app.env` | runtime env, `0600 larcombe`. |
| `/opt/larcombe/env/operator-owner.env` | owner/migration env, `0600 larcombe-backup`. |
| `/opt/larcombe/env/operator-audit.env` | audit/doctor env, `0600 larcombe-backup`. |
| `/opt/larcombe/env/backup.env`, `backup.pgpass` | backup job config/credentials, `0600 larcombe-backup`. |
| `/opt/larcombe/backups`, `.work`, `restore-work` | backup/restore work dirs, `0700 larcombe-backup` (when backups enabled). |
| `/opt/larcombe/gpg-backup` | public-only backup keyring, `0700 larcombe-backup`. |
| `/root/larcombe-backup-key-custody` | root-only backup private key + passphrase (`0600`); move to offline custody. |
| `/var/backups/larcombe-install/<UTC>-<pid>/` | backups of any Larcombe env/unit/nginx files replaced by the installer or upgrade. |
| `/etc/systemd/system/larcombe-*.service`, `*.timer`, `larcombe-backup.timer.d/` | Larcombe units/drop-in. |
| `/etc/nginx/sites-available/larcombe.conf` or `/etc/nginx/conf.d/larcombe-site.conf`, `/etc/nginx/snippets/larcombe.conf`, `/etc/nginx/conf.d/larcombe-limits.conf`, `/var/www/larcombe/maintenance.html` | standalone Larcombe site/snippet/limits and maintenance page. |

No firewall changes, no PostgreSQL configuration changes, no nginx.conf
changes, no other-site changes and no automatic TLS issuance.

## TLS, certificates and certbot

For a public deployment, point DNS at the host and use either:

1. **Existing certificates** (for example issued before install):
   set `TLS_CERT` and `TLS_KEY` (or pass `--tls-cert`/`--tls-key`) and run the
   installer/upgrade. The generated site listens on 80 (redirect to HTTPS) and
   443 with the given files, and includes the Larcombe snippet only in the
   443 server block. Paths are validated as strict absolute paths (letters,
   digits, `.`, `_`, `/`, `-` only; no whitespace/quotes/`;`/control or `.`/`..`
   segments), must be readable non-empty regular files (the certbot
   `/etc/letsencrypt/live/...` symlinks to regular files are accepted) and are
   emitted quoted in the generated nginx config. Configure renewal so nginx
   reloads after certificates renew (`deploy/README.md` and the
   [runbook](runbook.md) cover nginx).
2. **HTTP-only bootstrap:** install with `NO_TLS=true` / `--no-tls`, obtain a
   certificate, then re-run with `--upgrade --tls-cert ... --tls-key ...`:
   ```bash
   sudo bash scripts/install.sh --upgrade --config /root/larcombe-install.conf \
     --tls-cert /etc/letsencrypt/live/your.domain/fullchain.pem \
     --tls-key /etc/letsencrypt/live/your.domain/privkey.pem
   ```
   The TLS CLI flags override `NO_TLS=true` in the config file. Re-running
   `--upgrade` rewrites only the Larcombe nginx site/snippet/limits and
   re-tests/reevaluates nginx. Going the other way, `--no-tls`/`NO_TLS=true`
   on an upgrade clears TLS paths loaded from the existing site and installs
   the HTTP-only site.

**What `--no-tls` means.**

- On `localhost` or `127.0.0.1`, the origin is `http://<host>` and an
  HTTP-only Larcombe site is usable for local testing. (DOMAIN is validated
  as a hostname; `::1` is not accepted as DOMAIN — use `localhost` or
  `127.0.0.1` for IPv4/loopback testing.)
- On any other domain, the origin stays `https://<domain>` (the app refuses
  an `http` origin outside loopback and sets secure cookies). The generated
  nginx site listens on HTTP port 80 only. This is intended for an **external
  TLS terminator** that forwards to this nginx HTTP port, or as a pre-certificate
  bootstrap. The portal is **not usable over plain HTTP from the public
  internet**; complete TLS before inviting users.

Certbot notes: DNS-01 is safest on shared hosts (no public port needed).
Standalone requires port 80 to be free during issuance; webroot requires an
existing webroot. If you let a certbot nginx plugin edit the Larcombe site,
re-running the installer's nginx step may overwrite those edits — prefer
`certbot certonly` with DNS-01/webroot, then install the certificate paths via
`--upgrade`. The installer does not configure certbot or renewal.

Set `real_ip`/`CF-Connecting-IP` handling in the host's nginx configuration if
a CDN proxies the host (the installer does not edit `nginx.conf` or global
snippets). The generated portal location overwrites `X-Forwarded-For` with
`$remote_addr`; the app trusts only loopback nginx. `ADMIN_CIDRS`/`WORKER_CIDRS`
must match the **real client IP** seen by nginx — for an owner behind a CDN,
configure real-IP handling first and verify the allowlists from an allowed
client. Do not add public CDN ranges to the app's admin allowlist.

## Access control and shared hosts

- Admin CIDRs are required for a fresh install. Only those addresses (plus
  loopback) reach the portal, static assets, `/healthz` and `/api/v1/`.
  Loopback is always added for local health checks and the Sender App on the
  same host. Use narrow host-only CIDRs; wildcards are refused.
- Worker CIDRs are optional and apply only to `/api/v1/` in addition to admin
  CIDRs and loopback. Keep them to the Sender App's egress addresses.
- To change addresses later, edit the config and run `--upgrade`; the
  installer updates the nginx snippet and the non-secret env allowlists and
  re-tests nginx.
- **Shared-host safety:** the installer refuses a fresh install if a Larcombe
  marker/env, a Larcombe nginx site/snippet or `larcombe-web.service` is
  already present, or if the local PostgreSQL cluster already has a Larcombe
  role/database under the chosen names. It backs up existing Larcombe files
  before replacing them. It never touches non-Larcombe sites, databases or
  config. If the chosen domain is already configured in another nginx file,
  it refuses rather than editing that site; integrate the Larcombe locations
  manually using the templates and [runbook](runbook.md) §6 instead.
- It does not configure the firewall. Open only what you need (80/443 as
  appropriate); do not expose the app port (`127.0.0.1:8000`), PostgreSQL
  (`5432`) or backup/transfer ports. The app listener is loopback only.

## Backups and key custody

Backups are enabled by default. With no pre-existing configuration the
installer creates a fresh GPG keypair, writes only the public key into the
host keyring, stores the private key and passphrase in root-only custody, and
creates `backup.env` and the backup timer. It runs the first backup service
once; if that fails, the installer reports it and exits non-zero after the
summary.

- **Custody:** move `CUSTODY_DIR/larcombe-backup-private.asc` and
  `CUSTODY_DIR/larcombe-backup-passphrase` to offline/root-controlled custody
  separate from the host backup keyring. Never store them in the repo, the
  backup job env or the backup destination. Back up the app master/blind/audit
  keys separately; losing them makes encrypted data/backups unrecoverable.
  `CUSTODY_DIR` must be a canonical dedicated directory under `/root`, `/opt`,
  `/srv` or `/var/lib` on the root disk, not `/tmp`, `/var/backups`, the web
  root, inside `INSTALL_DIR` or inside backup dirs. If it already exists it
  must be a real root-owned `0700` directory; wrong owner/mode fails closed
  and is never silently changed.
- **What is in a backup:** `scripts/backup.sh` runs `pg_dump -Fc` as
  `larcombe_backup` to a **0600 plaintext custom-format temp file** in the
  0700 run work dir under `BACKUP_WORK_DIR` (default
  `/opt/larcombe/backups/.work`), encrypts it with GPG AES-256 to the pinned
  public key, then removes/shreds the temp dump; the EXIT trap cleans the work
  dir on success/failure. Published artifacts (`*.dump.gpg`, manifest,
  SHA-256, anchor, latest) are encrypted and no plaintext remains after
  cleanup; the work dir is never published or remotely copied. `backup.sh` is
  a G7+ tool (0005 audit tables/audit role and `larcombe_backup` role/config).
- **Verification:** the installer's doctor summary expects a backup pass with
  decrypt-tested only when a separate operator restore keyring is configured
  for doctor; without it the summary generally warns that the latest backup is
  not decrypt-tested. Do a restore drill per [runbook](runbook.md) §8 before
  production. Read-only backup verify and restore are operator steps.
- **Off-host:** the default destination is local `$INSTALL_DIR/backups`.
  Configure an off-host `rsync`/`scp`/`sftp` destination in `backup.env` and a
  retention policy before relying on backups for disaster recovery; the
  installer does not choose remote storage.
- **Custom backup/work dirs:** an existing `backup.env`'s `BACKUP_LOCAL_DIR`
  and `BACKUP_WORK_DIR` are preserved on `--upgrade` (an unset work dir falls
  back to `${BACKUP_LOCAL_DIR}/.work`, matching `backup.sh`). The installer
  creates missing configured directories as `0700 larcombe-backup` and
  validates existing ones: owned by `larcombe-backup`, no group/world bits,
  `BACKUP_WORK_DIR` on the same filesystem as `BACKUP_LOCAL_DIR`, and not under
  `/root`, `/home`, `/tmp`, `/var/www` (the unit sets `ProtectHome=true` and
  `backup.sh` forbids web/temp paths). `larcombe-backup.service`'s
  `ReadWritePaths` is rendered from these configured directories rather than
  hard-coded `$INSTALL_DIR/backups`, so `ProtectSystem=strict` allows the
  backup to write there. If you edit the directories in `backup.env`, re-run
  `--upgrade` so the unit is re-rendered and the audit operator env's
  `BACKUP_LOCAL_DIR` is updated.
- **`--no-backup`:** skips the GPG key, `backup.env`, backup units/timer and
  first backup; the backup database role and PGPASSFILE are still created. The
  doctor summary will report missing backup config/timer and services check
  will fail for the missing `larcombe-backup.timer` (expected with
  `--no-backup`). To enable backups later, run `--upgrade` **with an explicit
  `--enable-backup`** (or `ENABLE_BACKUP=true` in the config): if no
  `backup.env`/keyring exists, the installer generates a new backup
  key/config/timer and runs the first backup. A plain `--upgrade` never
  silently rotates keys: if backup config/keyring is missing it errors with
  instructions, and if an existing key/fingerprint is present it is reused
  (a missing public keyring is an error). If `backup.env` exists with a
  fingerprint but its public keyring is missing, restore the keyring, or
  remove `backup.env` and re-run `--upgrade --enable-backup` to generate a
  new key — old encrypted backups still require the old key. On an upgrade
  with `--no-backup`, an already-installed backup timer/unit is not removed
  automatically and is not paused for the migration window — manage it
  manually.

## Doctor expectations

Doctor runs non-strict and prints a summary; it is a report, not the sole
acceptance test. Typical results after a fresh install:

- `config`, `keys`, `database`, `audit`, `deks`, `ip_access`, `filesystem`:
  expected pass.
- `backup`: pass/warn if the latest backup exists (the first backup was just
  run); "not decrypt-tested" is expected until a restore keyring is set up for
  doctor. Without backups the check warns/fails.
- `services`: expects `larcombe-web`, `larcombe-dispatch.timer` and
  `larcombe-backup.timer` active. With `--no-backup`, the missing backup timer
  is reported.
- `http`: DNS/TLS checks. A fresh HTTP-only bootstrap or non-live DNS can fail
  or warn; a certificate expiring in fewer than 45 days warns. Complete DNS,
  TLS and the first login/smoke checks before treating the install as ready.
- `--no-nginx`: configure and verify your own reverse proxy manually; doctor
  still checks the app origin and services.

Run doctor yourself later (it does not print secrets):

```bash
sudo -u larcombe-backup bash -c \
  'set -a; . /opt/larcombe/env/operator-audit.env; set +a; \
   /opt/larcombe/venv/bin/larcombe doctor --json'
```

`--strict` turns warnings into a non-zero result; use it only once DNS, TLS,
backup restore keyring and services are configured.

## Upgrade behaviour

`sudo bash scripts/install.sh --upgrade ...` updates an existing install:

- **Prerequisite — take and verify an encrypted database backup first.** The
  installer does **not** take or verify a database backup before migrating.
  Run `scripts/backup.sh` (G7+ databases) or the runbook §5.1 one-off
  pre-G7 procedure, confirm it decrypts, and record the manifest/SHA-256 and
  the current application commit/venv. A failed upgrade can be rolled back by
  redeploying that old commit and re-syncing `$INSTALL_DIR/venv` with
  `$INSTALL_DIR/tools/uv-venv/bin/uv` (same locked sync), restoring the
  backed-up env/unit/nginx files, and restoring the verified database backup;
  migrations are forward-only.
- Requires the existing install at `INSTALL_DIR` (marker or `env/app.env`).
  For a non-default install directory, pass `--install-dir DIR` on the
  **command line** as well as in any config (upgrade defaults are read from the
  existing install before the config file is loaded). Changing the install
  directory or renaming the existing database on upgrade is refused.
- Reads non-secret defaults from the existing env/units/nginx, backs up the
  existing Larcombe env/unit/nginx files under
  `/var/backups/larcombe-install/...`, copies the new application source and
  runs the locked `uv sync`.
- Preserves env secrets, database data, GPG keyring/fingerprint and existing
  users/owner (normal upgrades issue **no** new invite). Updates non-secret
  fields (origin, root path, allowlists, web dir, backup time, backup local
  dir in the audit operator env) and renders `larcombe-backup.service`
  `ReadWritePaths` from the preserved `BACKUP_LOCAL_DIR`/`BACKUP_WORK_DIR`
  (creating/validating the directories as described under
  [Backups and key custody](#backups-and-key-custody)). `--no-tls`/
  `NO_TLS=true` clears previously loaded TLS paths so TLS→HTTP-only works.
  Missing backup key/config on upgrade is an error unless `--enable-backup`
  explicitly asks to generate a new key (never rotates existing keys).
- **Partial fresh-install recovery:** if a fresh install stopped after the
  marker/env/migrations but before the first owner was created (or before
  keys), re-run `--upgrade --bootstrap --admin-email <email>` (optionally
  `--admin-slug`, `--admin-display-name`). This explicitly runs
  `larcombe admin bootstrap` again and prints the one-time invite URL
  once; `keys init --all` then provisions the tenant DEK. It fails instead of
  issuing an invite when the owner already has a confirmed passkey/TOTP.
  Without `--bootstrap`, upgrades never run bootstrap or issue invites.
- Runs migrations, then re-applies `setup_app_role.sql` with the existing env
  credentials, then `audit init`/`keys init` (idempotent), and re-installs
  units/nginx/limits, re-tests nginx, restarts active services/timers and runs
  a new backup. During the migration/role/audit window it stops
  `larcombe-web`, `larcombe-dispatch.timer` and any running
  `larcombe-dispatch.service` (old writers), plus `larcombe-backup.timer`
  and any running `larcombe-backup.service` when backups are enabled; starts
  them again after the schema/roles/audit steps and unit install (and runs the
  first backup). If an upgrade fails midway the web/dispatch/backup
  services/timer may remain stopped — inspect the error, restore
  files/backup or fix forward, then start them manually. Read the release
  notes and [runbook](runbook.md) §5 before an upgrade.

## Rollback and uninstall (manual)

The installer has no automatic destructive uninstall. Review before running.

- **Failed upgrade / bad config:** stop `larcombe-web` and the dispatch timer
  (and any running dispatch/backup service); restore the previous Larcombe
  env/unit/nginx files from the `/var/backups/larcombe-install/<UTC>-<pid>/`
  directory printed in the summary (or the latest such directory), then run
  `nginx -t`, `systemctl daemon-reload` and restart the services. Redeploy the
  recorded old application commit/venv if code changed, then restore the
  verified pre-upgrade encrypted backup taken before the upgrade with matching
  code/keys ([runbook](runbook.md) §12). Database migrations are
  forward-only; the installer itself does not take or roll back a database
  backup.
- **Remove the service:** stop/disable `larcombe-web`, `larcombe-dispatch.timer`
  and `larcombe-backup.timer` (and `larcombe-backup.service` if present);
  remove only the Larcombe nginx site/snippet/limits files if this installer
  created them and reload nginx; drop the database/roles only if you
  intentionally accept data loss. Remove `$INSTALL_DIR` only after securing
  keys, custody files and backups. Never delete keys, custody files or backups
  without custody/retention sign-off.

See [runbook](runbook.md) for backup/restore, nginx and key-rotation detail,
[deployment notes](deployment-notes.md) for the release deployment checklist,
[tenant guide](tenant-guide.md) for first sign-in and sending setup, and
[deploy/README.md](../deploy/README.md) for unit/env/template reference.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| "run from a Larcombe git clone or extracted release ZIP" | Run from the directory containing `pyproject.toml`/`scripts/install.sh`, not from `/opt/larcombe/app`. |
| "existing Larcombe install/config was detected" | An install exists (marker/env/Larcombe nginx/unit). Use `--upgrade` for that install or a different host/dir/domain. |
| "PostgreSQL already has ... roles or database" | The local cluster is not fresh for those names. Use `--upgrade` for an existing Larcombe database or choose another `DB_NAME`; do not delete unrelated data. |
| "provide both TLS_CERT and TLS_KEY, or use NO_TLS=true/--no-tls" | Supply both cert/key paths or pass `--no-tls` (or `NO_TLS=true`). CLI TLS paths override `NO_TLS=true`; `--no-tls`/`NO_TLS=true` clears previously loaded TLS paths on upgrade. |
| "TLS_CERT is not readable" / TLS path rejected | Check paths/permissions as root; the certificate/key must be readable non-empty regular files at a strict absolute path (`[A-Za-z0-9._/-]`, no whitespace/quotes/`;`/control or `.`/`..` segments). Certbot live symlinks to regular files are allowed. |
| "existing nginx configuration references DOMAIN" | Another nginx site uses that hostname. Use a dedicated hostname or integrate the Larcombe snippet manually (runbook §6). |
| nginx -t/reload/start failed after install | The installer restores previous Larcombe site/snippet/limits, sites-enabled symlink and maintenance page (deleting files that were newly created) and exits; fix the reported issue and re-run. Backups are under `/var/backups/larcombe-install/`. |
| apt/uv/network failures | Install requires network. Re-run after fixing package/network access; `--dry-run` shows missing prerequisites without installing. |
| uv/Python/venv errors | Pinned `uv==0.14.0` is installed from the PyPI wheel into `$INSTALL_DIR/tools/uv-venv` via `python3 -m venv` + pip (no `curl \| sh`); check network/TLS and `python3-venv`/`ensurepip`. `$INSTALL_DIR/tools`, `$INSTALL_DIR/python` and `$INSTALL_DIR/venv` are owned by `larcombe` (venv `0750`, not group-writable). The sync is locked (`--all-packages --dev --locked`). |
| Migration fails | Read the migration error; ensure PostgreSQL 16 is running and the owner URL in `operator-owner.env` is valid. Database migrations are forward-only; restore a verified backup if needed. |
| `alembic current` not `0006_g7_encryption` | The installer stops; run `alembic upgrade head` with the owner env and inspect errors before re-running `--upgrade`. |
| First backup failed | The summary warns and the installer exits non-zero. Check `systemctl status larcombe-backup.service`, `journalctl -u larcombe-backup`, `backup.env`, the public keyring and `gpg` errors. |
| Doctor backup warning "not decrypt-tested" | Expected without a separate operator restore keyring. Do the restore drill; configure doctor/restore keyring per runbook. |
| Doctor services/backup failure with `--no-backup` | Expected: no `larcombe-backup.timer`/backup. Enable backups with `--upgrade --enable-backup` when ready (explicitly generates a new key/config if none exists; never rotates existing keys). |
| Doctor `http` failure/warning | DNS/TLS not live yet, certificate expiring soon, or HTTP-only bootstrap. Complete DNS/TLS; check `nginx -t` and reload/renew. |
| Locked out of the portal (403) | Your client IP is not in `ADMIN_CIDRS` (or real-IP handling is misconfigured behind a CDN). Update CIDRs via `--upgrade` from an allowed path; keep loopback access via the host. |
| Lost invite URL | The URL is only printed once and never stored. Issue a new invite with `larcombe admin bootstrap` using `operator-owner.env` (tenant guide). |
| Config parsing errors | Use one `KEY=VALUE` per line, comments on their own line, no unknown keys; see `scripts/install.conf.example`. |
| Permission denied reading operator env | Operator env files are `0600 larcombe-backup`. Run operator commands as `larcombe-backup` (or root where documented); do not widen modes. |
| Custom backup dir error / backup cannot write | `BACKUP_LOCAL_DIR` and `BACKUP_WORK_DIR` must be persistent directories owned `0700` by `larcombe-backup`, on the same filesystem, not under `/tmp`, `/var/www`, `/root` or `/home`. Fix the directories or `backup.env`, then re-run `--upgrade` so `larcombe-backup.service` `ReadWritePaths` is re-rendered and `operator-audit.env` is updated. |
| INSTALL_DIR/CUSTODY_DIR rejected | INSTALL_DIR must be canonical under `/opt`, `/srv`, `/mnt` or `/data` (no symlink components, `.`/`..`, system/tmp/home/root/backup/web paths). CUSTODY_DIR must be canonical under `/root`, `/opt`, `/srv` or `/var/lib`, root-owned `0700` if it exists, not under `/tmp`/`/var/backups`/web/install/backup dirs. Fix the path; existing wrong-owner/mode custody is not silently changed. |
| Existing `larcombe`/`larcombe-backup` user refused | Service accounts must have a nologin/false shell, non-zero UID and no privileged groups (`sudo`/`admin`/`wheel`/`root`/`docker`/`lxd`/`disk`). Use dedicated accounts or remove the conflicting user; the installer fails closed before creating/modifying Larcombe accounts/directories/services. |
| Fresh install stopped partway, no owner/invite | Re-run `--upgrade --bootstrap --admin-email <email>` (plus `--admin-slug`/`--admin-display-name` if needed) to explicitly run first-owner bootstrap, then keys init provisions the DEK. Normal `--upgrade` never issues an invite. |
| `--upgrade` says backup keyring/config is missing | Restore the public keyring/`backup.env`, or pass `--enable-backup` to explicitly generate a new backup key/config (new key cannot decrypt old backups), or use `--no-backup`. Plain `--upgrade` never silently rotates keys. |
| "INSTALL_DIR must not be the source checkout or inside it" | Move the clone/extracted ZIP outside the install directory (and don't place INSTALL_DIR inside the source tree) before running the installer. |
| Existing source `documents/` or local secrets not copied | Expected: clean copy excludes `documents/`, local `install.conf`, `.env*`, `secrets/`, `backups/`, custody/GPG dirs and local key/pem/pgpass files. |

## Testing and limits

What has been exercised in this repository:

- `bash -n scripts/install.sh` syntax check.
- `--dry-run` with `scripts/install.conf.example` and variants: `--no-backup`,
  `--no-nginx`, `--domain localhost --no-tls`, TLS paths overriding
  `NO_TLS=true`, missing/invalid admin email, invalid/wildcard CIDRs, invalid
  DB name, existing-install refusal, upgrade-without-install refusal,
  upgrade DB-rename refusal, `--no-tls` clearing loaded TLS paths, `--bootstrap`
  and `--enable-backup` upgrade plans, and simulated upgrade dry-run; dry-run
  created no target files. Validation refusals exercised for `.`/`..`/
  system/tmp/backup/web INSTALL_DIR paths, symlink canonicalization, unsafe
  CUSTODY_DIR paths and TLS path injection/control characters.
- Static rendering of the nginx snippet (prefix stripping/preserving, ports,
  allowlists, headers/placeholders) for the default and a custom
  `ROOT_PATH=/mail` (the maintenance location/alias stays
  `/larcombe-maintenance.html` -> `/var/www/larcombe/maintenance.html`, matching
  the file the installer creates) and TLS/no-TLS site blocks, plus systemd
  unit path/port substitution and `larcombe-backup.service` `ReadWritePaths`
  rendered from custom `BACKUP_LOCAL_DIR`/`BACKUP_WORK_DIR`. `nginx -t` itself
  is run only on the target host because no nginx is installed in the test
  environment.
- Source/stub checks: `bash -n`; dry-run plan order (users before directories,
  then pinned uv); no `curl | sh`/`astral.sh` uv download path; `run_doctor_report`
  uses a root `mktemp` directory with trap cleanup (no fixed `/tmp` error
  file); `ensure_users` rejects simulated login-shell/privileged accounts;
  rsync exclude flags keep `documents/`, local `install.conf` and local
  secret/backup patterns out of the copy; source/install overlap refusals;
  nginx rollback path list includes the maintenance page and reload/start
  failures trigger restore (static/stub only).
- Source/public-safety scan: no owner IPs, internal hostnames or generated
  secrets in the installer, example config or this guide.

What is **not** claimed:

- No full end-to-end install has been run by the authors on a fresh Ubuntu
  24.04 host. Package installation, PostgreSQL bootstrap, GPG key generation,
  first backup, nginx live test and first login must be verified on a
  disposable host before production.
- Not tested on other distributions/versions, non-systemd systems, remote
  PostgreSQL, or hosts where PostgreSQL 16/nginx/config differ.
- TLS issuance/renewal, firewall rules, CDN real-IP config and off-host backup
  destinations are operator steps and are not automated.
- The installer does not guarantee a restore or backup correctness; run the
  restore drill and verify encrypted off-host copies.
- `--dry-run` on non-Ubuntu hosts warns but does not prove the target OS;
  real installs enforce Ubuntu 24.04 and root.
