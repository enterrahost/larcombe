"""Command line entry point for the Larcombe control plane.

``doctor`` remains the G0 placeholder until G7; ``admin bootstrap`` is the
privileged G2 path that creates identity rows and prints a one-time invite URL.
G4 adds module inventory and policy citation/upgrade commands (ADR 0006 §8).
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections.abc import Sequence

from larcombe_core import __version__

DOCTOR_PLACEHOLDER = "not implemented yet"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

    ``prog`` is fixed so the usage line and ``--version`` output are the same
    whether the command is started from the console script or ``python -m``.
    """
    parser = argparse.ArgumentParser(prog="larcombe", description="Larcombe control plane.")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    doctor_parser = subparsers.add_parser("doctor", help="Read-only G7 control-plane checks.")
    doctor_parser.add_argument("--json", action="store_true", dest="as_json")
    doctor_parser.add_argument("--strict", action="store_true")
    admin_parser = subparsers.add_parser("admin", help="Privileged administration commands.")
    admin_sub = admin_parser.add_subparsers(dest="admin_command", metavar="<command>")
    bootstrap_parser = admin_sub.add_parser(
        "bootstrap",
        help="Create a tenant/user/membership if absent and issue a one-time invite URL.",
    )
    bootstrap_parser.add_argument("--tenant", required=True, help="Tenant slug.")
    bootstrap_parser.add_argument("--email", required=True, help="Invitee email address.")
    bootstrap_parser.add_argument(
        "--role",
        default="owner",
        choices=("owner", "operator", "viewer"),
        help="Membership role (default: owner).",
    )
    bootstrap_parser.add_argument("--display-name", default=None, help="User display name.")

    modules_parser = subparsers.add_parser(
        "modules", help="Inspect installed compliance modules."
    )
    modules_sub = modules_parser.add_subparsers(dest="modules_command", metavar="<command>")
    modules_list = modules_sub.add_parser(
        "list", help="List available compliance modules and their sources."
    )
    modules_list.add_argument(
        "--all",
        action="store_true",
        help="Also list rejected/unavailable entry points with diagnostics.",
    )

    policies_parser = subparsers.add_parser(
        "policies", help="Inspect and upgrade compliance policies."
    )
    policies_sub = policies_parser.add_subparsers(dest="policies_command", metavar="<command>")
    show_parser = policies_sub.add_parser(
        "show", help="Show a policy, its pinned module sources and upgrade history."
    )
    show_parser.add_argument("policy_id", nargs="?", help="Policy id (or list with --tenant).")
    show_parser.add_argument("--tenant", default=None, help="Tenant slug for RLS-scoped access.")
    explain_parser = policies_sub.add_parser(
        "explain", help="Explain one reason code with its cited module sources."
    )
    explain_parser.add_argument("policy_id", help="Policy id.")
    explain_parser.add_argument("reason_code", help="Reason code to explain.")
    explain_parser.add_argument("--tenant", default=None, help="Tenant slug for RLS-scoped access.")
    upgrade_parser = policies_sub.add_parser(
        "upgrade", help="Explicitly upgrade a policy's pinned module version."
    )
    upgrade_parser.add_argument("policy_id", help="Policy id.")
    upgrade_parser.add_argument("--to-version", required=True, help="Target module version.")
    upgrade_parser.add_argument("--tenant", default=None, help="Tenant slug for RLS-scoped access.")
    dispatch_parser = subparsers.add_parser(
        "dispatch", help="Run the G5 pre-flight re-assessor and lease-expiry reaper."
    )
    dispatch_parser.add_argument("--once", action="store_true", help="Run one pass and exit.")
    dns_parser = subparsers.add_parser(
        "dns", help="Read-only SPF/DKIM/DMARC diagnostics."
    )
    dns_sub = dns_parser.add_subparsers(dest="dns_command", metavar="<command>")
    dns_check = dns_sub.add_parser("check", help="Check SPF, DKIM and DMARC records.")
    dns_check.add_argument("--domain", required=True)
    dns_check.add_argument("--selector", required=True)
    dns_check.add_argument("--json", action="store_true", dest="as_json")
    audit_parser = subparsers.add_parser("audit", help="Audit chain init/verify/export/anchor.")
    audit_sub = audit_parser.add_subparsers(dest="audit_command", metavar="<command>")
    audit_init = audit_sub.add_parser(
        "init", help="One-way backfill/initialize existing audit rows."
    )
    audit_init.add_argument("--all", action="store_true")
    audit_init.add_argument("--tenant", default=None, help=argparse.SUPPRESS)
    audit_verify = audit_sub.add_parser("verify", help="Verify audit chains.")
    audit_verify.add_argument("--tenant", default=None)
    audit_verify.add_argument("--global", action="store_true", dest="global_")
    audit_verify.add_argument("--all", action="store_true")
    audit_verify.add_argument("--anchor-file", default=None)
    audit_verify.add_argument("--require-head", action="store_true")
    audit_verify.add_argument("--allow-unchained", action="store_true")
    audit_verify.add_argument("--json", action="store_true", dest="as_json")
    audit_verify.add_argument("--strict", action="store_true")
    audit_export = audit_sub.add_parser("export", help="Export an audit chain as JSONL.")
    audit_export.add_argument("--tenant", default=None)
    audit_export.add_argument("--global", action="store_true", dest="global_")
    audit_export.add_argument("--all", action="store_true")
    audit_export.add_argument("--format", default="jsonl")
    audit_export.add_argument("--output", default=None)
    audit_anchor = audit_sub.add_parser("anchor", help="Write an external audit anchor.")
    audit_anchor.add_argument("--tenant", default=None)
    audit_anchor.add_argument("--global", action="store_true", dest="global_")
    audit_anchor.add_argument("--all", action="store_true")
    audit_anchor.add_argument("--output", required=True)
    keys_parser = subparsers.add_parser("keys", help="Tenant DEK provisioning and rotation.")
    keys_sub = keys_parser.add_subparsers(dest="keys_command", metavar="<command>")
    keys_init = keys_sub.add_parser("init", help="Create active tenant DEK(s) if absent.")
    keys_init.add_argument("--tenant", default=None)
    keys_init.add_argument("--all", action="store_true")
    keys_rotate = keys_sub.add_parser("rotate", help="Rotate tenant DEK(s) and mutable rows.")
    keys_rotate.add_argument("--tenant", default=None)
    keys_rotate.add_argument("--all", action="store_true")
    keys_rotate.add_argument("--dry-run", action="store_true")
    keys_rotate.add_argument("--resume", action="store_true")
    keys_rotate.add_argument("--batch", type=int, default=100)
    return parser


def _print_source(source, *, indent: str = "  ") -> None:
    print(
        f"{indent}source {source.id} | {source.title} | {source.url} | "
        f"official={str(source.official).lower()} | accessed={source.accessed_at or '-'} | "
        f"provision={source.provision or '-'}"
    )


def _cmd_modules_list(args: argparse.Namespace) -> int:
    from sqlalchemy import create_engine

    from larcombe_core.compliance import loader
    from larcombe_core.config import Settings

    result = loader.discover_modules()
    settings = Settings()
    url = settings.admin_database_url or settings.database_url
    if url:
        engine = create_engine(url)
        try:
            loader.record_module_observations(engine, discovery=result)
        except Exception:
            pass
        finally:
            engine.dispose()
    if not result.modules:
        print("No compliance modules are available.")
    for module_id in sorted(result.modules):
        metadata = result.modules[module_id].metadata
        sticky = metadata.sticky_mark if metadata.sticky_mark is not None else "-"
        print(
            f"module {metadata.id} version={metadata.version} "
            f"contract={metadata.contract_version} "
            f"jurisdictions={','.join(metadata.jurisdictions)} "
            f"strictness={metadata.strictness} sticky_mark={sticky}"
        )
        print(f"  requires: {', '.join(sorted(metadata.requires)) or '-'}")
        for source in metadata.sources:
            _print_source(source)
    if args.all:
        print("unavailable entry points:")
        if not result.diagnostics:
            print("  none")
        for diagnostic in result.diagnostics:
            print(
                f"  entry={diagnostic.entry_point or '-'} "
                f"module_id={diagnostic.module_id or '-'} reason={diagnostic.reason}"
            )
    return 0


def _open_admin_session():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from larcombe_core.config import Settings

    settings = Settings()
    if not settings.admin_database_url:
        raise RuntimeError(
            "LARCOMBE_ADMIN_DATABASE_URL is required for policies commands"
        )
    engine = create_engine(settings.admin_database_url)
    return engine, Session(engine)


def _resolve_policy(session, policy_id: str, tenant_slug: str | None):
    from sqlalchemy import select

    from larcombe_core.db.models import CompliancePolicy, Tenant
    from larcombe_core.db.repository import tenant_repository

    try:
        policy_uuid = uuid.UUID(policy_id)
    except ValueError:
        raise ValueError("invalid policy id") from None
    if tenant_slug:
        tenant = session.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
        if tenant is None:
            raise LookupError(f"tenant {tenant_slug!r} not found")
        repo = tenant_repository(session, tenant.id, cipher=None)
        policy = repo.get(CompliancePolicy, policy_uuid)
        if policy is None:
            raise LookupError("policy not found")
        return repo, policy
    policy = session.get(CompliancePolicy, policy_uuid)
    if policy is None:
        raise LookupError(
            "policy not found (use a privileged admin role or --tenant <slug>)"
        )
    repo = tenant_repository(session, policy.tenant_id, cipher=None)
    policy = repo.get(CompliancePolicy, policy_uuid)
    if policy is None:
        raise LookupError("policy not found")
    return repo, policy


def _cmd_policies_show(args: argparse.Namespace) -> int:
    from sqlalchemy import select, text

    from larcombe_core.compliance import loader
    from larcombe_core.db.models import CompliancePolicy, List

    engine, session = _open_admin_session()
    try:
        if not args.policy_id:
            if not args.tenant:
                raise ValueError("provide a policy id or --tenant <slug>")
            from larcombe_core.db.models import Tenant
            from larcombe_core.db.repository import tenant_repository

            tenant = session.scalar(select(Tenant).where(Tenant.slug == args.tenant))
            if tenant is None:
                raise LookupError(f"tenant {args.tenant!r} not found")
            repo = tenant_repository(session, tenant.id, cipher=None)
            policies = list(
                session.scalars(
                    repo.select(CompliancePolicy).order_by(
                        CompliancePolicy.created_at, CompliancePolicy.id
                    )
                ).all()
            )
            if not policies:
                print("No policies are available.")
                return 0
            for policy in policies:
                print(
                    f"policy {policy.id} name={policy.name!r} module={policy.module_id} "
                    f"version={policy.module_version} strictness={policy.strictness}"
                )
            return 0
        repo, policy = _resolve_policy(session, args.policy_id, args.tenant)
        loaded = loader.get_loaded_module(policy.module_id, version=policy.module_version)
        list_count = repo.count(List, List.policy_id == policy.id)
        print(f"policy {policy.id}")
        print(f"  name: {policy.name}")
        print(
            f"  module: {policy.module_id} version {policy.module_version} "
            f"contract {policy.module_contract_version or '-'}"
        )
        print(f"  strictness: {policy.strictness}")
        print(f"  sticky_mark: {policy.sticky_mark or '-'}")
        print(f"  disabled: {'yes' if policy.disabled_at else 'no'}")
        print(f"  list_count: {list_count}")
        print("  config:")
        print(json.dumps(policy.config_json or {}, indent=2, sort_keys=True))
        if loaded is None:
            print("  module sources: module unavailable (pinned version not installed)")
        else:
            print("  module sources:")
            for source in loaded.metadata.sources:
                _print_source(source, indent="    ")
        upgrade_rows = session.execute(
            text(
                "SELECT before_json, after_json, created_at, actor_type, actor_id "
                "FROM audit_log WHERE tenant_id = :t AND action = 'policy.module_upgrade' "
                "AND target_id = :p ORDER BY id DESC LIMIT 20"
            ),
            {"t": str(policy.tenant_id), "p": str(policy.id)},
        ).all()
        print("  recent upgrades:")
        if not upgrade_rows:
            print("    none")
        for row in upgrade_rows:
            created = row.created_at.isoformat() if row.created_at else ""
            print(
                f"    {created} before={json.dumps(row.before_json, sort_keys=True)} "
                f"after={json.dumps(row.after_json, sort_keys=True)}"
            )
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_policies_explain(args: argparse.Namespace) -> int:
    from larcombe_contracts import Explanation
    from larcombe_core.compliance import loader

    engine, session = _open_admin_session()
    try:
        _repo, policy = _resolve_policy(session, args.policy_id, args.tenant)
        loaded = loader.get_loaded_module(policy.module_id, version=policy.module_version)
        if loaded is None:
            raise LookupError(
                f"module {policy.module_id} version {policy.module_version} is unavailable"
            )
        try:
            explanation = loaded.module.explain(args.reason_code)
        except Exception:
            raise ValueError(
                f"reason code {args.reason_code!r} is not explained by the module"
            ) from None
        if (
            not isinstance(explanation, Explanation)
            or not isinstance(explanation.text, str)
            or not explanation.text.strip()
        ):
            raise ValueError("module returned an invalid explanation")
        source_ids = tuple(explanation.source_ids)
        sources_by_id = {source.id: source for source in loaded.metadata.sources}
        if not source_ids or any(source_id not in sources_by_id for source_id in source_ids):
            raise ValueError("module explanation cites unknown or missing sources")
        print(f"reason: {args.reason_code}")
        print(f"module: {loaded.metadata.id} version {loaded.metadata.version}")
        print(f"explanation: {explanation.text}")
        for source_id in source_ids:
            source = sources_by_id[source_id]
            _print_source(source, indent="  citation ")
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_policies_upgrade(args: argparse.Namespace) -> int:
    from larcombe_core.compliance.upgrade import upgrade_policy

    engine, session = _open_admin_session()
    try:
        repo, policy = _resolve_policy(session, args.policy_id, args.tenant)
        updated = upgrade_policy(repo, policy.id, args.to_version, actor_type="system")
        print(
            f"policy {updated.id} upgraded to module {updated.module_id} "
            f"version {updated.module_version} strictness={updated.strictness}"
        )
        return 0
    finally:
        session.close()
        engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        from larcombe_core.doctor import run_doctor

        return run_doctor(as_json=bool(args.as_json), strict=bool(args.strict))
    if args.command == "audit":
        from larcombe_core.g7_cli import cmd_audit

        return cmd_audit(args)
    if args.command == "keys":
        from larcombe_core.g7_cli import cmd_keys

        return cmd_keys(args)
    if args.command == "admin":
        if args.admin_command == "bootstrap":
            from larcombe_core.auth.bootstrap import bootstrap

            try:
                result = bootstrap(
                    tenant_slug=args.tenant,
                    email=args.email,
                    role=args.role,
                    display_name=args.display_name,
                )
            except (ValueError, RuntimeError) as exc:
                print(f"larcombe admin bootstrap: {exc}", file=sys.stderr)
                return 1
            # The raw invite token is printed once and never stored or logged.
            print(result["invite_url"])
            return 0
        print("usage: larcombe admin bootstrap --tenant <slug> --email <address>", file=sys.stderr)
        return 2
    if args.command == "modules":
        if args.modules_command == "list":
            try:
                return _cmd_modules_list(args)
            except (ValueError, LookupError, RuntimeError) as exc:
                print(f"larcombe modules list: {exc}", file=sys.stderr)
                return 1
        print("usage: larcombe modules list [--all]", file=sys.stderr)
        return 2
    if args.command == "policies":
        handlers = {
            "show": _cmd_policies_show,
            "explain": _cmd_policies_explain,
            "upgrade": _cmd_policies_upgrade,
        }
        handler = handlers.get(args.policies_command or "")
        if handler is None:
            print(
                "usage: larcombe policies <show|explain|upgrade> ...", file=sys.stderr
            )
            return 2
        try:
            return handler(args)
        except (ValueError, LookupError, RuntimeError) as exc:
            print(f"larcombe policies {args.policies_command}: {exc}", file=sys.stderr)
            return 1
    if args.command == "dispatch":
        import time

        from sqlalchemy import create_engine

        from larcombe_core import clock
        from larcombe_core.config import Settings
        from larcombe_core.db.runtime_role import assert_runtime_role
        from larcombe_core.g5.dispatch import dispatch_once
        from larcombe_core.keys import build_field_cipher

        try:
            settings = Settings()
            if not settings.database_url:
                raise RuntimeError("LARCOMBE_DATABASE_URL is required for dispatch")
            engine = create_engine(settings.database_url)
            assert_runtime_role(engine)
            cipher, audit_ring = build_field_cipher(settings, engine)
            if audit_ring is None:
                raise RuntimeError("LARCOMBE_AUDIT_KEY is required for dispatch")
            from larcombe_core.audit_chain import configure_audit_ring

            configure_audit_ring(audit_ring)
        except (ValueError, RuntimeError) as exc:
            if "engine" in locals():
                engine.dispose()
            print(f"larcombe dispatch: {exc}", file=sys.stderr)
            return 1
        try:
            while True:
                counts = dispatch_once(engine, settings, cipher, clock.now())
                if args.once:
                    print(
                        f"dispatch: tenants={counts['tenants']} reaped={counts['reaped']} "
                        f"preflighted={counts['preflighted']}"
                    )
                    return 0
                time.sleep(settings.dispatch_interval_seconds)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            print(f"larcombe dispatch: {type(exc).__name__}", file=sys.stderr)
            return 1
        finally:
            engine.dispose()
    if args.command == "dns":
        import json

        from larcombe_core.g6.dns_check import check_dns

        if args.dns_command != "check":
            print("usage: larcombe dns check --domain DOMAIN --selector SELECTOR", file=sys.stderr)
            return 2
        try:
            result = check_dns(args.domain, args.selector)
        except ValueError as exc:
            print(f"larcombe dns check: {exc}", file=sys.stderr)
            return 2
        except Exception:
            print("larcombe dns check: resolver_error", file=sys.stderr)
            return 1
        if args.as_json:
            print(json.dumps(result, sort_keys=True))
        else:
            for name in ("spf", "dkim", "dmarc"):
                record = result[name]
                print(f"{name.upper()}: {record['status']} - {record['summary']}")
                for warning in record.get("warnings", []):
                    print(f"  warning: {warning}")
            for error in result.get("errors", []):
                print(f"error: {error}")
            print("This is a diagnostic only; it does not certify compliance.")
        return 1 if result.get("errors") else 0
    parser.print_help()
    return 0
