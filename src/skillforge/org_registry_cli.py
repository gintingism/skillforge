"""CLI command for organization registry governance."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from .errors import SkillForgeError
from .org_registry import (
    OrgRegistryPolicy,
    quarantine_untrusted_updates,
    render_quarantine_markdown,
    scaffold_org_registry,
)
from .org_registry_federation import sign_registry_policy, sync_signed_registry_policy
from .skill import SkillPackage


def org_registry_command(
    action: str = typer.Argument(..., help="Action: init, validate, check, sign, sync, approve, quarantine, revoke, or quarantine-untrusted."),
    policy_file: Path = typer.Argument(Path("registry-policy.yaml"), help="Path to organization registry-policy.yaml."),
    org: str = typer.Option("acme", "--org", help="Organization slug (used with init)."),
    namespace: str = typer.Option("com.acme", "--namespace", help="Verified reverse-domain namespace (used with init)."),
    entry_id: str | None = typer.Option(None, "--id", help="Registry entry ID (e.g. com.acme/my-skill)."),
    skill_path: Path | None = typer.Option(None, "--path", help="Local skill directory or SKILL.md (used with check/approve)."),
    registry_url: str | None = typer.Option(None, "--url", help="HTTPS URL of the signed registry-policy.yaml mirror."),
    signature_url: str | None = typer.Option(None, "--signature-url", help="HTTPS URL of its detached Ed25519 hex signature."),
    key_file: Path | None = typer.Option(None, "--key-file", help="Ed25519 private key for sign or trusted public key for sync."),
    signature_file: Path | None = typer.Option(None, "--signature-file", help="Detached signature output path for sign."),
    candidate_file: Path | None = typer.Option(None, "--candidate", help="Incoming registry-policy.yaml to compare against baseline (quarantine-untrusted)."),
    trusted_upstream: list[str] | None = typer.Option(None, "--trusted-upstream", help="Allowed HTTPS upstream URL prefix (repeatable)."),
    report_md: Path | None = typer.Option(None, "--report-md", help="Write Markdown quarantine summary for CI PR comments."),
    write: bool = typer.Option(False, "--write", help="Persist quarantined statuses back to the candidate/policy file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Manage a federated organization subregistry (allowlist, quarantine/approve/revoke, SHA-256 pinning)."""
    act = action.strip().lower()
    try:
        if act == "init":
            policy = scaffold_org_registry(org=org, domain_ns=namespace)
            policy.save(policy_file)
            out = {"initialized": True, "path": str(policy_file), "organization": org, "namespaces": policy.verified_namespaces}
            typer.echo(json.dumps(out, indent=2) if json_output else f"Initialized organization subregistry policy -> {policy_file}")
            return

        if act == "sync":
            if not registry_url or not signature_url or key_file is None:
                raise SkillForgeError("org-registry sync requires --url, --signature-url, and --key-file")
            written = sync_signed_registry_policy(registry_url, signature_url, key_file, policy_file)
            out = {"synced": True, "path": str(written)}
            typer.echo(json.dumps(out, indent=2) if json_output else f"Verified and synced signed registry policy -> {written}")
            return

        if act == "sign":
            if key_file is None:
                raise SkillForgeError("org-registry sign requires --key-file <private-key.pem>")
            written = sign_registry_policy(policy_file, key_file, signature_file or Path(f"{policy_file}.sig"))
            out = {"signed": True, "path": str(written)}
            typer.echo(json.dumps(out, indent=2) if json_output else f"Signed registry policy -> {written}")
            return

        policy = OrgRegistryPolicy.load(policy_file)

        if act == "validate":
            issues = policy.validate_governance()
            passed = len(issues) == 0
            out = {"passed": passed, "organization": policy.organization, "entries": len(policy.entries), "issues": issues}
            if json_output:
                typer.echo(json.dumps(out, indent=2))
            else:
                typer.echo(f"Org Registry '{policy.organization}': {'VALID' if passed else 'INVALID'} ({len(issues)} issue(s))")
                for issue in issues:
                    typer.echo(f"  - {issue}")
            if not passed:
                raise typer.Exit(code=1)
            return

        if act == "check":
            if not entry_id or skill_path is None:
                raise SkillForgeError("org-registry check requires --id <namespace/name> and --path <skill_dir>")
            package = SkillPackage.load(skill_path)
            result = policy.evaluate_skill_package(entry_id, package)
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                verdict = "ALLOWED" if result["allowed"] else "DENIED"
                typer.echo(f"[{verdict}] {result['id']} (status={result['status']}, score={result['audit_score']}/100)")
                for reason in result["reasons"]:
                    typer.echo(f"  - {reason}")
            if not result["allowed"]:
                raise typer.Exit(code=1)
            return

        if act in {"approve", "quarantine", "revoke"}:
            if not entry_id:
                raise SkillForgeError(f"org-registry {act} requires --id <namespace/name>")
            status_map = {"approve": "approved", "quarantine": "quarantine", "revoke": "revoked"}
            entry = policy.set_status(entry_id, status_map[act])
            if act == "approve":
                if skill_path is not None:
                    entry.sha256 = SkillPackage.load(skill_path).compute_sha256()
                elif not entry.sha256:
                    raise SkillForgeError(
                        f"Cannot approve '{entry.id}' without a pinned sha256; pass --path <skill_dir>"
                    )
            policy.save(policy_file)
            out = {"updated": True, "entry": entry.to_dict()}
            if json_output:
                typer.echo(json.dumps(out, indent=2))
            else:
                typer.echo(f"Updated '{entry.id}' -> status={entry.status} (sha256={entry.sha256[:12] or 'unpinned'})")
            return

        if act == "quarantine-untrusted":
            if candidate_file is None:
                raise SkillForgeError(
                    "org-registry quarantine-untrusted requires --candidate <incoming-policy.yaml> to compare against the baseline"
                )
            target_path = candidate_file
            baseline = OrgRegistryPolicy.load(policy_file)
            candidate = OrgRegistryPolicy.load(target_path)
            q_report = quarantine_untrusted_updates(
                baseline,
                candidate,
                trusted_upstreams=trusted_upstream,
            )
            if write and q_report["quarantined_count"] > 0:
                candidate.save(target_path)
            if report_md is not None:
                report_md.parent.mkdir(parents=True, exist_ok=True)
                report_md.write_text(render_quarantine_markdown(q_report), encoding="utf-8")
            if json_output:
                typer.echo(json.dumps(q_report, indent=2))
            else:
                typer.echo(render_quarantine_markdown(q_report).rstrip())
            if not q_report["clean"]:
                raise typer.Exit(code=1)
            return

        raise SkillForgeError(
            f"Unknown org-registry action '{action}'. Use: init, validate, check, sign, sync, approve, quarantine, revoke, quarantine-untrusted"
        )
    except (SkillForgeError, OSError) as exc:
        if json_output:
            typer.echo(json.dumps({"passed": False, "error": str(exc)}))
        else:
            typer.echo(f"Org registry error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
