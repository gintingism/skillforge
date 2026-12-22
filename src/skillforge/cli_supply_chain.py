"""CLI commands for cryptographic signing, provenance attestation, and context rule syncing."""

from __future__ import annotations

import json
import os
from pathlib import Path

import typer

from .errors import SkillForgeError
from .provenance import generate_provenance, verify_provenance, write_provenance
from .rule_sync import sync_context_rules
from .signing import SigningError, SkillSigner


def keygen_command(
    out: Path | None = typer.Option(None, "--out", "-o", help="Optional output file to save key (for ed25519, writes <out> and <out>.pub)."),
    algorithm: str = typer.Option("hmac-sha256", "--algorithm", "-a", help="Key algorithm: hmac-sha256 or ed25519."),
) -> None:
    """Generate a cryptographic signing key or Ed25519 keypair for skill releases."""
    try:
        if algorithm == "ed25519":
            priv_pem, pub_pem = SkillSigner.generate_ed25519_keypair()
            if out:
                out.write_text(priv_pem, encoding="utf-8")
                pub_path = out.with_suffix(out.suffix + ".pub") if out.suffix else Path(f"{out}.pub")
                pub_path.write_text(pub_pem, encoding="utf-8")
                typer.echo(f"Generated Ed25519 keypair: private={out}, public={pub_path}")
            else:
                typer.echo(f"{priv_pem}\n{pub_pem}")
            return

        if algorithm != "hmac-sha256":
            typer.echo(f"Error: Unsupported algorithm '{algorithm}'.", err=True)
            raise typer.Exit(code=1)

        key = SkillSigner.generate_key()
        if out:
            out.write_text(key.strip() + "\n", encoding="utf-8")
            typer.echo(f"Generated secret key saved to {out}")
        else:
            typer.echo(f"Secret signing key (keep safe!):\n{key}")
    except SigningError as exc:
        typer.echo(f"Keygen failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def sign_artifact_command(
    path: Path = typer.Argument(..., help="Path to skill directory or skillforge.lock."),
    key: str | None = typer.Option(None, "--key", "-k", help="Secret key hex or Ed25519 PEM (or env SKILLFORGE_KEY)."),
    key_file: Path | None = typer.Option(None, "--key-file", help="File containing secret key or Ed25519 private key PEM."),
    signer: str = typer.Option("local-maintainer", "--signer", help="Signer identity tag."),
    algorithm: str = typer.Option("hmac-sha256", "--algorithm", "-a", help="Signing algorithm: hmac-sha256, ed25519, or sigstore-bundle."),
    sigstore: bool = typer.Option(False, "--sigstore", help="Sign using Sigstore Bundle v0.3 keyless OIDC + Rekor format."),
    online: bool = typer.Option(False, "--online", help="Use live Sigstore Fulcio CA + Rekor v2 transparency log (requires agent-skillforge[sigstore])."),
    staging: bool = typer.Option(False, "--staging", help="Use Sigstore staging Fulcio/Rekor endpoints when --online is set."),
    identity_token: str | None = typer.Option(None, "--identity-token", help="Explicit OIDC identity token for live Sigstore signing."),
    oidc_issuer: str = typer.Option("https://token.actions.githubusercontent.com", "--oidc-issuer", help="OIDC issuer claim for Sigstore bundles."),
    oidc_identity: str | None = typer.Option(None, "--oidc-identity", help="OIDC identity subject claim for Sigstore bundles."),
) -> None:
    """Sign a skill package or lockfile with tamper-evident cryptographic attestation."""
    effective_alg = "sigstore-bundle" if sigstore else algorithm
    secret = key or (
        key_file.read_text(encoding="utf-8").strip()
        if key_file and key_file.is_file()
        else os.environ.get("SKILLFORGE_KEY")
    )

    if effective_alg == "sigstore-bundle":
        skill_dir = path if path.is_dir() else path.parent
        try:
            if online:
                bundle = SkillSigner.sign_sigstore_online(
                    skill_dir,
                    identity_token=identity_token,
                    staging=staging,
                )
                mode_label = "sigstore-online"
            else:
                bundle, _ = SkillSigner.sign_sigstore_bundle(
                    skill_dir,
                    oidc_issuer=oidc_issuer,
                    oidc_identity=oidc_identity or signer,
                    private_key_pem=secret,
                )
                mode_label = "sigstore-bundle"
            bundle_path = skill_dir / "SKILL.sigstore.json"
            bundle_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
            typer.echo(f"Signed skill package ({mode_label}): {bundle_path}")
        except SigningError as exc:
            typer.echo(f"Signing failed: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        return

    if not secret:
        typer.echo("Error: A signing key must be provided via --key, --key-file, or SKILLFORGE_KEY env var.", err=True)
        raise typer.Exit(code=1)

    try:
        if path.is_file() and path.name.endswith(".lock"):
            sig_file = SkillSigner.sign_lockfile(path, secret, signer_id=signer, algorithm=effective_alg)
            typer.echo(f"Signed lockfile ({effective_alg}): {sig_file}")
        elif path.is_dir() or path.name == "SKILL.md":
            skill_dir = path if path.is_dir() else path.parent
            payload = SkillSigner.sign_skill(skill_dir, secret, signer_id=signer, algorithm=effective_alg)
            sig_file = SkillSigner.write_signature(skill_dir, payload)
            typer.echo(f"Signed skill package ({len(payload['manifest'])} files, {effective_alg}): {sig_file}")
        else:
            typer.echo(f"Error: Path {path} is neither a skill directory nor a lockfile.", err=True)
            raise typer.Exit(code=1)
    except SigningError as exc:
        typer.echo(f"Signing failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def verify_sig_command(
    path: Path = typer.Argument(..., help="Path to skill directory or skillforge.lock to verify."),
    key: str | None = typer.Option(None, "--key", "-k", help="Optional secret key to verify HMAC."),
    key_file: Path | None = typer.Option(None, "--key-file", help="File containing secret key."),
    sigstore_bundle: Path | None = typer.Option(None, "--sigstore-bundle", help="Verify a Sigstore Bundle v0.3 JSON file."),
    online: bool = typer.Option(False, "--online", help="Verify Sigstore bundle online against Fulcio trust root & Rekor v2."),
    staging: bool = typer.Option(False, "--staging", help="Use Sigstore staging trust root when --online is set."),
    oidc_issuer: str | None = typer.Option(None, "--oidc-issuer", help="Expected OIDC issuer for Sigstore verification."),
    oidc_identity: str | None = typer.Option(None, "--oidc-identity", help="Expected OIDC identity subject for Sigstore verification."),
    allow_embedded_key: bool = typer.Option(False, "--allow-embedded-key", help="Allow self-signed embedded public key in offline bundles (insecure)."),
) -> None:
    """Verify signature manifest integrity and cryptographic authenticity."""
    secret = key or (
        key_file.read_text(encoding="utf-8").strip()
        if key_file and key_file.is_file()
        else os.environ.get("SKILLFORGE_KEY")
    )

    if sigstore_bundle is not None:
        skill_dir = path if path.is_dir() else path.parent
        if online:
            if not oidc_issuer or not oidc_identity:
                typer.echo("Error: --online Sigstore verification requires both --oidc-issuer and --oidc-identity.", err=True)
                raise typer.Exit(code=1)
            try:
                res = SkillSigner.verify_sigstore_online(
                    skill_dir,
                    sigstore_bundle,
                    expected_issuer=oidc_issuer,
                    expected_identity=oidc_identity,
                    staging=staging,
                )
            except SigningError as exc:
                typer.echo(f"Verification failed: {exc}", err=True)
                raise typer.Exit(code=1) from exc
        else:
            res = SkillSigner.verify_sigstore_bundle(
                skill_dir,
                sigstore_bundle,
                expected_issuer=oidc_issuer,
                expected_identity=oidc_identity,
                public_key_pem=secret,
                allow_embedded_key=allow_embedded_key,
            )
    elif path.is_file() and path.name.endswith(".lock"):
        res = SkillSigner.verify_lockfile(path, key=secret)
    elif path.is_dir() or path.name == "SKILL.md":
        skill_dir = path if path.is_dir() else path.parent
        res = SkillSigner.verify_skill(skill_dir, key=secret)
    else:
        typer.echo(f"Error: Path {path} is neither a skill directory nor a lockfile.", err=True)
        raise typer.Exit(code=1)

    if res.valid:
        typer.echo(f"Verification PASSED: {res.summary}")
    else:
        typer.echo(f"Verification FAILED: {res.summary}", err=True)
        for issue in res.issues:
            typer.echo(f"  [TAMPER DETECTED] {issue}", err=True)
        raise typer.Exit(code=1)


def provenance_command(
    path: Path = typer.Argument(..., help="Path to skill directory or SKILL.md file."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Output path (defaults to <skill>/provenance.intoto.jsonl)."),
    key: str | None = typer.Option(None, "--key", "-k", envvar="SKILLFORGE_SIGNING_KEY", help="Optional HMAC key or Ed25519 private key PEM."),
    key_file: Path | None = typer.Option(None, "--key-file", help="Optional file containing signing key or Ed25519 private key PEM."),
    algorithm: str = typer.Option("hmac-sha256", "--algorithm", "-a", help="Signing algorithm: hmac-sha256, ed25519, or sigstore-bundle."),
    sigstore: bool = typer.Option(False, "--sigstore", help="Generate SLSA v1.0 provenance as a Sigstore Bundle v0.3 OIDC attestation."),
    signer_id: str = typer.Option("skillforge-attestor", "--signer", "-s", help="Attestor / signer identifier."),
    json_output: bool = typer.Option(False, "--json", help="Emit provenance envelope JSON to stdout."),
) -> None:
    """Generate an in-toto v1 Statement with SLSA v1.0 Provenance attestation for a skill package."""
    effective_alg = "sigstore-bundle" if sigstore else algorithm
    resolved_key = key or (key_file.read_text(encoding="utf-8").strip() if key_file and key_file.is_file() else None)
    try:
        envelope = generate_provenance(path, signing_key=resolved_key, signer_id=signer_id, algorithm=effective_alg)
        written = write_provenance(path, envelope, output_path=output)
        if json_output:
            typer.echo(json.dumps(envelope, indent=2))
        else:
            stmt = envelope["statement"]
            subj_count = len(stmt.get("subject", []))
            signed_state = f"signed/{effective_alg}" if envelope.get("signatures") else "unsigned"
            typer.echo(f"Generated SLSA v1.0 provenance ({signed_state}, {subj_count} subjects) -> {written}")
    except (SkillForgeError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc


def verify_provenance_command(
    path: Path = typer.Argument(..., help="Path to skill directory or SKILL.md file."),
    provenance_file: Path | None = typer.Option(None, "--provenance", "-p", help="Custom provenance file path."),
    key: str | None = typer.Option(None, "--key", "-k", envvar="SKILLFORGE_SIGNING_KEY", help="HMAC key or Ed25519 public key PEM."),
    key_file: Path | None = typer.Option(None, "--key-file", help="Optional file containing HMAC key or Ed25519 public key PEM."),
    json_output: bool = typer.Option(False, "--json", help="Emit verification result as JSON."),
) -> None:
    """Verify SLSA v1.0 provenance subject digests and optional cryptographic signature against skill files on disk."""
    resolved_key = key or (key_file.read_text(encoding="utf-8").strip() if key_file and key_file.is_file() else None)
    res = verify_provenance(path, provenance_path=provenance_file, signing_key=resolved_key)
    if json_output:
        typer.echo(json.dumps(res.to_dict(), indent=2))
    else:
        typer.echo(res.render_text())
    if not res.valid:
        raise typer.Exit(code=1)


def sync_rules_command(
    project: Path = typer.Argument(Path("."), help="Target project root containing AGENTS.md."),
    source: str = typer.Option("AGENTS.md", "--source", "-s", help="Source of truth instruction file name."),
    targets: str = typer.Option("cursor,claude,cursorrules", "--targets", "-t", help="Comma-separated targets: cursor,claude,cursorrules,windsurf,cline."),
    check: bool = typer.Option(False, "--check", help="Check for rule drift and directive conflicts without modifying files."),
    json_output: bool = typer.Option(False, "--json", help="Emit synchronization report as JSON."),
) -> None:
    """Synchronize AGENTS.md into .cursor/rules/00-core.mdc, CLAUDE.md, and editor rule files, or check for drift."""
    target_list = [t.strip().lower() for t in targets.split(",") if t.strip()]
    try:
        report = sync_context_rules(
            project_root=project,
            source_file=source,
            targets=target_list,
            check_only=check,
        )
        if json_output:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.render_text())
        if not report.passed:
            raise typer.Exit(code=1)
    except SkillForgeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
