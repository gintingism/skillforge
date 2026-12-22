"""CLI commands for MCP runtime firewall and SEP-2640 skill manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from .errors import SkillForgeError
from .skill import SkillPackage


def firewall_mcp_command(
    check: Path | None = typer.Option(None, "--check", "-c", help="Inspect a JSONL file of MCP JSON-RPC traffic."),
    wrap_config: Path | None = typer.Option(None, "--wrap-config", "-w", help="Wrap mcpServers in an mcp.json file with skillforge firewall-mcp."),
    http_upstream: str | None = typer.Option(None, "--http-upstream", help="Upstream MCP Streamable-HTTP URL to reverse-proxy through the firewall."),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host for HTTP proxy mode."),
    port: int = typer.Option(8787, "--port", help="Bind port for HTTP proxy mode."),
    audit_log: Path | None = typer.Option(None, "--audit-log", "-l", help="Path to write JSONL forensic audit log."),
    verify_log: Path | None = typer.Option(None, "--verify-log", help="Verify SHA-256 hash-chain integrity of an existing JSONL firewall audit log."),
    allow_tool: list[str] | None = typer.Option(None, "--allow-tool", "-a", help="Restrict allowed MCP tool names."),
    rate_limit: int | None = typer.Option(None, "--rate-limit", help="Max allowed calls per minute per tool (FW-010)."),
    expected_audience: str | None = typer.Option(None, "--expected-audience", help="Require HTTP Bearer JWT aud claim matching this MCP server audience (FW-010)."),
    jwt_public_key: Path | None = typer.Option(None, "--jwt-public-key", help="PEM public key file to verify HTTP Bearer JWT signatures (EdDSA/RS256/ES256)."),
    no_redact: bool = typer.Option(False, "--no-redact", help="Disable automatic secret redaction on responses."),
    json_output: bool = typer.Option(False, "--json", help="Emit audit summary as JSON."),
    command: list[str] | None = typer.Argument(None, help="Upstream MCP server command and arguments to proxy."),
) -> None:
    """Run inline MCP JSON-RPC security firewall (stdio or Streamable-HTTP) or inspect a JSONL traffic capture."""
    from .mcp_firewall import MCPFirewall, verify_audit_log, wrap_mcp_config

    if verify_log is not None:
        valid, count, issues = verify_audit_log(verify_log)
        if json_output:
            typer.echo(json.dumps({"valid": valid, "entries": count, "issues": issues}, indent=2))
        elif valid:
            typer.echo(f"Audit log integrity PASSED ({count} chained entries in {verify_log})")
        else:
            typer.echo(f"Audit log integrity FAILED ({len(issues)} issue(s) in {verify_log}):", err=True)
            for issue in issues:
                typer.echo(f"  - {issue}", err=True)
        if not valid:
            raise typer.Exit(code=1)
        return

    allowed_set = set(allow_tool) if allow_tool else None
    fw_kwargs: dict[str, Any] = {
        "allowed_tools": allowed_set,
        "audit_log_path": audit_log,
        "redact_secrets": not no_redact,
    }
    if rate_limit is not None:
        fw_kwargs["rate_limit_per_min"] = rate_limit
    if expected_audience is not None:
        fw_kwargs["expected_audience"] = expected_audience
    if jwt_public_key is not None:
        fw_kwargs["jwt_public_key_pem"] = jwt_public_key.read_text(encoding="utf-8")
    fw = MCPFirewall(**fw_kwargs)

    try:
        if http_upstream is not None:
            typer.echo(f"Starting SkillForge MCP Streamable-HTTP Firewall on http://{host}:{port} -> {http_upstream}")
            rc = fw.run_http_proxy(http_upstream, host=host, port=port)
            raise typer.Exit(code=rc)

        if wrap_config is not None:
            res = wrap_mcp_config(wrap_config)
            if json_output:
                typer.echo(json.dumps(res, indent=2))
            else:
                typer.echo(f"Wrapped {res['wrapped_servers']} MCP server(s) in {res['config']}")
            return

        if check is not None:
            if not check.is_file():
                typer.echo(f"Error: JSONL file not found: {check}", err=True)
                raise typer.Exit(code=1)
            lines = check.read_text(encoding="utf-8").splitlines()
            summary = fw.audit_stream(lines)
            if json_output:
                typer.echo(json.dumps(summary.to_dict(), indent=2))
            else:
                status_str = "PASSED" if summary.passed else "BLOCKED"
                typer.echo(
                    f"MCP Firewall Inspection: {status_str} "
                    f"(Total: {summary.total_messages}, Allowed: {summary.allowed_count}, "
                    f"Redacted: {summary.redacted_count}, Blocked: {summary.blocked_count})"
                )
                for dec in summary.decisions:
                    if dec.violations:
                        for v in dec.violations:
                            typer.echo(f"  [{dec.action}] {v.rule_id} ({v.severity}) at {v.field_path}: {v.message}")
            if not summary.passed:
                raise typer.Exit(code=1)
            return

        if not command:
            typer.echo("Error: Provide --check <jsonl_file>, --http-upstream <url>, or an upstream MCP command to proxy.", err=True)
            raise typer.Exit(code=1)

        rc = fw.run_stdio_proxy(command)
        raise typer.Exit(code=rc)
    except SkillForgeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc


def mcp_manifest_command(
    path: Path = typer.Argument(..., help="Path to skill directory or SKILL.md."),
    verify: Path | None = typer.Option(None, "--verify", help="Verify local skill files against an existing SEP-2640 manifest JSON."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write generated SEP-2640 manifest JSON to path."),
) -> None:
    """Generate or verify a SEP-2640 (io.modelcontextprotocol/skills) SHA-256 skill manifest."""
    from .mcp_skills_ext import build_skill_entry, package_file_bytes, verify_skill_manifest

    try:
        pkg = SkillPackage.load(path)
        if verify is not None:
            entry = json.loads(verify.read_text(encoding="utf-8"))
            raw_map = {
                f"skill://{pkg.skill.name}/{rel}": raw
                for rel, raw in package_file_bytes(pkg).items()
            }
            res = verify_skill_manifest(entry, raw_map)
            typer.echo(json.dumps(res.to_dict(), indent=2))
            if not res.valid:
                raise typer.Exit(code=1)
            return

        entry = build_skill_entry(pkg)
        rendered = json.dumps(entry, indent=2) + "\n"
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            typer.echo(f"Wrote SEP-2640 skill manifest -> {output}")
        else:
            typer.echo(rendered.rstrip())
    except (SkillForgeError, OSError, json.JSONDecodeError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
