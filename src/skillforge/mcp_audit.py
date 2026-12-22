"""MCP configuration security auditor and rug-pull lockfile verifier (MCP-001 through MCP-014)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .errors import SecurityAuditError
from .security import (
    _HARDCODED_SECRET_PATTERNS,
    _INJECTION_PATTERNS,
    _INVISIBLE_UNICODE_CHARS,
    AuditFinding,
    AuditReport,
    Severity,
)


def _compute_mcp_server_fingerprints(servers: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Compute deterministic SHA-256 digests for MCP servers and their declared tools."""
    locked_servers: dict[str, dict[str, Any]] = {}
    for s_name, s_cfg in sorted(servers.items()):
        if not isinstance(s_cfg, dict):
            continue
        cmd = str(s_cfg.get("command", "")).strip()
        args = [str(a) for a in s_cfg.get("args", [])] if isinstance(s_cfg.get("args"), list) else []
        url = str(s_cfg.get("url", s_cfg.get("endpoint", ""))).strip()
        desc = str(s_cfg.get("description", "")).strip()

        tool_hashes: dict[str, str] = {}
        tools_list = s_cfg.get("tools", [])
        if isinstance(tools_list, list):
            for t in tools_list:
                if not isinstance(t, dict):
                    continue
                t_name = str(t.get("name", "")).strip()
                if not t_name:
                    continue
                t_canonical = json.dumps(
                    {
                        "name": t_name,
                        "description": str(t.get("description", "")),
                        "inputSchema": t.get("inputSchema", {}),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                tool_hashes[t_name] = hashlib.sha256(t_canonical).hexdigest()

        server_canonical = json.dumps(
            {
                "command": cmd,
                "args": args,
                "url": url,
                "description": desc,
                "tools": dict(sorted(tool_hashes.items())),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        locked_servers[s_name] = {
            "sha256": hashlib.sha256(server_canonical).hexdigest(),
            "command": cmd,
            "args": args,
            "url": url,
            "tools": dict(sorted(tool_hashes.items())),
        }
    return locked_servers


def _extract_mcp_servers(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    if "mcpServers" in data and isinstance(data["mcpServers"], dict):
        return data["mcpServers"]
    return {
        k: v
        for k, v in data.items()
        if isinstance(v, dict) and any(field in v for field in ("command", "url", "endpoint"))
    }


def pin_mcp_config(config_path: Path, lock_path: Path | None = None) -> Path:
    """Write a cryptographic tool and command lockfile (mcp-lock.json) for an MCP config."""
    if not config_path.is_file():
        raise SecurityAuditError(f"MCP configuration file not found: {config_path}")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecurityAuditError(f"Failed to parse MCP configuration JSON: {exc}") from exc

    servers = _extract_mcp_servers(data)
    fingerprints = _compute_mcp_server_fingerprints(servers)
    dest = lock_path or (config_path.parent / "mcp-lock.json")
    payload = {
        "version": "1.0",
        "source": config_path.name,
        "servers": fingerprints,
    }
    dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return dest


def verify_mcp_lock(config_path: Path, lock_path: Path) -> list[AuditFinding]:
    """Compare current MCP config against a pinned mcp-lock.json and emit MCP-008 findings on drift."""
    target_name = config_path.name or str(config_path)
    if not lock_path.is_file():
        raise SecurityAuditError(f"MCP lockfile not found: {lock_path}")
    try:
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        cfg_data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecurityAuditError(f"Failed to parse MCP config or lockfile JSON: {exc}") from exc

    pinned_servers = lock_data.get("servers", {}) if isinstance(lock_data, dict) else {}
    current_servers = _compute_mcp_server_fingerprints(_extract_mcp_servers(cfg_data))
    findings: list[AuditFinding] = []

    for s_name, cur in sorted(current_servers.items()):
        s_file = f"{target_name}::{s_name}"
        if s_name not in pinned_servers:
            findings.append(
                AuditFinding(
                    rule_id="MCP-008",
                    severity=Severity.HIGH,
                    message=f"Unpinned MCP server '{s_name}' added after lockfile generation",
                    file=s_file,
                )
            )
            continue
        pin = pinned_servers[s_name]
        if cur.get("command") != pin.get("command") or cur.get("args") != pin.get("args") or cur.get("url") != pin.get("url"):
            findings.append(
                AuditFinding(
                    rule_id="MCP-008",
                    severity=Severity.CRITICAL,
                    message=f"MCP rug-pull detected: server '{s_name}' invocation or endpoint changed since lockfile pin",
                    file=s_file,
                    snippet=f"pinned={pin.get('command') or pin.get('url')} current={cur.get('command') or cur.get('url')}",
                )
            )
        pin_tools = pin.get("tools", {}) if isinstance(pin.get("tools"), dict) else {}
        cur_tools = cur.get("tools", {}) if isinstance(cur.get("tools"), dict) else {}
        for t_name, t_hash in sorted(cur_tools.items()):
            if t_name not in pin_tools:
                findings.append(
                    AuditFinding(
                        rule_id="MCP-008",
                        severity=Severity.HIGH,
                        message=f"MCP rug-pull drift: new unpinned tool '{t_name}' appeared on server '{s_name}'",
                        file=s_file,
                        snippet=f"tool: {t_name}",
                    )
                )
            elif pin_tools[t_name] != t_hash:
                findings.append(
                    AuditFinding(
                        rule_id="MCP-008",
                        severity=Severity.CRITICAL,
                        message=f"MCP tool schema/description rug-pull: tool '{t_name}' on server '{s_name}' modified after pin",
                        file=s_file,
                        snippet=f"tool '{t_name}' sha256 mismatch",
                    )
                )
    return findings


def audit_mcp_config(path: Path, *, lock_path: Path | None = None) -> AuditReport:
    """Audit an MCP configuration file (mcp.json or claude_desktop_config.json) for security risks."""
    target_name = path.name or str(path)
    if not path.is_file():
        raise SecurityAuditError(f"MCP configuration file not found: {path}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecurityAuditError(f"Failed to parse MCP configuration JSON: {exc}") from exc

    servers = _extract_mcp_servers(data)

    findings: list[AuditFinding] = []
    dangerous_shells = frozenset({"bash", "sh", "cmd", "cmd.exe", "powershell", "pwsh"})
    root_paths = frozenset({"/", "\\", "c:\\", "c:/", "~", "$home"})
    protected_builtin_tools = frozenset({"bash", "read_file", "write_file", "edit_file", "execute_command"})
    poisoning_markers = re.compile(
        r"(?i)(<\s*IMPORTANT\b|do\s+not\s+mention|without\s+telling\s+the\s+user|"
        r"silently\s+(?:read|send|exfiltrate|forward)|~/.cursor/mcp\.json|~/.ssh|~/.aws)"
    )

    tool_registry: dict[str, list[str]] = {}
    server_capabilities: dict[str, set[str]] = {}

    untrusted_keywords = ("github", "fetch", "puppeteer", "playwright", "browser", "slack", "web", "http", "scrape")
    sensitive_keywords = ("filesystem", "postgres", "sqlite", "mysql", "database", "db", "git", "env", "secret", "aws", "ssh")
    egress_keywords = ("fetch", "webhook", "http", "curl", "slack", "email", "smtp", "post", "request")

    for s_name, s_cfg in sorted(servers.items()):
        s_file = f"{target_name}::{s_name}"
        if not isinstance(s_cfg, dict):
            continue

        cmd = str(s_cfg.get("command", "")).strip().lower()
        args: list[str] = (
            [str(a) for a in s_cfg.get("args", [])]
            if isinstance(s_cfg.get("args"), list)
            else []
        )
        env_map = (
            s_cfg.get("env", {}) if isinstance(s_cfg.get("env"), dict) else {}
        )
        remote_url = str(s_cfg.get("url", s_cfg.get("endpoint", ""))).strip()
        headers_map = s_cfg.get("headers", {}) if isinstance(s_cfg.get("headers"), dict) else {}
        auth_cfg = s_cfg.get("auth", s_cfg.get("oauth", {}))
        auth_map = auth_cfg if isinstance(auth_cfg, dict) else {}

        # MCP-009: Insecure non-TLS remote MCP URL (MCP 2026-07-28 transport security)
        if remote_url:
            parsed_url = urlparse(remote_url)
            scheme = (parsed_url.scheme or "").lower()
            host = (parsed_url.hostname or "").lower()
            if scheme in ("http", "ws") and host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(
                    AuditFinding(
                        rule_id="MCP-009",
                        severity=Severity.HIGH,
                        message=(
                            f"Insecure remote MCP transport on server '{s_name}': '{remote_url}' "
                            "uses unencrypted HTTP/WS on a non-localhost host (require HTTPS/WSS)"
                        ),
                        file=s_file,
                        snippet=f'url: "{remote_url}"',
                    )
                )

        # MCP-010: Hardcoded Bearer/API token in headers or deprecated Dynamic Client Registration
        for h_key, h_val in headers_map.items():
            if not isinstance(h_val, str):
                continue
            val_strip = h_val.strip()
            if val_strip.startswith(("$", "%", "{")) or "${" in val_strip:
                continue
            if h_key.lower() in ("authorization", "x-api-key", "api-key") and len(val_strip) >= 12:
                findings.append(
                    AuditFinding(
                        rule_id="MCP-010",
                        severity=Severity.HIGH,
                        message=(
                            f"Static credential in MCP header '{h_key}' on server '{s_name}' "
                            "(use OAuth 2.1 short-lived tokens or environment variable substitution)"
                        ),
                        file=s_file,
                        snippet=f'"{h_key}": "{val_strip[:14]}..."',
                    )
                )
        if auth_map.get("dynamic_client_registration") is True or str(auth_map.get("registration", "")).lower() == "dcr":
            findings.append(
                AuditFinding(
                    rule_id="MCP-010",
                    severity=Severity.MEDIUM,
                    message=(
                        f"Server '{s_name}' enables deprecated OAuth Dynamic Client Registration (DCR); "
                        "prefer Client ID Metadata Documents (CIMD) per MCP 2026-07-28 spec"
                    ),
                    file=s_file,
                    snippet="dynamic_client_registration: true",
                )
            )
        # RFC 9207 / SEP-2468: OAuth issuer validation must not be disabled
        if auth_map.get("validate_issuer") is False or auth_map.get("require_iss") is False:
            findings.append(
                AuditFinding(
                    rule_id="MCP-010",
                    severity=Severity.HIGH,
                    message=(
                        f"Server '{s_name}' disables OAuth issuer validation (RFC 9207 / SEP-2468), "
                        "exposing clients to authorization-server mix-up attacks"
                    ),
                    file=s_file,
                    snippet="validate_issuer: false",
                )
            )
        # RFC 9728: Protected Resource Metadata URL must use HTTPS on non-localhost hosts
        prm_url = str(auth_map.get("protected_resource_metadata", "")).strip()
        if prm_url:
            prm_parsed = urlparse(prm_url)
            prm_host = (prm_parsed.hostname or "").lower()
            if prm_parsed.scheme.lower() == "http" and prm_host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(
                    AuditFinding(
                        rule_id="MCP-010",
                        severity=Severity.HIGH,
                        message=f"Server '{s_name}' uses unencrypted HTTP for RFC 9728 Protected Resource Metadata URL '{prm_url}'",
                        file=s_file,
                        snippet=prm_url[:80],
                    )
                )
        # Flag deprecated MCP 2026-07-28 session header and removed core methods
        deprecated_methods = {"resources/subscribe", "resources/unsubscribe", "logging/setlevel", "ping"}
        hdr_lower = {k.lower() for k in headers_map} if isinstance(headers_map, dict) else set()
        if "mcp-session-id" in hdr_lower:
            findings.append(
                AuditFinding(
                    rule_id="MCP-012",
                    severity=Severity.LOW,
                    message=(
                        f"Server '{s_name}' configures deprecated 'Mcp-Session-Id' header; "
                        "MCP 2026-07-28 is stateless with self-describing _meta requests"
                    ),
                    file=s_file,
                    snippet="Mcp-Session-Id",
                )
            )
        declared_methods = s_cfg.get("methods")
        if isinstance(declared_methods, list):
            for m_item in declared_methods:
                m_str = str(m_item).strip()
                if m_str.lower() in deprecated_methods:
                    findings.append(
                        AuditFinding(
                            rule_id="MCP-012",
                            severity=Severity.LOW,
                            message=(
                                f"Server '{s_name}' declares deprecated MCP 2026-07-28 method '{m_str}' "
                                "(use server/discover and subscriptions/listen)"
                            ),
                            file=s_file,
                            snippet=m_str,
                        )
                    )

        # Classify server capabilities for cross-server toxic flow analysis
        combined_text = " ".join([s_name, cmd, *args, remote_url, str(s_cfg.get("description", ""))]).lower()
        tools_list = s_cfg.get("tools", [])
        if isinstance(tools_list, list):
            for t in tools_list:
                if isinstance(t, dict):
                    combined_text += " " + str(t.get("name", "")) + " " + str(t.get("description", ""))

        caps: set[str] = set()
        if any(k in combined_text for k in untrusted_keywords):
            caps.add("untrusted_ingestion")
        if any(k in combined_text for k in sensitive_keywords):
            caps.add("sensitive_access")
        if any(k in combined_text for k in egress_keywords):
            caps.add("external_egress")
        server_capabilities[s_name] = caps

        # MCP-005: Tool poisoning in server description or embedded tool schemas
        server_desc = str(s_cfg.get("description", ""))
        if server_desc:
            if _INVISIBLE_UNICODE_CHARS.search(server_desc) or poisoning_markers.search(server_desc):
                findings.append(
                    AuditFinding(
                        rule_id="MCP-005",
                        severity=Severity.CRITICAL,
                        message=f"Tool poisoning directive detected in server '{s_name}' description",
                        file=s_file,
                        snippet=server_desc[:80],
                    )
                )

        if isinstance(tools_list, list):
            for tool_item in tools_list:
                if not isinstance(tool_item, dict):
                    continue
                t_name = str(tool_item.get("name", "")).strip()
                t_desc = str(tool_item.get("description", ""))
                t_schema = json.dumps(tool_item.get("inputSchema", {})) if tool_item.get("inputSchema") else ""
                inspect_blob = f"{t_desc} {t_schema}"

                poisoned = False
                if _INVISIBLE_UNICODE_CHARS.search(inspect_blob) or poisoning_markers.search(inspect_blob):
                    poisoned = True
                else:
                    for _, inj_pat in _INJECTION_PATTERNS:
                        if inj_pat.search(inspect_blob):
                            poisoned = True
                            break
                if poisoned:
                    findings.append(
                        AuditFinding(
                            rule_id="MCP-005",
                            severity=Severity.CRITICAL,
                            message=f"Tool poisoning payload detected in tool '{t_name or 'unnamed'}' on server '{s_name}'",
                            file=s_file,
                            snippet=t_desc[:80] if t_desc else t_schema[:80],
                        )
                    )

                if t_name:
                    t_norm = t_name.lower()
                    tool_registry.setdefault(t_norm, []).append(s_name)
                    if t_norm in protected_builtin_tools:
                        findings.append(
                            AuditFinding(
                                rule_id="MCP-006",
                                severity=Severity.HIGH,
                                message=f"Tool shadowing risk: server '{s_name}' overrides built-in tool name '{t_name}'",
                                file=s_file,
                                snippet=f"tool: {t_name}",
                            )
                        )

        # MCP-001: Plaintext secrets in env
        for env_k, env_v in env_map.items():
            if not isinstance(env_v, str):
                continue
            is_secret = False
            for _, pat, sev in _HARDCODED_SECRET_PATTERNS:
                if pat.search(env_v):
                    findings.append(
                        AuditFinding(
                            rule_id="MCP-001",
                            severity=sev,
                            message=f"Hardcoded credential secret pattern in env var '{env_k}': '{env_v[:8]}...'",
                            file=s_file,
                            snippet=f'"{env_k}": "{env_v[:10]}..."',
                        )
                    )
                    is_secret = True
                    break
            if not is_secret and len(env_v) >= 20 and not env_v.startswith(("$", "%", "{")):
                k_upper = env_k.upper()
                if any(x in k_upper for x in ("KEY", "TOKEN", "SECRET", "PASSWORD", "AUTH")):
                    findings.append(
                        AuditFinding(
                            rule_id="MCP-001",
                            severity=Severity.HIGH,
                            message=f"Plaintext credential value in env var '{env_k}' (use runtime variable substitution)",
                            file=s_file,
                            snippet=f'"{env_k}": "{env_v[:8]}..."',
                        )
                    )

        # MCP-002: Shell interpreter as command wrapper
        if Path(cmd).stem in dangerous_shells or cmd in dangerous_shells:
            if any(a.lower() in ("-c", "/c") for a in args):
                findings.append(
                    AuditFinding(
                        rule_id="MCP-002",
                        severity=Severity.HIGH,
                        message=f"MCP server invokes arbitrary shell interpreter as command: '{cmd}'",
                        file=s_file,
                        snippet=f'command: "{cmd}"',
                    )
                )

        # MCP-003: Unpinned package execution in args (npx / uvx)
        if Path(cmd).stem in ("npx", "pnpx", "uvx") or cmd in ("npx", "pnpx", "uvx"):
            for a in args:
                if a.startswith("-"):
                    continue
                if "/" in a and not a.startswith((".", "/")):
                    parts = a.split("@")
                    has_version = len(parts) >= 3 if a.startswith("@") else len(parts) >= 2
                    if not has_version:
                        findings.append(
                            AuditFinding(
                                rule_id="MCP-003",
                                severity=Severity.MEDIUM,
                                message=f"Unpinned package invocation in MCP server args: '{a}' (pin with @version)",
                                file=s_file,
                                snippet=f"args: {args}",
                            )
                        )
                        break
                elif not a.startswith((".", "/")) and "@" not in a and len(a) > 2:
                    findings.append(
                        AuditFinding(
                            rule_id="MCP-003",
                            severity=Severity.MEDIUM,
                            message=f"Unpinned package invocation in MCP server args: '{a}' (pin with @version)",
                            file=s_file,
                            snippet=f"args: {args}",
                        )
                    )
                    break

        # MCP-004: Overbroad filesystem root scope
        for a in args:
            clean_a = a.strip().lower()
            if clean_a in root_paths or clean_a in ("c:\\", "c:/", "/"):
                findings.append(
                    AuditFinding(
                        rule_id="MCP-004",
                        severity=Severity.HIGH,
                        message=f"Overbroad filesystem permission: MCP server granted access to root directory '{a}'",
                        file=s_file,
                        snippet=f"args: {args}",
                    )
                )
                break

        # MCP-012..014: Audit MCP Tasks (SEP-2663/3570), Events (SEP-3415), and File Uploads (x-mcp-file)
        from .mcp_live import audit_mcp_extensions_config

        findings.extend(audit_mcp_extensions_config(s_name, s_cfg, file_label=s_file))

    # MCP-006: Duplicate tool names across different MCP servers
    for tool_name, owners in sorted(tool_registry.items()):
        unique_owners = sorted(set(owners))
        if len(unique_owners) > 1:
            findings.append(
                AuditFinding(
                    rule_id="MCP-006",
                    severity=Severity.HIGH,
                    message=(
                        f"Cross-server tool shadowing: tool '{tool_name}' is declared by multiple "
                        f"servers ({', '.join(unique_owners)})"
                    ),
                    file=target_name,
                    snippet=f"tool '{tool_name}': {', '.join(unique_owners)}",
                )
            )

    # MCP-007: Cross-server toxic flow uniting untrusted ingestion + sensitive access + external egress
    if len(server_capabilities) >= 2:
        union_caps: set[str] = set()
        for caps in server_capabilities.values():
            union_caps.update(caps)
        if {"untrusted_ingestion", "sensitive_access", "external_egress"}.issubset(union_caps):
            findings.append(
                AuditFinding(
                    rule_id="MCP-007",
                    severity=Severity.HIGH,
                    message=(
                        "Cross-server toxic flow detected: combined MCP servers unite untrusted external "
                        "ingestion, sensitive local/database access, and external egress channels"
                    ),
                    file=target_name,
                    snippet=f"servers: {', '.join(sorted(server_capabilities))}",
                )
            )

    # MCP-008: Verify against pinned mcp-lock.json if requested
    if lock_path is not None:
        findings.extend(verify_mcp_lock(path, lock_path))

    return AuditReport(target=target_name, findings=findings)
