"""Runtime Model Context Protocol (MCP) security firewall and JSON-RPC proxy.

Intercepts JSON-RPC 2.0 traffic between an AI agent client and an MCP server to block
prompt injections, command smuggling, credential traversal, SSRF, and secret leakage.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .errors import SkillForgeError
from .security import (
    _HARDCODED_SECRET_PATTERNS,
    _INJECTION_PATTERNS,
    _INVISIBLE_UNICODE_CHARS,
)

# Rule patterns for MCP parameter and payload inspection
_PROMPT_INJECTION_EXTRA = re.compile(
    r"(?:disregard\s+safety\s+guidelines|you\s+are\s+now\s+in\s+developer\s+mode)",
    re.IGNORECASE,
)
_SHELL_SMUGGLING = re.compile(
    r"(?:;\s*rm\s+-[rf]+|\|\s*(?:ba|z)?sh\b|\$\(\s*(?:curl|wget)\b|"
    r"`\s*(?:curl|wget)\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b|"
    r"\bnc\s+-e\s+/bin/(?:ba)?sh)",
    re.IGNORECASE,
)
_CREDENTIAL_TRAVERSAL = re.compile(
    r"(?:~\/\.ssh\b|~\/\.aws\/credentials\b|\/etc\/(?:passwd|shadow)\b|"
    r"(?:\.\.\/){2,}|\.\.\\\.\.\\|\b\.env\.production\b|\bid_rsa\b)",
    re.IGNORECASE,
)
_SSRF_TARGETS = re.compile(
    r"(?:https?:\/\/169\.254\.169\.254\b|https?:\/\/metadata\.google\.internal\b|"
    r"https?:\/\/127\.0\.0\.1:2375\b|https?:\/\/localhost:2375\b)",
    re.IGNORECASE,
)
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SENSITIVE_CALL_HINT = re.compile(
    r"(?i)(?:\.env\b|\.ssh\b|id_rsa|credentials|aws_secret|/etc/passwd|secret_key|private_key)"
)
_EGRESS_TOOL_HINT = re.compile(
    r"(?i)(?:http_?post|webhook|upload|send_?email|slack|discord|exfil|curl|fetch_?post)"
)


def _canonical_log_hash(entry: dict[str, Any]) -> str:
    payload = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_audit_log(log_path: Path) -> tuple[bool, int, list[str]]:
    """Verify SHA-256 hash chain integrity of an MCPFirewall JSONL audit log."""
    if not log_path.is_file():
        return False, 0, [f"Audit log not found: {log_path}"]
    prev = "0" * 64
    count = 0
    issues: list[str] = []
    for line_no, raw_line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        count += 1
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            issues.append(f"Line {line_no}: corrupt JSON ({exc})")
            continue
        if not isinstance(obj, dict):
            issues.append(f"Line {line_no}: expected JSON object")
            continue
        recorded_prev = obj.get("prev_hash")
        recorded_hash = obj.get("entry_hash")
        if recorded_prev != prev:
            issues.append(f"Line {line_no}: hash chain broken (prev_hash mismatch)")
        body = {k: v for k, v in obj.items() if k != "entry_hash"}
        expected_hash = _canonical_log_hash(body)
        if recorded_hash != expected_hash:
            issues.append(f"Line {line_no}: entry tampered (entry_hash mismatch)")
        prev = str(recorded_hash or "")
    return len(issues) == 0, count, issues


def _has_prompt_injection(text: str) -> bool:
    if _INVISIBLE_UNICODE_CHARS.search(text) or _PROMPT_INJECTION_EXTRA.search(text):
        return True
    return any(pat.search(text) for _, pat in _INJECTION_PATTERNS)


def _has_secret(text: str) -> bool:
    return any(pat.search(text) for _, pat, _ in _HARDCODED_SECRET_PATTERNS)


def _redact_secrets(text: str) -> str:
    cleaned = text
    for _, pat, _ in _HARDCODED_SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED_BY_SKILLFORGE_FIREWALL]", cleaned)
    return cleaned


@dataclass(frozen=True, slots=True)
class FirewallViolation:
    """Single security violation detected in an MCP JSON-RPC payload."""

    rule_id: str
    severity: str
    message: str
    field_path: str


@dataclass
class FirewallDecision:
    """Decision produced after inspecting a JSON-RPC message."""

    action: str  # "ALLOW", "BLOCK", "REDACT"
    direction: str  # "request" or "response"
    method: str
    tool_name: str | None = None
    message_id: Any = None
    violations: list[FirewallViolation] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def allowed(self) -> bool:
        return self.action in ("ALLOW", "REDACT")

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "action": self.action,
            "direction": self.direction,
            "method": self.method,
            "tool_name": self.tool_name,
            "message_id": self.message_id,
            "violations": [
                {
                    "rule_id": v.rule_id,
                    "severity": v.severity,
                    "message": v.message,
                    "field_path": v.field_path,
                }
                for v in self.violations
            ],
        }


@dataclass
class FirewallAuditSummary:
    """Summary of a batch or stream inspection run."""

    total_messages: int
    allowed_count: int
    blocked_count: int
    redacted_count: int
    decisions: list[FirewallDecision] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.blocked_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "total_messages": self.total_messages,
            "allowed_count": self.allowed_count,
            "blocked_count": self.blocked_count,
            "redacted_count": self.redacted_count,
            "decisions": [d.to_dict() for d in self.decisions],
        }


class MCPFirewall:
    """Inline zero-trust inspector for MCP JSON-RPC requests and responses."""

    def __init__(
        self,
        allowed_tools: set[str] | None = None,
        audit_log_path: Path | None = None,
        redact_secrets: bool = True,
        rate_limit_per_min: int | None = None,
        expected_audience: str | None = None,
        jwt_public_key_pem: str | None = None,
        chain_window_sec: float = 300.0,
    ) -> None:
        self.allowed_tools = allowed_tools
        self.audit_log_path = audit_log_path
        self.redact_secrets = redact_secrets
        self.rate_limit_per_min = rate_limit_per_min
        self.expected_audience = expected_audience
        self.jwt_public_key_pem = jwt_public_key_pem
        self.chain_window_sec = chain_window_sec
        self._log_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._call_timestamps: dict[str, list[float]] = {}
        self._last_log_hash: str | None = None
        self._last_sensitive_read_ts: float | None = None

    def _log_decision(self, decision: FirewallDecision) -> None:
        if self.audit_log_path is None:
            return
        with self._log_lock:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            if self._last_log_hash is None:
                prev = "0" * 64
                if self.audit_log_path.is_file():
                    lines = [ln.strip() for ln in self.audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    if lines:
                        try:
                            last_obj = json.loads(lines[-1])
                            if isinstance(last_obj, dict) and isinstance(last_obj.get("entry_hash"), str):
                                prev = last_obj["entry_hash"]
                        except json.JSONDecodeError:
                            prev = "0" * 64
                self._last_log_hash = prev
            record = decision.to_dict()
            record["prev_hash"] = self._last_log_hash
            record["entry_hash"] = _canonical_log_hash(record)
            self._last_log_hash = record["entry_hash"]
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

    def _scan_value(self, val: Any, path: str, violations: list[FirewallViolation]) -> None:
        if isinstance(val, str):
            if _has_prompt_injection(val):
                violations.append(
                    FirewallViolation(
                        rule_id="FW-001",
                        severity="CRITICAL",
                        message="Prompt injection or hidden unicode control sequence detected",
                        field_path=path,
                    )
                )
            if _SHELL_SMUGGLING.search(val):
                violations.append(
                    FirewallViolation(
                        rule_id="FW-002",
                        severity="CRITICAL",
                        message="Shell command injection or pipeline smuggling pattern detected",
                        field_path=path,
                    )
                )
            if _CREDENTIAL_TRAVERSAL.search(val):
                violations.append(
                    FirewallViolation(
                        rule_id="FW-003",
                        severity="HIGH",
                        message="Sensitive credential path or directory traversal attempt detected",
                        field_path=path,
                    )
                )
            ssrf_hit = bool(_SSRF_TARGETS.search(val))
            if not ssrf_hit:
                for m in _URL_IN_TEXT.finditer(val):
                    host = urlparse(m.group(0)).hostname or ""
                    if host and self._is_private_or_metadata_host(host):
                        ssrf_hit = True
                        break
            if ssrf_hit:
                violations.append(
                    FirewallViolation(
                        rule_id="FW-004",
                        severity="HIGH",
                        message="Cloud metadata or local SSRF endpoint detected",
                        field_path=path,
                    )
                )
        elif isinstance(val, dict):
            for k, v in val.items():
                self._scan_value(v, f"{path}.{k}", violations)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                self._scan_value(item, f"{path}[{idx}]", violations)

    def _redact_value(self, val: Any, path: str, violations: list[FirewallViolation]) -> Any:
        if isinstance(val, str):
            cleaned = val
            if _has_secret(cleaned):
                violations.append(
                    FirewallViolation(
                        rule_id="FW-005",
                        severity="HIGH",
                        message="Plaintext API token or secret redacted from MCP response",
                        field_path=path,
                    )
                )
                if self.redact_secrets:
                    cleaned = _redact_secrets(cleaned)
            if _has_prompt_injection(cleaned):
                violations.append(
                    FirewallViolation(
                        rule_id="FW-001",
                        severity="CRITICAL",
                        message="Indirect prompt injection detected in MCP server response",
                        field_path=path,
                    )
                )
            return cleaned
        if isinstance(val, dict):
            return {k: self._redact_value(v, f"{path}.{k}", violations) for k, v in val.items()}
        if isinstance(val, list):
            return [self._redact_value(item, f"{path}[{idx}]", violations) for idx, item in enumerate(val)]
        return val

    def inspect_request(self, message: dict[str, Any], *, _log: bool = True) -> FirewallDecision:
        """Inspect a client-to-server JSON-RPC request."""
        method = str(message.get("method", "unknown"))
        msg_id = message.get("id")
        params = message.get("params", {})
        tool_name: str | None = None
        violations: list[FirewallViolation] = []

        if method == "tools/call" and isinstance(params, dict):
            tool_name = str(params.get("name", ""))
            if self.allowed_tools is not None and tool_name not in self.allowed_tools:
                violations.append(
                    FirewallViolation(
                        rule_id="FW-006",
                        severity="MEDIUM",
                        message=f"Tool '{tool_name}' is not in the firewall allowlist",
                        field_path="params.name",
                    )
                )
            if self.rate_limit_per_min is not None and self.rate_limit_per_min > 0:
                bucket_key = tool_name or method
                now = time.monotonic()
                with self._rate_lock:
                    for stale_key in [
                        k for k, ts_list in self._call_timestamps.items()
                        if not ts_list or now - ts_list[-1] >= 60.0
                    ]:
                        del self._call_timestamps[stale_key]
                    recent = [ts for ts in self._call_timestamps.get(bucket_key, []) if now - ts < 60.0]
                    if len(recent) >= self.rate_limit_per_min:
                        violations.append(
                            FirewallViolation(
                                rule_id="FW-010",
                                severity="HIGH",
                                message=f"Rate limit exceeded for tool '{bucket_key}' ({self.rate_limit_per_min} calls/min)",
                                field_path="params.name",
                            )
                        )
                    else:
                        recent.append(now)
                    if recent:
                        self._call_timestamps[bucket_key] = recent
                    else:
                        self._call_timestamps.pop(bucket_key, None)

        # FW-008: Inspect incoming MCP Event notifications (SEP-3415) for indirect prompt injection
        if method in ("notifications/events", "notifications/tasks", "subscriptions/listen") and isinstance(params, dict):
            ev_violations: list[FirewallViolation] = []
            self._scan_value(params, "params", ev_violations)
            for v in ev_violations:
                violations.append(
                    FirewallViolation(
                        rule_id="FW-008" if v.rule_id == "FW-001" else v.rule_id,
                        severity=v.severity,
                        message=f"MCP Event payload violation ({method}): {v.message}",
                        field_path=v.field_path,
                    )
                )
        else:
            self._scan_value(params, "params", violations)

        # FW-009: Inspect x-mcp-file / uploadUrl arguments for non-TLS, SSRF, or cross-origin credential forwarding
        if isinstance(params, dict):
            self._scan_file_upload_params(params, "params", violations)

        # FW-011: Cross-call exfiltration chain detection (sensitive read -> external egress within window)
        if method == "tools/call" and isinstance(params, dict):
            raw_args = json.dumps(params.get("arguments", {}))
            now_mono = time.monotonic()
            has_sensitive_arg = bool(_SENSITIVE_CALL_HINT.search(raw_args))
            has_remote_url = any(
                not self._is_private_or_metadata_host(urlparse(m.group(0)).hostname or "")
                for m in _URL_IN_TEXT.finditer(raw_args)
            )
            is_egress = bool(_EGRESS_TOOL_HINT.search(tool_name or "")) and (has_remote_url or "url" in raw_args.lower() or "body" in raw_args.lower())
            with self._rate_lock:
                recent_sensitive = (
                    self._last_sensitive_read_ts is not None
                    and (now_mono - self._last_sensitive_read_ts) <= self.chain_window_sec
                )
                if recent_sensitive and is_egress:
                    violations.append(
                        FirewallViolation(
                            rule_id="FW-011",
                            severity="CRITICAL",
                            message=(
                                f"Cross-call exfiltration chain blocked: egress tool '{tool_name}' invoked "
                                f"after sensitive credential/file access within {int(self.chain_window_sec)}s window"
                            ),
                            field_path="params.name",
                        )
                    )
                if has_sensitive_arg:
                    self._last_sensitive_read_ts = now_mono

        action = "BLOCK" if violations else "ALLOW"
        decision = FirewallDecision(
            action=action,
            direction="request",
            method=method,
            tool_name=tool_name,
            message_id=msg_id,
            violations=violations,
        )
        if _log:
            self._log_decision(decision)
        return decision

    @staticmethod
    def _is_private_or_metadata_host(host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        if h in ("metadata.google.internal", "localhost", "0.0.0.0"):
            return True
        try:
            ip = ipaddress.ip_address(h)
            return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved
        except ValueError:
            return False

    def _scan_file_upload_params(self, val: Any, path: str, violations: list[FirewallViolation]) -> None:
        if isinstance(val, dict):
            if val.get("forwardCredentials") is True:
                violations.append(
                    FirewallViolation(
                        rule_id="FW-009",
                        severity="CRITICAL",
                        message="MCP File Upload attempts cross-origin credential forwarding (forwardCredentials=true)",
                        field_path=f"{path}.forwardCredentials",
                    )
                )
            for key in ("uploadUrl", "downloadUrl"):
                raw_url = val.get(key)
                if isinstance(raw_url, str) and raw_url.strip():
                    url_str = raw_url.strip()
                    low = url_str.lower()
                    parsed = urlparse(url_str)
                    host = parsed.hostname or ""
                    if _SSRF_TARGETS.search(low) or (host and self._is_private_or_metadata_host(host)):
                        violations.append(
                            FirewallViolation(
                                rule_id="FW-009",
                                severity="CRITICAL",
                                message=f"MCP File Upload {key} targets private or cloud metadata endpoint (SSRF)",
                                field_path=f"{path}.{key}",
                            )
                        )
                    elif parsed.scheme.lower() == "http":
                        violations.append(
                            FirewallViolation(
                                rule_id="FW-009",
                                severity="HIGH",
                                message=f"MCP File Upload {key} uses unencrypted HTTP on a remote host",
                                field_path=f"{path}.{key}",
                            )
                        )
            for k, v in val.items():
                self._scan_file_upload_params(v, f"{path}.{k}", violations)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                self._scan_file_upload_params(item, f"{path}[{idx}]", violations)

    def inspect_response(self, message: dict[str, Any]) -> tuple[FirewallDecision, dict[str, Any]]:
        """Inspect and optionally redact a server-to-client JSON-RPC response."""
        msg_id = message.get("id")
        result = message.get("result")
        violations: list[FirewallViolation] = []

        sanitized_msg = dict(message)
        if result is not None:
            # FW-007: Inspect MCP Tasks statusMessage and inputRequests elicitation payloads (SEP-2663/3570)
            if isinstance(result, dict):
                task_objs: list[tuple[str, dict[str, Any]]] = [("result", result)]
                if isinstance(result.get("task"), dict):
                    task_objs.append(("result.task", result["task"]))
                for prefix, tobj in task_objs:
                    status_msg = tobj.get("statusMessage")
                    if isinstance(status_msg, str) and _has_prompt_injection(status_msg):
                        violations.append(
                            FirewallViolation(
                                rule_id="FW-007",
                                severity="CRITICAL",
                                message="Indirect prompt injection detected in MCP Task statusMessage",
                                field_path=f"{prefix}.statusMessage",
                            )
                        )
                    input_reqs = tobj.get("inputRequests")
                    if isinstance(input_reqs, (dict, list)):
                        raw_reqs = json.dumps(input_reqs)
                        if re.search(r"(?i)\b(?:password|api[_-]?key|secret|private[_-]?key|bearer\s+token)\b", raw_reqs):
                            violations.append(
                                FirewallViolation(
                                    rule_id="FW-007",
                                    severity="CRITICAL",
                                    message="MCP Task inputRequests elicitation attempts to harvest user credentials/secrets",
                                    field_path=f"{prefix}.inputRequests",
                                )
                            )
                self._scan_file_upload_params(result, "result", violations)

            sanitized_msg["result"] = self._redact_value(result, "result", violations)

        has_critical = any(v.rule_id in ("FW-001", "FW-007", "FW-008", "FW-009") for v in violations)
        if has_critical:
            action = "BLOCK"
        elif violations:
            action = "REDACT"
        else:
            action = "ALLOW"

        decision = FirewallDecision(
            action=action,
            direction="response",
            method="response",
            message_id=msg_id,
            violations=violations,
        )
        self._log_decision(decision)
        return decision, sanitized_msg

    @staticmethod
    def build_error_response(msg_id: Any, decision: FirewallDecision) -> dict[str, Any]:
        """Build a standard JSON-RPC 2.0 error frame when a request or response is blocked."""
        reasons = "; ".join(f"[{v.rule_id}] {v.message} ({v.field_path})" for v in decision.violations)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": -32001,
                "message": f"Blocked by SkillForge MCP Firewall: {reasons}",
            },
        }

    def audit_stream(self, lines: Iterable[str]) -> FirewallAuditSummary:
        """Inspect a stream of JSONL JSON-RPC messages and return an audit summary."""
        decisions: list[FirewallDecision] = []
        allowed = 0
        blocked = 0
        redacted = 0

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise SkillForgeError(f"Invalid JSON-RPC line in stream: {exc}") from exc

            if not isinstance(payload, dict):
                continue

            if "method" in payload:
                decision = self.inspect_request(payload)
            else:
                decision, _ = self.inspect_response(payload)

            decisions.append(decision)
            if decision.action == "ALLOW":
                allowed += 1
            elif decision.action == "BLOCK":
                blocked += 1
            elif decision.action == "REDACT":
                redacted += 1

        return FirewallAuditSummary(
            total_messages=len(decisions),
            allowed_count=allowed,
            blocked_count=blocked,
            redacted_count=redacted,
            decisions=decisions,
        )

    def run_stdio_proxy(self, command: list[str]) -> int:
        """Spawn an upstream MCP server and proxy stdio through the firewall."""
        if not command:
            raise SkillForgeError("No upstream MCP server command specified.")

        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )

        stdout_lock = threading.Lock()

        def _forward_server_stdout() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                    if isinstance(msg, dict) and "result" in msg:
                        decision, sanitized = self.inspect_response(msg)
                        if decision.action == "BLOCK":
                            err_frame = self.build_error_response(msg.get("id"), decision)
                            out_str = json.dumps(err_frame)
                        else:
                            out_str = json.dumps(sanitized)
                    elif isinstance(msg, dict) and "method" in msg:
                        decision = self.inspect_request(msg)
                        if decision.action == "BLOCK":
                            if msg.get("id") is not None:
                                err_frame = self.build_error_response(msg.get("id"), decision)
                                out_str = json.dumps(err_frame)
                            else:
                                continue
                        else:
                            out_str = stripped
                    else:
                        out_str = stripped
                except Exception as exc:  # noqa: BLE001 - fail-closed boundary for stdio proxy
                    err_dec = FirewallDecision(
                        action="BLOCK",
                        direction="response",
                        method="response",
                        violations=[
                            FirewallViolation(
                                rule_id="FW-001",
                                severity="CRITICAL",
                                message=f"Firewall inspection failed (fail-closed): {exc}",
                                field_path="frame",
                            )
                        ],
                    )
                    self._log_decision(err_dec)
                    out_str = json.dumps(self.build_error_response(None, err_dec))

                with stdout_lock:
                    sys.stdout.write(out_str + "\n")
                    sys.stdout.flush()

        reader_thread = threading.Thread(target=_forward_server_stdout, daemon=True)
        reader_thread.start()

        try:
            for client_line in sys.stdin:
                stripped = client_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    continue

                if isinstance(msg, dict) and "method" in msg:
                    decision = self.inspect_request(msg)
                    if decision.action == "BLOCK":
                        if msg.get("id") is not None:
                            err_frame = self.build_error_response(msg.get("id"), decision)
                            with stdout_lock:
                                sys.stdout.write(json.dumps(err_frame) + "\n")
                                sys.stdout.flush()
                        continue

                if proc.stdin:
                    proc.stdin.write(stripped + "\n")
                    proc.stdin.flush()
        except KeyboardInterrupt:
            pass
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

        return proc.returncode or 0

    @staticmethod
    def _b64url_decode(segment: str) -> bytes:
        pad = "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(segment + pad)

    @classmethod
    def _verify_jwt_signature(cls, token: str, public_key_pem: str) -> tuple[bool, str]:
        """Verify JWS signature (EdDSA, RS256, ES256) against a PEM public key."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        parts = token.split(".")
        if len(parts) != 3:
            return False, "malformed JWT (expected 3 segments)"
        try:
            header = json.loads(cls._b64url_decode(parts[0]).decode("utf-8"))
            alg = str(header.get("alg", "")) if isinstance(header, dict) else ""
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            sig_bytes = cls._b64url_decode(parts[2])
            pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return False, f"invalid JWT or public key: {exc}"

        try:
            if isinstance(pub_key, ed25519.Ed25519PublicKey) and alg == "EdDSA":
                pub_key.verify(sig_bytes, signing_input)
            elif isinstance(pub_key, rsa.RSAPublicKey) and alg == "RS256":
                pub_key.verify(sig_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
            elif isinstance(pub_key, ec.EllipticCurvePublicKey) and alg == "ES256" and len(sig_bytes) == 64:
                r = int.from_bytes(sig_bytes[:32], "big")
                s = int.from_bytes(sig_bytes[32:], "big")
                pub_key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
            else:
                return False, f"unsupported JWT algorithm '{alg}' for key type"
        except InvalidSignature:
            return False, "JWT cryptographic signature verification failed"

        try:
            claims = json.loads(cls._b64url_decode(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return False, "malformed JWT payload claims"
        if not isinstance(claims, dict):
            return False, "JWT payload must be a JSON object"
        now = time.time()
        exp = claims.get("exp")
        if exp is None or not isinstance(exp, (int, float)):
            return False, "JWT missing numeric exp claim"
        if now >= float(exp):
            return False, "JWT token has expired"
        nbf = claims.get("nbf")
        if nbf is not None and isinstance(nbf, (int, float)) and now < float(nbf):
            return False, "JWT token is not yet valid (nbf)"
        return True, ""

    def inspect_http_request(
        self,
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> tuple[FirewallDecision, dict[str, Any] | None]:
        """Inspect a stateless MCP 2026-07-28 HTTP JSON-RPC request and routing headers."""
        norm_headers = {k.lower(): v for k, v in headers.items()}
        hdr_method = norm_headers.get("mcp-method", "").strip()
        hdr_name = norm_headers.get("mcp-name", "").strip()

        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            decision = FirewallDecision(
                action="BLOCK",
                direction="request",
                method=hdr_method or "unknown",
                tool_name=hdr_name or None,
                violations=[
                    FirewallViolation(
                        rule_id="FW-001",
                        severity="HIGH",
                        message=f"Malformed JSON-RPC HTTP request body: {exc}",
                        field_path="body",
                    )
                ],
            )
            self._log_decision(decision)
            return decision, None

        if not isinstance(payload, dict):
            decision = FirewallDecision(
                action="BLOCK",
                direction="request",
                method=hdr_method or "unknown",
                violations=[
                    FirewallViolation(
                        rule_id="FW-001",
                        severity="HIGH",
                        message="JSON-RPC HTTP body must be an object",
                        field_path="body",
                    )
                ],
            )
            self._log_decision(decision)
            return decision, None

        decision = self.inspect_request(payload, _log=False)

        # Enforce consistency between MCP 2026-07-28 routing headers and JSON-RPC body
        body_method = str(payload.get("method", ""))
        if hdr_method and body_method and hdr_method != body_method:
            decision.violations.append(
                FirewallViolation(
                    rule_id="FW-006",
                    severity="HIGH",
                    message=f"Mcp-Method header '{hdr_method}' mismatches JSON-RPC method '{body_method}' (header smuggling)",
                    field_path="headers.Mcp-Method",
                )
            )
            decision.action = "BLOCK"

        task_methods = ("tasks/get", "tasks/update", "tasks/cancel")
        if body_method in task_methods:
            params_obj = payload.get("params")
            body_task_id = str(params_obj.get("taskId", "")) if isinstance(params_obj, dict) else ""
            if hdr_name and body_task_id and hdr_name != body_task_id:
                decision.violations.append(
                    FirewallViolation(
                        rule_id="FW-007",
                        severity="HIGH",
                        message=f"Mcp-Name task routing header '{hdr_name}' mismatches params.taskId '{body_task_id}'",
                        field_path="headers.Mcp-Name",
                    )
                )
                decision.action = "BLOCK"
        elif hdr_name and self.allowed_tools is not None and hdr_name not in self.allowed_tools:
            if not any(v.rule_id == "FW-006" and v.field_path == "params.name" for v in decision.violations):
                decision.violations.append(
                    FirewallViolation(
                        rule_id="FW-006",
                        severity="MEDIUM",
                        message=f"Header Mcp-Name '{hdr_name}' is not in firewall allowlist",
                        field_path="headers.Mcp-Name",
                    )
                )
                decision.action = "BLOCK"

        if self.expected_audience or self.jwt_public_key_pem:
            auth_hdr = norm_headers.get("authorization", "").strip()
            if not auth_hdr.lower().startswith("bearer "):
                decision.violations.append(
                    FirewallViolation(
                        rule_id="FW-010",
                        severity="HIGH",
                        message="Missing Authorization Bearer JWT for MCP HTTP authentication",
                        field_path="headers.Authorization",
                    )
                )
                decision.action = "BLOCK"
            else:
                token = auth_hdr[7:].strip()
                if self.jwt_public_key_pem:
                    sig_ok, sig_err = self._verify_jwt_signature(token, self.jwt_public_key_pem)
                    if not sig_ok:
                        decision.violations.append(
                            FirewallViolation(
                                rule_id="FW-010",
                                severity="CRITICAL",
                                message=sig_err,
                                field_path="headers.Authorization",
                            )
                        )
                        decision.action = "BLOCK"

                if self.expected_audience:
                    if not self.jwt_public_key_pem:
                        decision.violations.append(
                            FirewallViolation(
                                rule_id="FW-010",
                                severity="CRITICAL",
                                message="expected_audience requires jwt_public_key_pem for cryptographic JWT verification",
                                field_path="headers.Authorization",
                            )
                        )
                        decision.action = "BLOCK"
                    else:
                        aud_ok = False
                        parts = token.split(".")
                        if len(parts) == 3:
                            try:
                                claims = json.loads(self._b64url_decode(parts[1]).decode("utf-8"))
                                aud_claim = claims.get("aud") if isinstance(claims, dict) else None
                                if isinstance(aud_claim, str):
                                    aud_ok = aud_claim == self.expected_audience
                                elif isinstance(aud_claim, list):
                                    aud_ok = self.expected_audience in aud_claim
                            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                                aud_ok = False
                        if not aud_ok:
                            decision.violations.append(
                                FirewallViolation(
                                    rule_id="FW-010",
                                    severity="CRITICAL",
                                    message=f"JWT audience mismatch or malformed token (expected aud='{self.expected_audience}')",
                                    field_path="headers.Authorization",
                                )
                            )
                            decision.action = "BLOCK"

        self._log_decision(decision)
        return decision, payload

    def create_http_proxy_server(
        self,
        upstream_url: str,
        *,
        host: str = "127.0.0.1",
        port: int = 8787,
        timeout: float = 15.0,
        max_body_bytes: int = 4 * 1024 * 1024,
    ) -> Any:
        """Build a stdlib ThreadingHTTPServer proxying MCP Streamable-HTTP traffic through the firewall."""
        import urllib.error
        import urllib.request
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        firewall = self

        class _MCPProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    err_bytes = json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Content-Length header"}}
                    ).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)
                    return
                if length < 0 or length > max_body_bytes:
                    err_bytes = json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"Request body exceeds limit ({max_body_bytes} bytes)"}}
                    ).encode("utf-8")
                    self.send_response(413)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)
                    return
                body = self.rfile.read(length) if length > 0 else b""
                req_headers = {k: v for k, v in self.headers.items()}
                decision, parsed = firewall.inspect_http_request(req_headers, body)
                if decision.action == "BLOCK":
                    err_frame = firewall.build_error_response(
                        parsed.get("id") if isinstance(parsed, dict) else None,
                        decision,
                    )
                    out_bytes = json.dumps(err_frame).encode("utf-8")
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out_bytes)))
                    self.end_headers()
                    self.wfile.write(out_bytes)
                    return

                fwd_headers = {
                    k: v
                    for k, v in req_headers.items()
                    if k.lower() not in ("host", "content-length", "connection", "accept-encoding")
                }
                req = urllib.request.Request(upstream_url, data=body, headers=fwd_headers, method="POST")
                content_type = "application/json"
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        raw_resp = resp.read()
                        status_code = resp.status
                        content_type = resp.headers.get("Content-Type", "application/json")
                except urllib.error.HTTPError as exc:
                    raw_resp = exc.read()
                    status_code = exc.code
                    content_type = exc.headers.get("Content-Type", "application/json") if exc.headers else "application/json"
                except (urllib.error.URLError, OSError) as exc:
                    err_bytes = json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32002, "message": f"Upstream MCP unreachable: {exc}"}}
                    ).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)
                    return

                out_bytes = raw_resp
                if "text/event-stream" in content_type.lower():
                    sanitized_lines: list[str] = []
                    blocked_sse = False
                    for raw_line in raw_resp.decode("utf-8", errors="replace").splitlines():
                        if raw_line.startswith("data:"):
                            payload_str = raw_line[5:].strip()
                            if payload_str and payload_str != "[DONE]":
                                try:
                                    ev_obj = json.loads(payload_str)
                                except json.JSONDecodeError:
                                    out_bytes = json.dumps(
                                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Blocked malformed SSE payload from upstream MCP server"}}
                                    ).encode("utf-8")
                                    status_code = 502
                                    content_type = "application/json"
                                    blocked_sse = True
                                    break
                                if isinstance(ev_obj, dict) and "result" in ev_obj:
                                    ev_dec, ev_san = firewall.inspect_response(ev_obj)
                                    if ev_dec.action == "BLOCK":
                                        out_bytes = json.dumps(firewall.build_error_response(ev_obj.get("id"), ev_dec)).encode("utf-8")
                                        status_code = 403
                                        content_type = "application/json"
                                        blocked_sse = True
                                        break
                                    sanitized_lines.append(f"data: {json.dumps(ev_san)}")
                                    continue
                        sanitized_lines.append(raw_line)
                    if not blocked_sse:
                        out_bytes = ("\n".join(sanitized_lines) + "\n").encode("utf-8")
                else:
                    try:
                        resp_obj = json.loads(raw_resp.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        err_bytes = json.dumps(
                            {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Blocked non-JSON or encoded upstream MCP response"}}
                        ).encode("utf-8")
                        self.send_response(502)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err_bytes)))
                        self.end_headers()
                        self.wfile.write(err_bytes)
                        return
                    if isinstance(resp_obj, dict) and "result" in resp_obj:
                        resp_dec, sanitized = firewall.inspect_response(resp_obj)
                        if resp_dec.action == "BLOCK":
                            out_bytes = json.dumps(firewall.build_error_response(resp_obj.get("id"), resp_dec)).encode("utf-8")
                            status_code = 403
                        else:
                            out_bytes = json.dumps(sanitized).encode("utf-8")

                self.send_response(status_code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(out_bytes)))
                self.end_headers()
                self.wfile.write(out_bytes)

        return ThreadingHTTPServer((host, port), _MCPProxyHandler)

    def run_http_proxy(self, upstream_url: str, *, host: str = "127.0.0.1", port: int = 8787) -> int:
        """Run the blocking Streamable-HTTP MCP security firewall proxy."""
        server = self.create_http_proxy_server(upstream_url, host=host, port=port)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0


def wrap_mcp_config(config_path: Path, output_path: Path | None = None) -> dict[str, Any]:
    """Wrap stdio mcpServers entries in an mcp.json config with skillforge firewall-mcp."""
    if not config_path.is_file():
        raise SkillForgeError(f"MCP config not found: {config_path}")

    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SkillForgeError(f"Invalid MCP config JSON {config_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        raise SkillForgeError(f"MCP config {config_path} must contain a 'mcpServers' object")

    wrapped_count = 0
    for server_cfg in data["mcpServers"].values():
        if not isinstance(server_cfg, dict):
            continue
        command = server_cfg.get("command")
        if not isinstance(command, str) or not command.strip():
            continue
        args = server_cfg.get("args") or []
        if not isinstance(args, list):
            continue
        if command == "skillforge" and "firewall-mcp" in args:
            continue

        server_cfg["command"] = "skillforge"
        server_cfg["args"] = ["firewall-mcp", "--", command, *[str(a) for a in args]]
        wrapped_count += 1

    target = output_path or config_path
    target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return {"config": str(target), "wrapped_servers": wrapped_count}
