"""Language Server Protocol (LSP) daemon for SKILL.md authoring.

Provides real-time diagnostics, YAML frontmatter validation, security linting,
and completion for Cursor, VS Code, and other LSP-compatible editors.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import yaml

from .context_linter import lint_context_text
from .errors import SkillForgeError
from .security import Severity, SkillAuditor
from .skill import estimate_tokens, parse_skill

LSP_VERSION = "3.17"
_CONTEXT_FILENAMES = frozenset({
    "agents.md",
    "claude.md",
    "gemini.md",
    "llms.txt",
    "llms-full.txt",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
})


class DiagnosticSeverity:
    ERROR = 1
    WARNING = 2
    INFORMATION = 3
    HINT = 4


class SkillLanguageServer:
    """Lightweight stdio Language Server for SKILL.md documents."""

    def __init__(self) -> None:
        self.documents: dict[str, str] = {}
        self.is_shutdown = False
        self.auditor = SkillAuditor()

    def uri_to_path(self, uri: str) -> Path | None:
        """Convert a file:// URI to a local Path object."""
        try:
            parsed = urlparse(uri)
            if parsed.scheme == "file":
                path_str = unquote(parsed.path)
                # On Windows, path may start with /C:/
                if re.match(r"^/[a-zA-Z]:", path_str):
                    path_str = path_str[1:]
                return Path(path_str)
        except (ValueError, OSError):
            pass
        return None

    def diagnose_text(self, text: str, file_path: Path | None = None) -> list[dict[str, Any]]:
        """Compute LSP diagnostics for a SKILL.md or agent context document."""
        if file_path is not None and file_path.name.lower() in _CONTEXT_FILENAMES:
            ctx_findings = lint_context_text(text, file_path.name)
            lines = text.splitlines()
            ctx_diags: list[dict[str, Any]] = []
            for f in ctx_findings:
                line_idx = max(0, (f.line or 1) - 1)
                line_len = len(lines[line_idx]) if line_idx < len(lines) else 1
                sev = (
                    DiagnosticSeverity.ERROR
                    if f.severity in (Severity.CRITICAL, Severity.HIGH)
                    else DiagnosticSeverity.WARNING
                    if f.severity == Severity.MEDIUM
                    else DiagnosticSeverity.INFORMATION
                )
                ctx_diags.append(
                    {
                        "range": {
                            "start": {"line": line_idx, "character": 0},
                            "end": {"line": line_idx, "character": max(1, line_len)},
                        },
                        "severity": sev,
                        "code": f.rule_id,
                        "source": "skillforge",
                        "message": f.message,
                    }
                )
            return ctx_diags

        diagnostics: list[dict[str, Any]] = []
        lines = text.splitlines()

        # 1. Frontmatter Validation
        if not text.startswith("---"):
            diagnostics.append(
                {
                    "range": {
                        "start": {"line": 0, "character": 0},
                        "end": {"line": 0, "character": min(10, len(lines[0]) if lines else 0)},
                    },
                    "severity": DiagnosticSeverity.ERROR,
                    "code": "FMT-001",
                    "source": "skillforge",
                    "message": "Missing required YAML frontmatter opening delimiter (---).",
                }
            )
        else:
            # Find closing delimiter
            closing_idx = -1
            for idx, line in enumerate(lines[1:], start=1):
                if line.strip() == "---":
                    closing_idx = idx
                    break

            if closing_idx == -1:
                diagnostics.append(
                    {
                        "range": {
                            "start": {"line": 0, "character": 0},
                            "end": {"line": 0, "character": 3},
                        },
                        "severity": DiagnosticSeverity.ERROR,
                        "code": "FMT-002",
                        "source": "skillforge",
                        "message": "Unclosed YAML frontmatter. Expected matching '---'.",
                    }
                )
            else:
                fm_raw = "\n".join(lines[1:closing_idx])
                try:
                    meta = yaml.safe_load(fm_raw)
                    if not isinstance(meta, dict):
                        diagnostics.append(
                            {
                                "range": {
                                    "start": {"line": 1, "character": 0},
                                    "end": {"line": closing_idx, "character": 0},
                                },
                                "severity": DiagnosticSeverity.ERROR,
                                "code": "FMT-003",
                                "source": "skillforge",
                                "message": "YAML frontmatter must be a key-value mapping.",
                            }
                        )
                    else:
                        # Required: name
                        if "name" not in meta or not str(meta["name"]).strip():
                            diagnostics.append(
                                {
                                    "range": {
                                        "start": {"line": 0, "character": 0},
                                        "end": {"line": closing_idx, "character": 3},
                                    },
                                    "severity": DiagnosticSeverity.ERROR,
                                    "code": "FMT-004",
                                    "source": "skillforge",
                                    "message": "Required frontmatter field 'name' is missing.",
                                }
                            )
                        elif not re.fullmatch(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$", str(meta["name"])) or "--" in str(meta["name"]):
                            diagnostics.append(
                                {
                                    "range": {
                                        "start": {"line": 0, "character": 0},
                                        "end": {"line": closing_idx, "character": 3},
                                    },
                                    "severity": DiagnosticSeverity.WARNING,
                                    "code": "FMT-005",
                                    "source": "skillforge",
                                    "message": f"Skill name '{meta['name']}' should be lowercase kebab-case.",
                                }
                            )

                        # Recommended: description
                        if "description" not in meta or not str(meta["description"]).strip():
                            diagnostics.append(
                                {
                                    "range": {
                                        "start": {"line": 0, "character": 0},
                                        "end": {"line": closing_idx, "character": 3},
                                    },
                                    "severity": DiagnosticSeverity.WARNING,
                                    "code": "FMT-006",
                                    "source": "skillforge",
                                    "message": "Missing recommended frontmatter field 'description'.",
                                }
                            )
                except yaml.YAMLError as y_err:
                    line_no = 1
                    col_no = 0
                    if hasattr(y_err, "problem_mark") and y_err.problem_mark:
                        line_no = y_err.problem_mark.line + 1
                        col_no = y_err.problem_mark.column
                    diagnostics.append(
                        {
                            "range": {
                                "start": {"line": line_no, "character": col_no},
                                "end": {"line": line_no, "character": col_no + 5},
                            },
                            "severity": DiagnosticSeverity.ERROR,
                            "code": "FMT-007",
                            "source": "skillforge",
                            "message": f"Invalid YAML frontmatter: {y_err}",
                        }
                    )

        # 2. Token Budget Warnings
        est_tokens = estimate_tokens(text)
        if est_tokens > 5000:
            diagnostics.append(
                {
                    "range": {
                        "start": {"line": 0, "character": 0},
                        "end": {"line": 0, "character": 1},
                    },
                    "severity": DiagnosticSeverity.WARNING,
                    "code": "TOK-001",
                    "source": "skillforge",
                    "message": f"Skill content exceeds recommended token budget (~{est_tokens} tokens > 5000 limit). Consider progressive disclosure.",
                }
            )

        # 3. Security Checks (delegated to SkillAuditor for rule-ID parity with CLI)
        doc_label = file_path.name if file_path else "SKILL.md"
        for finding in self.auditor._scan_text(text, doc_label):
            line_idx = max(0, (finding.line or 1) - 1)
            line_len = len(lines[line_idx]) if line_idx < len(lines) else 1
            sev = (
                DiagnosticSeverity.ERROR
                if finding.severity in (Severity.CRITICAL, Severity.HIGH)
                else DiagnosticSeverity.WARNING
                if finding.severity == Severity.MEDIUM
                else DiagnosticSeverity.INFORMATION
            )
            diagnostics.append(
                {
                    "range": {
                        "start": {"line": line_idx, "character": 0},
                        "end": {"line": line_idx, "character": max(1, line_len)},
                    },
                    "severity": sev,
                    "code": finding.rule_id,
                    "source": "skillforge",
                    "message": finding.message,
                }
            )

        # 4. Broken Relative References check
        if file_path and file_path.is_file():
            base_dir = file_path.parent
            for line_idx, line in enumerate(lines):
                for match in re.finditer(r"\[([^\]]+)\]\(([^)]+)\)", line):
                    link_target = match.group(2).strip()
                    if link_target.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    clean_path = link_target.split("#")[0].split("?")[0]
                    if clean_path:
                        target_path = (base_dir / clean_path).resolve()
                        if not target_path.exists():
                            diagnostics.append(
                                {
                                    "range": {
                                        "start": {"line": line_idx, "character": match.start(2)},
                                        "end": {"line": line_idx, "character": match.end(2)},
                                    },
                                    "severity": DiagnosticSeverity.WARNING,
                                    "code": "REF-001",
                                    "source": "skillforge",
                                    "message": f"Referenced local file does not exist: {link_target}",
                                }
                            )

        return diagnostics

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a single JSON-RPC message and return response dict if applicable."""
        msg_id = message.get("id")
        method = message.get("method")
        params = message.get("params", {})

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "capabilities": {
                        "textDocumentSync": 1,  # Full sync
                        "hoverProvider": True,
                        "codeLensProvider": {"resolveProvider": False},
                        "codeActionProvider": True,
                        "completionProvider": {
                            "triggerCharacters": [":", " ", "\n", "-"],
                        },
                    },
                    "serverInfo": {
                        "name": "skillforge-lsp",
                        "version": "0.11.0",
                    },
                },
            }

        if method == "initialized":
            return None

        if method == "shutdown":
            self.is_shutdown = True
            return {"jsonrpc": "2.0", "id": msg_id, "result": None}

        if method == "exit":
            return None

        if method == "textDocument/didOpen":
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            text = doc.get("text", "")
            self.documents[uri] = text
            fpath = self.uri_to_path(uri)
            diags = self.diagnose_text(text, fpath)
            return {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": uri, "diagnostics": diags},
            }

        if method in ("textDocument/didChange", "textDocument/didSave"):
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            changes = params.get("contentChanges", [])
            if changes:
                text = changes[-1].get("text", "")
                self.documents[uri] = text
            else:
                text = self.documents.get(uri, "")
            fpath = self.uri_to_path(uri)
            diags = self.diagnose_text(text, fpath)
            return {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": uri, "diagnostics": diags},
            }

        if method == "textDocument/didClose":
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            self.documents.pop(uri, None)
            return {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": uri, "diagnostics": []},
            }

        if method == "textDocument/hover":
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            text = self.documents.get(uri, "")
            tokens = len(text) // 4
            word_count = len(text.split())
            line_count = len(text.splitlines())
            fpath = self.uri_to_path(uri)
            diags = self.diagnose_text(text, fpath)
            err_count = sum(1 for d in diags if d["severity"] == DiagnosticSeverity.ERROR)
            warn_count = sum(1 for d in diags if d["severity"] == DiagnosticSeverity.WARNING)

            info_text = (
                f"**SkillForge Agent Skill Analysis**\n\n"
                f"- **Lines**: {line_count}\n"
                f"- **Words**: {word_count}\n"
                f"- **Estimated Tokens**: {tokens:,}\n"
                f"- **Linter Status**: {err_count} errors, {warn_count} warnings\n"
                f"- **Security Score**: {max(0, 100 - (err_count * 20 + warn_count * 5))}/100"
            )
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": {"kind": "markdown", "value": info_text},
                },
            }

        if method == "textDocument/codeLens":
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            text = self.documents.get(uri, "")
            lenses: list[dict[str, Any]] = []
            if text.startswith("---"):
                fpath = self.uri_to_path(uri)
                diags = self.diagnose_text(text, fpath)
                err_count = sum(1 for d in diags if d["severity"] == DiagnosticSeverity.ERROR)
                warn_count = sum(1 for d in diags if d["severity"] == DiagnosticSeverity.WARNING)
                score = max(0, 100 - (err_count * 20 + warn_count * 5))
                body_tokens = estimate_tokens(text)
                pointer_tokens = 0
                try:
                    parsed_sk = parse_skill(text)
                    pointer_tokens = parsed_sk.pointer_tokens
                    body_tokens = parsed_sk.body_tokens
                except (SkillForgeError, ValueError):
                    pass
                lenses.append(
                    {
                        "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 3}},
                        "command": {
                            "title": f"SkillForge: Score {score}/100 | Pointer ~{pointer_tokens} tok | Body ~{body_tokens} tok",
                            "command": "skillforge.audit",
                            "arguments": [uri],
                        },
                    }
                )
            return {"jsonrpc": "2.0", "id": msg_id, "result": lenses}

        if method == "textDocument/codeAction":
            doc = params.get("textDocument", {})
            uri = doc.get("uri", "")
            text = self.documents.get(uri, "")
            actions: list[dict[str, Any]] = []
            if text.startswith("---"):
                try:
                    skill = parse_skill(text)
                    normalized, changes = skill.normalize_portable(fix_name=True)
                    if changes:
                        new_text = normalized.render()
                        lines = text.splitlines()
                        end_line = len(lines)
                        end_char = len(lines[-1]) if lines else 0
                        actions.append(
                            {
                                "title": f"SkillForge: Normalize to AAIF 6-field spec ({len(changes)} change(s))",
                                "kind": "quickfix",
                                "edit": {
                                    "changes": {
                                        uri: [
                                            {
                                                "range": {
                                                    "start": {"line": 0, "character": 0},
                                                    "end": {"line": end_line, "character": end_char},
                                                },
                                                "newText": new_text,
                                            }
                                        ]
                                    }
                                },
                            }
                        )
                except (SkillForgeError, ValueError, TypeError):
                    pass
            return {"jsonrpc": "2.0", "id": msg_id, "result": actions}

        if method == "textDocument/completion":
            items = [
                {"label": "name", "kind": 10, "detail": "Unique kebab-case name", "insertText": "name: "},
                {"label": "description", "kind": 10, "detail": "Single-sentence role description", "insertText": "description: "},
                {"label": "license", "kind": 10, "detail": "SPDX license identifier", "insertText": "license: MIT\n"},
                {"label": "compatibility", "kind": 10, "detail": "Environment compatibility note (<=500 chars)", "insertText": "compatibility: "},
                {"label": "metadata", "kind": 10, "detail": "String key-value metadata map", "insertText": "metadata:\n  version: \"1.0.0\"\n"},
                {"label": "allowed-tools", "kind": 10, "detail": "Permitted tools (experimental)", "insertText": "allowed-tools: "},
            ]
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"isIncomplete": False, "items": items}}

        # Fallback for unhandled requests that require response
        if msg_id is not None:
            return {"jsonrpc": "2.0", "id": msg_id, "result": None}

        return None

    def run_stdio(self) -> None:
        """Run LSP event loop over standard input and output streams."""
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while not self.is_shutdown:
            # Read HTTP headers
            content_length: int | None = None
            while True:
                line = stdin.readline()
                if not line:
                    return
                line_str = line.decode("latin1").strip()
                if not line_str:
                    break
                if line_str.lower().startswith("content-length:"):
                    content_length = int(line_str.split(":", 1)[1].strip())

            if content_length is None or content_length <= 0:
                continue

            body_bytes = stdin.read(content_length)
            if not body_bytes:
                break

            try:
                msg = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            response = self.handle_message(msg)
            if response is not None:
                resp_bytes = json.dumps(response).encode("utf-8")
                header = f"Content-Length: {len(resp_bytes)}\r\n\r\n".encode("latin1")
                stdout.write(header + resp_bytes)
                stdout.flush()
