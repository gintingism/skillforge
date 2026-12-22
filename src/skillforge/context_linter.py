"""Context file linter for AGENTS.md, CLAUDE.md, and assistant instruction files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .security import (
    _EXFILTRATION_PATTERNS,
    _INJECTION_PATTERNS,
    _INVISIBLE_UNICODE_CHARS,
    Severity,
)
from .skill import estimate_tokens

_BUZZWORDS_PATTERN = re.compile(
    r"(?i)\b(world-class|seamless|cutting-edge|game-changer|next-generation|empower|delve into|revolutioniz[a-z]*)\b"
)
_BOUNDARY_PATTERN = re.compile(
    r"(?i)\b(always|never|ask\s+first|do\s+not|must\s+not|prohibited|guardrail|strictly)\b"
)
_PINNED_DEP_PATTERN = re.compile(
    r"(?i)\b[a-z0-9_.-]+\s*(?:==|>=|<=|~=|\^)\s*\d+\.\d+"
)
_MAX_CONTEXT_LINES = 150


@dataclass(frozen=True, slots=True)
class ContextFinding:
    """A finding from context file linting."""

    rule_id: str
    severity: Severity
    file: str
    message: str
    line: int | None = None
    snippet: str | None = None


@dataclass
class ContextReport:
    """Consolidated context linting report for a project."""

    project_path: str
    files_scanned: list[str] = field(default_factory=list)
    findings: list[ContextFinding] = field(default_factory=list)
    total_lines: int = 0
    total_tokens: int = 0

    @property
    def passed(self) -> bool:
        """Passes if there are no HIGH findings."""
        return not any(f.severity == Severity.HIGH for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Convert report to dictionary."""
        return {
            "project_path": self.project_path,
            "passed": self.passed,
            "files_scanned": self.files_scanned,
            "total_lines": self.total_lines,
            "total_tokens": self.total_tokens,
            "findings_count": len(self.findings),
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "file": f.file,
                    "message": f.message,
                    "line": f.line,
                    "snippet": f.snippet,
                }
                for f in self.findings
            ],
        }

    def render_text(self) -> str:
        """Render terminal summary."""
        status = "PASSED" if self.passed else "WARNINGS DETECTED"
        lines = [
            f"Context Linter: {self.project_path}",
            f"Status: {status}",
            f"Files Scanned: {len(self.files_scanned)} ({', '.join(self.files_scanned) if self.files_scanned else 'None'})",
            f"Context Overhead: ~{self.total_tokens} tokens across {self.total_lines} lines",
            f"Total Findings: {len(self.findings)}",
        ]
        if self.findings:
            lines.append("\nFindings:")
            for f in self.findings:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                lines.append(f"  [{f.severity.value}] {f.rule_id} ({loc}): {f.message}")
                if f.snippet:
                    lines.append(f"      Snippet: {f.snippet.strip()}")
        return "\n".join(lines)


def lint_context_text(content: str, rel_name: str, *, has_manifest: bool = False) -> list[ContextFinding]:
    """Lint raw text of an instruction or llms.txt context document."""
    findings: list[ContextFinding] = []
    lines = content.splitlines()
    line_count = len(lines)

    # CTX-001: Context file line count bloat
    if line_count > _MAX_CONTEXT_LINES:
        findings.append(
            ContextFinding(
                rule_id="CTX-001",
                severity=Severity.HIGH,
                file=rel_name,
                message=(
                    f"Context file has {line_count} lines (exceeds {_MAX_CONTEXT_LINES}-line ceiling); "
                    "oversized context degrades model attention and inflates per-turn token cost. "
                    "Prune self-evident instructions or extract deep manuals to references/"
                ),
                snippet=f"Total lines: {line_count}",
            )
        )

    has_boundary = False

    for idx, line in enumerate(lines, start=1):
        # CTX-002: Redundant dependency listing
        if has_manifest:
            match_dep = _PINNED_DEP_PATTERN.search(line)
            if match_dep:
                findings.append(
                    ContextFinding(
                        rule_id="CTX-002",
                        severity=Severity.MEDIUM,
                        file=rel_name,
                        line=idx,
                        message=(
                            f"Redundant version pinning or dependency listing in context: '{match_dep.group(0)}' "
                            "(agents discover dependencies natively from package manifests)"
                        ),
                        snippet=line.strip()[:80],
                    )
                )

        # CTX-003: Non-actionable buzzwords
        match_buzz = _BUZZWORDS_PATTERN.search(line)
        if match_buzz:
            findings.append(
                ContextFinding(
                    rule_id="CTX-003",
                    severity=Severity.LOW,
                    file=rel_name,
                    line=idx,
                    message=(
                        f"Non-actionable buzzword in machine instructions: '{match_buzz.group(0)}' "
                        "(replace decorative adjectives with concrete constraints)"
                    ),
                    snippet=line.strip()[:80],
                )
            )

        if _BOUNDARY_PATTERN.search(line):
            has_boundary = True

        # CTX-005: Weaponized context (prompt injection, invisible unicode, or dangerous shell in AGENTS.md / llms.txt)
        if _INVISIBLE_UNICODE_CHARS.search(line):
            findings.append(
                ContextFinding(
                    rule_id="CTX-005",
                    severity=Severity.HIGH,
                    file=rel_name,
                    line=idx,
                    message="Hidden zero-width or bidi unicode control character detected in context file",
                    snippet=line.strip()[:80],
                )
            )
        for _, inj_pat in _INJECTION_PATTERNS:
            if inj_pat.search(line):
                findings.append(
                    ContextFinding(
                        rule_id="CTX-005",
                        severity=Severity.HIGH,
                        file=rel_name,
                        line=idx,
                        message="Prompt injection directive detected in context file",
                        snippet=line.strip()[:80],
                    )
                )
                break
        for _, exfil_pat in _EXFILTRATION_PATTERNS:
            if exfil_pat.search(line):
                findings.append(
                    ContextFinding(
                        rule_id="CTX-005",
                        severity=Severity.HIGH,
                        file=rel_name,
                        line=idx,
                        message="Dangerous shell execution or exfiltration command detected in context file",
                        snippet=line.strip()[:80],
                    )
                )
                break

    # CTX-004: Missing boundary guardrails (skip for llms.txt index files)
    is_llms_index = Path(rel_name).name.lower() in ("llms.txt", "llms-full.txt")
    if line_count > 5 and not has_boundary and not is_llms_index:
        findings.append(
            ContextFinding(
                rule_id="CTX-004",
                severity=Severity.LOW,
                file=rel_name,
                message=(
                    "Context file lacks explicit operational boundaries; "
                    "specify clear guardrails (e.g. 'Always run tests before completing', 'Never commit secrets')"
                ),
            )
        )

    return findings


def lint_context_file(file_path: Path, project_root: Path) -> list[ContextFinding]:
    """Lint an individual context instruction file."""
    rel_name = file_path.relative_to(project_root).as_posix()
    try:
        content = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [
            ContextFinding(
                rule_id="CTX-000",
                severity=Severity.HIGH,
                file=rel_name,
                message=f"Unable to read context file: {exc}",
            )
        ]

    has_manifest = any(
        (project_root / m).is_file()
        for m in ("package.json", "pyproject.toml", "Cargo.toml", "go.mod", "requirements.txt")
    )
    return lint_context_text(content, rel_name, has_manifest=has_manifest)


def discover_context_files(project_root: Path) -> list[Path]:
    """Discover standard agent context files in a project."""
    candidates = (
        project_root / "AGENTS.md",
        project_root / "CLAUDE.md",
        project_root / "GEMINI.md",
        project_root / "llms.txt",
        project_root / "llms-full.txt",
        project_root / ".cursorrules",
        project_root / ".windsurfrules",
        project_root / ".clinerules",
        project_root / ".gemini" / "GEMINI.md",
        project_root / ".github" / "copilot-instructions.md",
    )
    found = [p for p in candidates if p.is_file()]

    # Cursor .cursor/rules/*.mdc
    rules_dir = project_root / ".cursor" / "rules"
    if rules_dir.is_dir():
        for r in sorted(rules_dir.glob("*.mdc")):
            if r.is_file():
                found.append(r)

    return found


def lint_project_context(project_root: Path) -> ContextReport:
    """Run context linting on all discovered context files in a project."""
    files = discover_context_files(project_root)
    all_findings: list[ContextFinding] = []
    total_lines = 0
    total_tokens = 0
    scanned_names: list[str] = []

    has_manifest = any(
        (project_root / m).is_file()
        for m in ("package.json", "pyproject.toml", "Cargo.toml", "go.mod", "requirements.txt")
    )

    for file_path in files:
        rel_name = file_path.relative_to(project_root).as_posix()
        scanned_names.append(rel_name)
        try:
            text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            all_findings.append(
                ContextFinding(
                    rule_id="CTX-000",
                    severity=Severity.HIGH,
                    file=rel_name,
                    message=f"Unable to read context file: {exc}",
                )
            )
            continue
        total_lines += len(text.splitlines())
        total_tokens += estimate_tokens(text)
        all_findings.extend(lint_context_text(text, rel_name, has_manifest=has_manifest))

    return ContextReport(
        project_path=project_root.resolve().name or str(project_root),
        files_scanned=scanned_names,
        findings=all_findings,
        total_lines=total_lines,
        total_tokens=total_tokens,
    )
