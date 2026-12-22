"""Assistant-specific installation and management adapters."""

from __future__ import annotations

import re
import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Union

from .errors import AdapterError, SkillValidationError
from .skill import Skill, SkillPackage

SkillTarget = Union[Skill, SkillPackage]


class Adapter(ABC):
    """Install and manage skills across assistant-specific project layouts."""

    @abstractmethod
    def detect(self, project: Path) -> bool:
        """Return whether this assistant is present in a project."""

    @abstractmethod
    def install(self, skill: SkillTarget, project: Path) -> Path:
        """Install a skill and return its destination path."""

    @abstractmethod
    def remove(self, name: str, project: Path) -> bool:
        """Remove a skill from the project layout. Return True if removed."""

    @abstractmethod
    def list_skills(self, project: Path) -> list[str]:
        """List all skill names installed in this assistant layout."""

    @staticmethod
    def _extract_skill(skill_target: SkillTarget) -> tuple[Skill, SkillPackage | None]:
        if isinstance(skill_target, SkillPackage):
            return skill_target.skill, skill_target
        return skill_target, None

    @staticmethod
    def _checked_name(name: str) -> str:
        """Reject names that could escape the skills directory before touching the filesystem."""
        try:
            Skill.validate_name(name)
        except SkillValidationError as exc:
            raise AdapterError(f"Refusing unsafe skill name {name!r}: {exc}") from exc
        return name

    @staticmethod
    def _safe_rmtree(path: Path) -> None:
        if path.is_dir():
            shutil.rmtree(path)
        elif path.is_file():
            path.unlink()


def _marker(name: str, edge: str) -> str:
    return f"<!-- skillforge:{name}:{edge} -->"


def _replace_block(existing: str, name: str, block: str) -> str:
    """Insert or replace a marker-delimited block without touching surrounding text."""
    start, end = _marker(name, "start"), _marker(name, "end")
    if start in existing and end in existing:
        before, _, rest = existing.partition(start)
        _, _, after = rest.partition(end)
        return before + block.strip() + after
    return (existing.rstrip() + "\n\n" + block.strip() + "\n").lstrip()


def _remove_block(existing: str, name: str) -> str | None:
    """Remove a marker-delimited block. Return None when the block is absent."""
    start, end = _marker(name, "start"), _marker(name, "end")
    if start not in existing or end not in existing:
        return None
    before, _, rest = existing.partition(start)
    _, _, after = rest.partition(end)
    return (before.rstrip() + "\n" + after.lstrip()).strip() + "\n"


class CopilotAdapter(Adapter):
    """Adapter for GitHub Copilot repository instructions.

    Skills are written as marker-delimited blocks so hand-written instructions in the
    same file survive install and remove.
    """

    _FILE = Path(".github") / "copilot-instructions.md"

    def detect(self, project: Path) -> bool:
        return (project / ".github").is_dir() or (project / self._FILE).exists()

    def install(self, skill: SkillTarget, project: Path) -> Path:
        skill_obj, _ = self._extract_skill(skill)
        target = project / self._FILE
        block = (
            f"{_marker(skill_obj.name, 'start')}\n"
            f"### Skill: {skill_obj.name}\n"
            f"{skill_obj.description}\n\n"
            f"{skill_obj.body.strip()}\n"
            f"{_marker(skill_obj.name, 'end')}\n"
        )
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            existing = target.read_text(encoding="utf-8") if target.is_file() else ""
            target.write_text(_replace_block(existing, skill_obj.name, block), encoding="utf-8")
        except OSError as exc:
            raise AdapterError(f"Unable to install Copilot instructions: {exc}") from exc
        return target

    def remove(self, name: str, project: Path) -> bool:
        self._checked_name(name)
        target = project / self._FILE
        if not target.is_file():
            return False
        updated = _remove_block(target.read_text(encoding="utf-8"), name)
        if updated is None:
            return False
        target.write_text(updated, encoding="utf-8")
        return True

    def list_skills(self, project: Path) -> list[str]:
        target = project / self._FILE
        if not target.is_file():
            return []
        return re.findall(r"<!-- skillforge:(.*?):start -->", target.read_text(encoding="utf-8"))


class _DirectorySkillAdapter(Adapter):
    """Shared base for <root>/[subdir/]skills/<name>/SKILL.md assistant layouts."""

    root_dir: str = ""
    skills_rel: tuple[str, ...] = ("skills",)
    label: str = ""
    extra_markers: tuple[str, ...] = ()

    def _skills_dir(self, project: Path) -> Path:
        return project.joinpath(self.root_dir, *self.skills_rel)

    def detect(self, project: Path) -> bool:
        if (project / self.root_dir).is_dir():
            return True
        return any((project / marker).exists() for marker in self.extra_markers)

    def install(self, skill: SkillTarget, project: Path) -> Path:
        skill_obj, package = self._extract_skill(skill)
        skill_dir = self._skills_dir(project) / skill_obj.name
        target = skill_dir / "SKILL.md"
        try:
            if package:
                package.save(skill_dir)
            else:
                skill_dir.mkdir(parents=True, exist_ok=True)
                target.write_text(skill_obj.render(), encoding="utf-8")
        except OSError as exc:
            raise AdapterError(f"Unable to install {self.label} skill: {exc}") from exc
        return target

    def remove(self, name: str, project: Path) -> bool:
        self._checked_name(name)
        skill_dir = self._skills_dir(project) / name
        if skill_dir.exists():
            self._safe_rmtree(skill_dir)
            return True
        return False

    def list_skills(self, project: Path) -> list[str]:
        skills_dir = self._skills_dir(project)
        if not skills_dir.is_dir():
            return []
        return sorted(p.parent.name for p in skills_dir.glob("*/SKILL.md"))


class ClaudeAdapter(_DirectorySkillAdapter):
    """Adapter for Claude project skills."""

    root_dir = ".claude"
    label = "Claude"


class ClaudeCodeAdapter(ClaudeAdapter):
    """Adapter for Claude Code project skills."""


class CursorAdapter(_DirectorySkillAdapter):
    """Adapter for Cursor project skills."""

    root_dir = ".cursor"
    label = "Cursor"


class AntigravityAdapter(_DirectorySkillAdapter):
    """Adapter for Google Antigravity / Gemini CLI skills."""

    root_dir = ".gemini"
    skills_rel = ("config", "skills")
    label = "Antigravity/Gemini"


class WindsurfAdapter(_DirectorySkillAdapter):
    """Adapter for Windsurf editor skills."""

    root_dir = ".windsurf"
    label = "Windsurf"
    extra_markers = (".windsurfrules",)


class ClineAdapter(_DirectorySkillAdapter):
    """Adapter for Cline / Roo-Code skills."""

    root_dir = ".cline"
    label = "Cline"
    extra_markers = (".roomodes",)


class UniversalAgentsAdapter(_DirectorySkillAdapter):
    """Adapter for universal .agents/skills/<name>/SKILL.md package directories."""

    root_dir = ".agents"
    label = "universal .agents"


class AgentsMarkdownAdapter(Adapter):
    """Adapter for universal AGENTS.md instruction catalogs."""

    def detect(self, project: Path) -> bool:
        return (project / "AGENTS.md").is_file()

    def install(self, skill: SkillTarget, project: Path) -> Path:
        skill_obj, _ = self._extract_skill(skill)
        target = project / "AGENTS.md"
        block = (
            f"{_marker(skill_obj.name, 'start')}\n"
            f"### Skill: {skill_obj.name}\n"
            f"{skill_obj.description}\n\n"
            f"{skill_obj.body.strip()}\n"
            f"{_marker(skill_obj.name, 'end')}\n"
        )
        try:
            existing = target.read_text(encoding="utf-8") if target.is_file() else ""
            target.write_text(_replace_block(existing, skill_obj.name, block), encoding="utf-8")
        except OSError as exc:
            raise AdapterError(f"Unable to update AGENTS.md: {exc}") from exc
        return target

    def remove(self, name: str, project: Path) -> bool:
        self._checked_name(name)
        target = project / "AGENTS.md"
        if not target.is_file():
            return False
        updated = _remove_block(target.read_text(encoding="utf-8"), name)
        if updated is None:
            return False
        target.write_text(updated, encoding="utf-8")
        return True

    def list_skills(self, project: Path) -> list[str]:
        target = project / "AGENTS.md"
        if not target.is_file():
            return []
        return re.findall(r"<!-- skillforge:(.*?):start -->", target.read_text(encoding="utf-8"))


class OpenCodeAdapter(_DirectorySkillAdapter):
    """Adapter for OpenCode (.opencode/skills)."""

    root_dir = ".opencode"
    label = "OpenCode"
    extra_markers = ("opencode.json",)


class RooCodeAdapter(_DirectorySkillAdapter):
    """Adapter for Roo Code (.roo/skills)."""

    root_dir = ".roo"
    label = "Roo Code"
    extra_markers = (".roomodes",)


class CodexCliAdapter(_DirectorySkillAdapter):
    """Adapter for OpenAI Codex CLI (.codex/skills)."""

    root_dir = ".codex"
    label = "Codex CLI"


class GeminiCliAdapter(_DirectorySkillAdapter):
    """Adapter for Gemini CLI (.gemini/skills)."""

    root_dir = ".gemini"
    label = "Gemini CLI"

    def detect(self, project: Path) -> bool:
        return (project / ".gemini" / "skills").is_dir() or (project / "GEMINI.md").is_file()


def detect_adapters(project: Path, global_scope: bool = False) -> list[Adapter]:
    """Return adapters detected in a project (or global config), in stable order."""
    if global_scope:
        return [
            ClaudeCodeAdapter(),
            AntigravityAdapter(),
            CursorAdapter(),
        ]

    adapters = (
        CopilotAdapter(),
        ClaudeCodeAdapter(),
        CursorAdapter(),
        AntigravityAdapter(),
        WindsurfAdapter(),
        ClineAdapter(),
        OpenCodeAdapter(),
        RooCodeAdapter(),
        CodexCliAdapter(),
        GeminiCliAdapter(),
        UniversalAgentsAdapter(),
        AgentsMarkdownAdapter(),
    )
    return [adapter for adapter in adapters if adapter.detect(project)]
