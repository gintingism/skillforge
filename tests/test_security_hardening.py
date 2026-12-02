"""Regression tests for security hardening across Action, VS Code, MCP firewall, sandbox, and org registry."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from skillforge.mcp_firewall import MCPFirewall
from skillforge.org_registry import OrgRegistryPolicy, RegistryEntry
from skillforge.sandbox_runner import _wrap_with_bwrap, _wrap_with_opensandbox
from skillforge.skill import SkillPackage

ROOT = Path(__file__).resolve().parent.parent


def _make_skill(base: Path, name: str = "safe-skill") -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Safe skill for hardening tests. Use when verifying policies.\n---\n\n# {name}\n\nFollow standard checks.\n",
        encoding="utf-8",
    )
    return d


def test_github_action_avoids_input_interpolation_and_pins_version() -> None:
    content = (ROOT / "action.yml").read_text(encoding="utf-8")
    in_run = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("run:"):
            in_run = True
            continue
        if in_run and line and not line.startswith(" " * 8):
            in_run = False
        if in_run:
            assert "${{ inputs." not in line, f"Unsafe input interpolation in run block: {line}"
    assert "agent-skillforge==${INPUT_VERSION}" in content


def test_vscode_extension_uses_process_execution_and_has_icon() -> None:
    ext_js = (ROOT / "editors" / "vscode" / "extension.js").read_text(encoding="utf-8")
    pkg = json.loads((ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8"))
    assert "sendText" not in ext_js
    assert "ProcessExecution" in ext_js
    assert ".claude/skills/**/*.md" in ext_js
    assert pkg.get("icon") == "icon.png"
    assert (ROOT / "editors" / "vscode" / "icon.png").is_file()


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://10.0.0.5/upload",
        "https://172.20.1.4/upload",
        "https://192.168.1.10/upload",
        "http://[::1]:8080/upload",
        "http://0.0.0.0:9000/upload",
        "http://localhost.evil.com/upload",
    ],
)
def test_firewall_ssrf_blocks_private_ipv6_and_localhost_spoof(bad_url: str) -> None:
    fw = MCPFirewall()
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "upload", "arguments": {"uploadUrl": bad_url}},
    }
    dec = fw.inspect_request(msg)
    assert dec.action == "BLOCK"
    assert any(v.rule_id == "FW-009" for v in dec.violations)


def test_firewall_http_audit_log_records_block_on_header_mismatch(tmp_path: Path) -> None:
    log_file = tmp_path / "fw-audit.jsonl"
    fw = MCPFirewall(audit_log_path=log_file)
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}}).encode("utf-8")
    dec, _ = fw.inspect_http_request({"Mcp-Method": "tools/call"}, body)
    assert dec.action == "BLOCK"
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0]["action"] == "BLOCK"


def test_firewall_http_proxy_rejects_oversized_body() -> None:
    fw = MCPFirewall()
    server = fw.create_http_proxy_server("http://127.0.0.1:1", host="127.0.0.1", port=0, max_body_bytes=64)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/",
            data=b"x" * 128,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=5)
        assert exc_info.value.code == 413
    finally:
        server.shutdown()
        server.server_close()


def test_sandbox_bwrap_masks_home_and_opensandbox_sets_interpreter(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    bwrap_cmd = _wrap_with_bwrap(["sh", "test.sh"], work, None)
    assert "/home" in bwrap_cmd
    assert "/root" in bwrap_cmd

    py_cmd = _wrap_with_opensandbox(work / "run.py", ["--flag"], work)
    sh_cmd = _wrap_with_opensandbox(work / "run.sh", [], work)
    js_cmd = _wrap_with_opensandbox(work / "run.mjs", [], work)
    assert py_cmd[py_cmd.index("--") + 1] == "python3"
    assert sh_cmd[sh_cmd.index("--") + 1] == "sh"
    assert js_cmd[js_cmd.index("--") + 1] == "node"


def test_org_registry_rejects_approved_without_sha256(tmp_path: Path) -> None:
    skill_dir = _make_skill(tmp_path, "unpinned-skill")
    policy = OrgRegistryPolicy(
        organization="acme",
        verified_namespaces=["com.acme/*"],
        entries=[
            RegistryEntry(id="com.acme/unpinned-skill", kind="skill", status="approved", sha256=""),
        ],
    )
    res = policy.evaluate_skill_package("com.acme/unpinned-skill", SkillPackage.load(skill_dir))
    assert res["allowed"] is False
    assert any("missing a pinned sha256" in r.lower() for r in res["reasons"])
