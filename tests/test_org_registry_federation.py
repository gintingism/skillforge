from __future__ import annotations

import io
from pathlib import Path
from urllib.request import Request

import pytest
from typer.testing import CliRunner

from skillforge.cli import app
from skillforge.errors import SkillForgeError
from skillforge.signing import SkillSigner

runner = CliRunner()


class _Response(io.BytesIO):
    def __init__(self, content: bytes, url: str) -> None:
        super().__init__(content)
        self.url = url

    def geturl(self) -> str:
        return self.url


def test_sync_signed_registry_policy_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy_url = "https://registry.example/policy.yaml"
    signature_url = "https://registry.example/policy.yaml.sig"
    policy_bytes = (
        b"organization: acme\n"
        b"verified_namespaces:\n  - com.acme/*\n"
        b"default_action: deny\n"
        b"min_audit_score: 85\n"
        b"entries: []\n"
    )
    private_key, public_key = SkillSigner.generate_ed25519_keypair()
    source_policy = tmp_path / "source-policy.yaml"
    source_policy.write_bytes(policy_bytes)
    private_key_path = tmp_path / "registry-private.pem"
    private_key_path.write_text(private_key, encoding="utf-8")
    signature_path = Path(f"{source_policy}.sig")
    sign_result = runner.invoke(
        app,
        ["org-registry", "sign", str(source_policy), "--key-file", str(private_key_path)],
    )
    assert sign_result.exit_code == 0, sign_result.stdout
    responses = {policy_url: policy_bytes, signature_url: signature_path.read_bytes()}

    def fake_urlopen(request: Request, timeout: int) -> _Response:
        del timeout
        url = request.full_url
        return _Response(responses[url], url)

    monkeypatch.setattr("skillforge.org_registry_federation.urlopen", fake_urlopen)
    key_path = tmp_path / "registry.pub"
    key_path.write_text(public_key, encoding="utf-8")
    destination = tmp_path / "registry-policy.yaml"

    result = runner.invoke(
        app,
        [
            "org-registry",
            "sync",
            str(destination),
            "--url",
            policy_url,
            "--signature-url",
            signature_url,
            "--key-file",
            str(key_path),
            "--json",
        ],
    )

    assert result.exit_code == 0, result.stdout
    assert destination.read_bytes() == policy_bytes
    assert '"synced": true' in result.stdout


def test_invalid_signature_preserves_existing_registry_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_url = "https://registry.example/policy.yaml"
    signature_url = "https://registry.example/policy.yaml.sig"
    policy_bytes = b"organization: acme\nverified_namespaces: []\nentries: []\n"
    private_key, public_key = SkillSigner.generate_ed25519_keypair()
    wrong_signature = SkillSigner._sign_ed25519(private_key, b"different policy").encode("ascii")

    def fake_urlopen(request: Request, timeout: int) -> _Response:
        del timeout
        url = request.full_url
        content = policy_bytes if url == policy_url else wrong_signature
        return _Response(content, url)

    monkeypatch.setattr("skillforge.org_registry_federation.urlopen", fake_urlopen)
    key_path = tmp_path / "registry.pub"
    key_path.write_text(public_key, encoding="utf-8")
    destination = tmp_path / "registry-policy.yaml"
    destination.write_bytes(b"existing trusted policy\n")

    result = runner.invoke(
        app,
        [
            "org-registry",
            "sync",
            str(destination),
            "--url",
            policy_url,
            "--signature-url",
            signature_url,
            "--key-file",
            str(key_path),
        ],
    )

    assert result.exit_code == 1
    assert "signature verification failed" in result.output
    assert destination.read_bytes() == b"existing trusted policy\n"


def test_registry_mirror_requires_https() -> None:
    from skillforge.org_registry_federation import _download_https

    with pytest.raises(SkillForgeError, match="must use HTTPS"):
        _download_https("http://registry.example/policy.yaml", 100)


def test_registry_mirror_rejects_https_downgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    from skillforge.org_registry_federation import _download_https

    def fake_urlopen(request: Request, timeout: int) -> _Response:
        del request, timeout
        return _Response(b"policy", "http://registry.example/policy.yaml")

    monkeypatch.setattr("skillforge.org_registry_federation.urlopen", fake_urlopen)
    with pytest.raises(SkillForgeError, match="redirected to a non-HTTPS URL"):
        _download_https("https://registry.example/policy.yaml", 100)


def test_sync_reports_non_utf8_public_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from skillforge.org_registry_federation import sync_signed_registry_policy

    policy_url = "https://registry.example/policy.yaml"
    signature_url = "https://registry.example/policy.yaml.sig"
    policy_bytes = b"organization: acme\nverified_namespaces: []\nentries: []\n"

    def fake_urlopen(request: Request, timeout: int) -> _Response:
        del timeout
        content = policy_bytes if request.full_url == policy_url else b"signature"
        return _Response(content, request.full_url)

    monkeypatch.setattr("skillforge.org_registry_federation.urlopen", fake_urlopen)
    key_path = tmp_path / "registry.pub"
    key_path.write_bytes(b"\xff")
    destination = tmp_path / "registry-policy.yaml"

    with pytest.raises(SkillForgeError, match="Could not read registry signature or public key"):
        sync_signed_registry_policy(policy_url, signature_url, key_path, destination)
    assert not destination.exists()


def test_registry_signature_output_cannot_overwrite_policy(tmp_path: Path) -> None:
    from skillforge.org_registry_federation import sign_registry_policy

    policy_path = tmp_path / "registry-policy.yaml"
    original = b"organization: acme\nverified_namespaces: []\nentries: []\n"
    policy_path.write_bytes(original)
    private_key, _ = SkillSigner.generate_ed25519_keypair()
    key_path = tmp_path / "registry-private.pem"
    key_path.write_text(private_key, encoding="utf-8")

    with pytest.raises(SkillForgeError, match="must differ"):
        sign_registry_policy(policy_path, key_path, policy_path)
    assert policy_path.read_bytes() == original


def test_invalid_governance_preserves_existing_registry_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_url = "https://registry.example/policy.yaml"
    signature_url = "https://registry.example/policy.yaml.sig"
    invalid_policy = (
        b"organization: acme\n"
        b"verified_namespaces:\n  - com.acme/*\n"
        b"entries:\n"
        b"  - id: com.acme/unpinned\n"
        b"    kind: skill\n"
        b"    status: approved\n"
        b"    sha256: ''\n"
    )
    private_key, public_key = SkillSigner.generate_ed25519_keypair()
    valid_sig = SkillSigner._sign_ed25519(private_key, invalid_policy).encode("ascii")

    def fake_urlopen(request: Request, timeout: int) -> _Response:
        del timeout
        url = request.full_url
        return _Response(invalid_policy if url == policy_url else valid_sig, url)

    monkeypatch.setattr("skillforge.org_registry_federation.urlopen", fake_urlopen)
    key_path = tmp_path / "registry.pub"
    key_path.write_text(public_key, encoding="utf-8")
    destination = tmp_path / "registry-policy.yaml"
    destination.write_bytes(b"existing trusted policy\n")

    from skillforge.org_registry_federation import sync_signed_registry_policy

    with pytest.raises(SkillForgeError, match="Invalid registry policy"):
        sync_signed_registry_policy(policy_url, signature_url, key_path, destination)
    assert destination.read_bytes() == b"existing trusted policy\n"


def test_sync_rejects_overwriting_public_key(tmp_path: Path) -> None:
    from skillforge.org_registry_federation import sync_signed_registry_policy

    key_path = tmp_path / "registry.pub"
    key_path.write_text("public-key\n", encoding="utf-8")
    with pytest.raises(SkillForgeError, match="must differ"):
        sync_signed_registry_policy(
            "https://registry.example/policy.yaml",
            "https://registry.example/policy.yaml.sig",
            key_path,
            key_path,
        )
