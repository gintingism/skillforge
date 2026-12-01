"""Verify and sync signed organization registry policies."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .errors import SkillForgeError
from .org_registry import OrgRegistryPolicy
from .signing import SkillSigner

_MAX_POLICY_BYTES = 5 * 1024 * 1024
_MAX_SIGNATURE_BYTES = 256
_FETCH_TIMEOUT_SECONDS = 15


def _download_https(url: str, max_bytes: int) -> bytes:
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise SkillForgeError(f"Invalid registry mirror URL: {url}") from exc
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise SkillForgeError(f"Registry mirror URL must use HTTPS without embedded credentials: {url}")

    try:
        request = Request(url, headers={"User-Agent": "SkillForge registry sync"})
        with urlopen(request, timeout=_FETCH_TIMEOUT_SECONDS) as response:
            try:
                final_scheme = urlparse(response.geturl()).scheme
            except ValueError as exc:
                raise SkillForgeError("Registry mirror redirected to an invalid URL") from exc
            if final_scheme != "https":
                raise SkillForgeError("Registry mirror redirected to a non-HTTPS URL")
            content = bytes(response.read(max_bytes + 1))
    except (OSError, ValueError) as exc:
        raise SkillForgeError(f"Failed to download registry mirror: {exc}") from exc

    if len(content) > max_bytes:
        raise SkillForgeError(f"Registry mirror response exceeds {max_bytes} bytes")
    return content


def sync_signed_registry_policy(
    policy_url: str,
    signature_url: str,
    public_key_path: Path,
    destination: Path,
) -> Path:
    """Fetch, verify, validate, and atomically replace a local registry policy."""
    if destination.resolve() == public_key_path.resolve():
        raise SkillForgeError("Registry policy destination must differ from the trusted public key file")
    policy_bytes = _download_https(policy_url, _MAX_POLICY_BYTES)
    signature_bytes = _download_https(signature_url, _MAX_SIGNATURE_BYTES)
    try:
        signature = signature_bytes.decode("ascii").strip()
        public_key = public_key_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SkillForgeError(f"Could not read registry signature or public key: {exc}") from exc

    if not SkillSigner._verify_ed25519(public_key, policy_bytes, signature):
        raise SkillForgeError("Registry policy Ed25519 signature verification failed")

    _validate_policy_bytes(policy_bytes)
    _atomic_write(destination, policy_bytes)
    return destination


def sign_registry_policy(policy_path: Path, private_key_path: Path, signature_path: Path) -> Path:
    """Sign a valid registry policy's exact bytes with an Ed25519 private key."""
    if signature_path.resolve() in {policy_path.resolve(), private_key_path.resolve()}:
        raise SkillForgeError("Signature output must differ from the policy and private key files")
    policy_bytes = policy_path.read_bytes()
    _validate_policy_bytes(policy_bytes)
    try:
        private_key = private_key_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SkillForgeError(f"Could not read registry private key: {exc}") from exc
    signature = SkillSigner._sign_ed25519(private_key, policy_bytes)
    _atomic_write(signature_path, f"{signature}\n".encode("ascii"))
    return signature_path


def _validate_policy_bytes(policy_bytes: bytes) -> None:
    if len(policy_bytes) > _MAX_POLICY_BYTES:
        raise SkillForgeError(f"Registry policy exceeds {_MAX_POLICY_BYTES} bytes")
    with tempfile.TemporaryDirectory() as temp_dir:
        candidate = Path(temp_dir) / "registry-policy.yaml"
        candidate.write_bytes(policy_bytes)
        policy = OrgRegistryPolicy.load(candidate)
        issues = policy.validate_governance()
        if issues:
            raise SkillForgeError("Invalid registry policy: " + "; ".join(issues))


def _atomic_write(destination: Path, content: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(content)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, destination)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
