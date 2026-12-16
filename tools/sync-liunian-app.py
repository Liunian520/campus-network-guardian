#!/usr/bin/env python3
"""Sync validated Windows release archives from CI artifacts to Liunian App."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://app.liunianai.cn"
DEFAULT_APP_SLUG = "campus-network-guardian"
DEFAULT_MIN_OS = "Windows 10 1607+ / 11 (x64)"
USER_AGENT = "CampusNetworkGuardian-ReleaseSync/1.0"
ENV_TOKEN = "LIUNIAN_APP_AGENT_TOKEN"

PACKAGE_TARGETS = (
    ("cn.liunianai.campusnetworkguardian.installerzip", "campus-network-guardian-{version}-windows-x64-setup.zip"),
    ("cn.liunianai.campusnetworkguardian.desktop", "campus-network-guardian-{version}-windows-x64-portable.zip"),
)


def compute_version_code(version: str) -> int:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version.strip())
    if not match:
        raise ValueError(f"Expected X.Y.Z release version, got {version!r}")
    major, minor, patch = (int(part) for part in match.groups())
    if minor >= 1000 or patch >= 1000:
        raise ValueError(f"Minor and patch versions must be < 1000, got {version!r}")
    return major * 1_000_000 + minor * 1_000 + patch


def parse_sha256sums(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing checksum file: {path}")
    sums: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"Malformed checksum line {line_no} in {path}")
        digest, name = parts[0].lower(), parts[1]
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid SHA-256 digest on line {line_no} in {path}")
        sums[name] = digest
    if not sums:
        raise ValueError(f"No checksum entries found in {path}")
    return sums


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest().lower(), size


def build_multipart(
    fields: dict[str, str],
    file_field: str,
    file_name: str,
    file_bytes: bytes,
) -> tuple[str, bytes]:
    boundary = f"----cng-sync-{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for key, value in fields.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{key}"\r\n'
                f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                f"{value}\r\n"
            ).encode("utf-8")
        )
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; filename="{file_name}"\r\n'
            f"Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8")
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    return boundary, b"".join(chunks)


def request_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 30,
    retries: int = 1,
    retry_delay: float = 3.0,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    if data is not None and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(data))

    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw)
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", "replace")[:400]
            if 500 <= err.code < 600 and attempt < retries:
                time.sleep(retry_delay)
                continue
            raise RuntimeError(f"HTTP {err.code} from {method} {url}: {body}") from None
        except urllib.error.URLError as err:
            if attempt < retries:
                time.sleep(retry_delay)
                continue
            raise RuntimeError(f"Request failed for {method} {url}: {err.reason}") from None
    raise RuntimeError(f"Exhausted retries for {method} {url}")


def extract_releases(payload: dict[str, Any]) -> list[dict[str, Any]]:
    data = payload.get("data")
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("items", "releases", "data"):
            nested = data.get(key)
            if isinstance(nested, list):
                return [item for item in nested if isinstance(item, dict)]
    return []


def verify_public_check_update(
    base_url: str,
    package_name: str,
    version: str,
    version_code: int,
    expected_size: int,
    expected_sha: str,
) -> None:
    query = urllib.parse.urlencode(
        {
            "package": package_name,
            "platform": "windows",
            "version_code": "1",
            "channel": "stable",
        }
    )
    info = request_json(f"{base_url}/api/v1/app/check-update?{query}", timeout=20, retries=1)
    if info.get("version_name") != version:
        raise RuntimeError(
            f"Public check-update mismatch for {package_name}: "
            f"expected version_name={version!r}, got {info.get('version_name')!r}"
        )
    if int(info.get("version_code", -1)) != version_code:
        raise RuntimeError(
            f"Public check-update mismatch for {package_name}: "
            f"expected version_code={version_code}, got {info.get('version_code')!r}"
        )
    if int(info.get("file_size", -1)) != expected_size:
        raise RuntimeError(
            f"Public check-update mismatch for {package_name}: "
            f"expected file_size={expected_size}, got {info.get('file_size')!r}"
        )
    actual_sha = str(info.get("sha256", "")).lower()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"Public check-update mismatch for {package_name}: "
            f"expected sha256={expected_sha}, got {actual_sha!r}"
        )


def sync_releases(
    version: str,
    assets_dir: Path,
    token: str,
    base_url: str = DEFAULT_BASE_URL,
    app_slug: str = DEFAULT_APP_SLUG,
    retry_delay: float = 3.0,
) -> list[str]:
    base_url = base_url.rstrip("/")
    version_code = compute_version_code(version)
    sums = parse_sha256sums(assets_dir / "SHA256SUMS.txt")

    verified_assets: list[tuple[str, Path, bytes, str, int]] = []
    for package_name, name_template in PACKAGE_TARGETS:
        filename = name_template.format(version=version)
        file_path = assets_dir / filename
        if not file_path.is_file():
            raise FileNotFoundError(f"Missing release asset: {file_path}")
        expected_sha = sums.get(filename)
        if not expected_sha:
            raise ValueError(f"Checksum missing for {filename} in {assets_dir / 'SHA256SUMS.txt'}")
        actual_sha, size = sha256_file(file_path)
        if actual_sha != expected_sha:
            raise ValueError(
                f"Local SHA-256 mismatch for {filename}: computed {actual_sha}, expected {expected_sha}"
            )
        verified_assets.append((package_name, file_path, file_path.read_bytes(), actual_sha, size))

    notes_path = assets_dir / "release-notes.md"
    changelog = (
        notes_path.read_text(encoding="utf-8").strip()
        if notes_path.is_file()
        else ""
    ) or f"校园网守护 v{version}"

    auth_headers = {"Authorization": f"Bearer {token}"}
    existing_payload = request_json(
        f"{base_url}/api/v1/agent/apps/{urllib.parse.quote(app_slug)}/releases?per_page=20",
        headers=auth_headers,
        timeout=20,
        retries=1,
        retry_delay=retry_delay,
    )
    existing_releases = extract_releases(existing_payload)

    actions: list[str] = []
    for package_name, file_path, raw_bytes, actual_sha, size in verified_assets:
        match = next(
            (
                item
                for item in existing_releases
                if item.get("package_name") == package_name
                and item.get("channel") == "stable"
                and int(item.get("version_code", -1)) == version_code
            ),
            None,
        )
        if match is not None:
            existing_sha = str(match.get("sha256", "")).lower()
            if (
                existing_sha == actual_sha
                and match.get("version_name") == version
                and bool(match.get("is_published"))
            ):
                msg = (
                    f"[SKIP] {package_name} v{version} ({version_code}) already published "
                    f"(id={match.get('id')}, sha256={actual_sha})"
                )
                print(msg)
                actions.append(msg)
            else:
                raise RuntimeError(
                    f"Release conflict for {package_name} {version_code}: "
                    f"existing sha256={existing_sha!r}, expected={actual_sha!r}, "
                    f"published={match.get('is_published')!r}"
                )
        else:
            fields = {
                "package_name": package_name,
                "channel": "stable",
                "version_code": str(version_code),
                "version_name": version,
                "changelog": changelog,
                "is_forced": "0",
                "min_os_version": DEFAULT_MIN_OS,
                "publish": "1",
            }
            boundary, body = build_multipart(fields, "apk", file_path.name, raw_bytes)
            upload_headers = {
                **auth_headers,
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            }
            resp = request_json(
                f"{base_url}/api/v1/agent/apps/{urllib.parse.quote(app_slug)}/releases",
                method="POST",
                headers=upload_headers,
                data=body,
                timeout=60,
                retries=1,
                retry_delay=retry_delay,
            )
            data = resp.get("data", {})
            rel = data.get("release") if isinstance(data.get("release"), dict) else data
            uploaded_sha = str(rel.get("sha256", "")).lower()
            uploaded_size = int(rel.get("file_size", -1))
            if uploaded_sha != actual_sha or uploaded_size != size:
                raise RuntimeError(
                    f"Uploaded release verification failed for {package_name}: "
                    f"got size={uploaded_size} sha256={uploaded_sha!r}, expected size={size} sha256={actual_sha!r}"
                )
            msg = (
                f"[UPLOADED] {package_name} v{version} ({version_code}) -> "
                f"id={rel.get('id')}, mirrors={rel.get('mirrors')}, sha256={uploaded_sha}"
            )
            print(msg)
            actions.append(msg)

        verify_public_check_update(base_url, package_name, version, version_code, size, actual_sha)
        print(f"[VERIFIED] public check-update for {package_name} matches v{version} ({actual_sha})")

    return actions


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sync validated Windows release assets to Liunian App.")
    parser.add_argument("--version", required=True, help="Three-part version string, e.g. 0.9.0")
    parser.add_argument("--assets-dir", required=True, help="Directory containing release ZIPs and SHA256SUMS.txt")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Liunian App base URL")
    parser.add_argument("--app-slug", default=DEFAULT_APP_SLUG, help="Target app slug in Liunian App")
    parser.add_argument(
        "--skip-if-missing-token",
        action="store_true",
        help=f"Exit cleanly when {ENV_TOKEN} environment variable is empty or unset",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    token = os.environ.get(ENV_TOKEN, "").strip()
    if not token:
        if args.skip_if_missing_token:
            print(f"{ENV_TOKEN} is not set; skipping Liunian App sync.")
            return 0
        print(f"ERROR: {ENV_TOKEN} environment variable is required.", file=sys.stderr)
        return 1
    sync_releases(
        version=args.version,
        assets_dir=Path(args.assets_dir),
        token=token,
        base_url=args.base_url,
        app_slug=args.app_slug,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
