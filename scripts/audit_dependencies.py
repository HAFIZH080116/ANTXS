"""Fail-closed dependency audit with one expiring Pillow exception."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any, NoReturn, cast

from packaging.requirements import InvalidRequirement, Requirement

ALLOWED_PACKAGE = "pillow"
ALLOWED_VERSION = "13.0.0"

ALLOWED_IDS = {
    "CVE-2026-137940",
    "GHSA-RR9W-VMJP-9CG9",
}

EXPIRES_AT = datetime(2027, 1, 8, tzinfo=UTC)


def fail(message: str) -> NoReturn:
    print(f"AUDIT FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def get_editable_names() -> set[str]:
    names: set[str] = set()

    for distribution in metadata.distributions():
        raw = distribution.read_text("direct_url.json")

        if not raw:
            continue

        try:
            direct_url: Any = json.loads(raw)
        except json.JSONDecodeError:
            fail("Invalid direct_url.json metadata.")

        if (
            isinstance(direct_url, dict)
            and isinstance(direct_url.get("dir_info"), dict)
            and direct_url["dir_info"].get("editable") is True
        ):
            name = distribution.metadata["Name"]

            if name:
                names.add(normalize(name))

    return names


def get_pinned_requirements() -> list[str]:
    result = subprocess.run(
        [sys.executable, "-m", "pip", "freeze"],
        capture_output=True,
        text=True,
        check=False,
    )

    if result.returncode != 0:
        fail(f"pip freeze failed: {result.stderr.strip()}")

    editable_names = get_editable_names()
    unexpected = editable_names - {"antxs"}

    if unexpected:
        fail("Unexpected editable distributions: " + ", ".join(sorted(unexpected)))

    requirements: list[str] = []

    for raw_line in result.stdout.splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if line.startswith(("-e ", "--editable ")):
            continue

        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            fail(f"Unrecognized pip freeze entry: {line}")

        if normalize(requirement.name) == "antxs":
            continue

        if requirement.url:
            fail("Direct URL dependency requires explicit review: " + requirement.name)

        specifiers = tuple(requirement.specifier)

        if len(specifiers) != 1 or specifiers[0].operator != "==":
            fail(f"Dependency is not exactly pinned: {line}")

        requirements.append(line)

    if not requirements:
        fail("No dependency requirements were collected.")

    return requirements


def pillow_parents() -> set[str]:
    parents: set[str] = set()

    for distribution in metadata.distributions():
        parent = distribution.metadata["Name"]

        if not parent:
            continue

        for raw_requirement in distribution.requires or []:
            try:
                requirement = Requirement(raw_requirement)
            except InvalidRequirement:
                continue

            if normalize(requirement.name) == ALLOWED_PACKAGE:
                parents.add(normalize(parent))

    return parents


def audit_dependencies() -> list[dict[str, Any]]:
    requirements = get_pinned_requirements()

    print(
        f"[INFO] Auditing {len(requirements)} pinned dependencies.",
        file=sys.stderr,
    )
    print("[INFO] Excluded local project: antxs", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="antxs-audit-") as temp_dir:
        requirements_file = Path(temp_dir) / "requirements.txt"

        requirements_file.write_text(
            "\n".join(requirements) + "\n",
            encoding="utf-8",
        )

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip_audit",
                "--strict",
                "--no-deps",
                "--progress-spinner",
                "off",
                "--format=json",
                "--requirement",
                str(requirements_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    if result.returncode not in (0, 1):
        fail("pip-audit execution failed: " + (result.stderr.strip() or result.stdout.strip()))

    try:
        report: Any = json.loads(result.stdout)
    except json.JSONDecodeError:
        fail("pip-audit returned invalid JSON: " + result.stderr.strip())

    if not isinstance(report, dict):
        fail("Expected pip-audit JSON object.")

    if not isinstance(report.get("dependencies"), list):
        fail("Missing or invalid dependencies array in audit report.")

    if not isinstance(report.get("fixes"), list):
        fail("Missing or invalid fixes array in audit report.")

    records: list[dict[str, Any]] = []

    for item in report["dependencies"]:
        if not isinstance(item, dict):
            fail("Invalid dependency record in audit report.")

        records.append(cast(dict[str, Any], item))

    return records


def main() -> None:
    report = audit_dependencies()

    findings: list[tuple[str, str, dict[str, Any]]] = []

    for dependency in report:
        name = normalize(str(dependency.get("name", "")))
        version = str(dependency.get("version", ""))
        vulnerabilities = dependency.get("vulns", [])

        if not isinstance(vulnerabilities, list):
            fail(f"Invalid vulnerability list for {name}.")

        for item in vulnerabilities:
            if not isinstance(item, dict):
                fail(f"Invalid vulnerability record for {name}.")

            findings.append((name, version, cast(dict[str, Any], item)))

    if not findings:
        print("PASS: No known dependency vulnerabilities.")
        return

    if len(findings) != 1:
        fail(f"Expected one accepted vulnerability; found {len(findings)}.")

    name, version, vulnerability = findings[0]

    if name != ALLOWED_PACKAGE or version != ALLOWED_VERSION:
        fail(f"Unapproved package/version: {name}=={version}")

    identifiers = {
        str(vulnerability.get("id", "")).upper(),
    }

    aliases = vulnerability.get("aliases", [])

    if not isinstance(aliases, list):
        fail("Invalid advisory aliases.")

    identifiers.update(str(alias).upper() for alias in aliases)

    if not identifiers.intersection(ALLOWED_IDS):
        fail("Pillow advisory does not match the accepted risk.")

    fix_versions = vulnerability.get("fix_versions", [])

    if not isinstance(fix_versions, list):
        fail("Invalid fix_versions field.")

    if fix_versions:
        fail("A potential fixed version is available. Remove the exception and remediate.")

    try:
        installed_pillow = metadata.version("Pillow")
        metadata.version("reportlab")
    except metadata.PackageNotFoundError as exc:
        fail(f"Expected dependency is missing: {exc}")

    if installed_pillow != ALLOWED_VERSION:
        fail(f"Installed Pillow version changed: {installed_pillow}")

    parents = pillow_parents()

    if parents != {"reportlab"}:
        fail("Pillow dependency parent changed: " + ", ".join(sorted(parents)))

    now = datetime.now(UTC)

    if now >= EXPIRES_AT:
        fail("Temporary Pillow risk acceptance has expired.")

    print("PASS WITH TEMPORARY RISK EXCEPTION")
    print(f"Package: {name}=={version}")
    print("Advisory: CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9")
    print("Dependency path: ReportLab -> Pillow")
    print("Fix version: None reported")
    print(f"Expiry: {EXPIRES_AT.isoformat()}")
    print("WARNING: This is NOT a vulnerability-free result.")


if __name__ == "__main__":
    main()
