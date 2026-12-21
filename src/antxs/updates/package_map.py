"""Explicit, verified package-manager mapping for ANTXS tool adapters.

Separates:
- adapter/component ID (e.g., "npm-audit", "composer-audit", "owasp-zap", "testssl")
- executable name (e.g., "npm", "composer", "zaproxy", "testssl")
- command subcommand (e.g., "audit", "fs", "scan")
- package manager ("apt", "pipx", "gem", "github_release", "unknown")
- verified package name (e.g., "npm", "composer", "zaproxy", "testssl.sh")

Rule: ANTXS MUST NEVER synthesize `sudo apt install --only-upgrade <tool_id>`
for tools lacking an explicit verified APT package mapping.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from antxs.core.exceptions import ToolExecutionError
from antxs.core.subprocess_runner import run_safe_subprocess


@dataclass(frozen=True)
class ToolPackageMapping:
    """Explicit relationship between an ANTXS adapter, its binary/subcommand, and its upstream package."""

    component: str
    executable_name: str
    package_manager: str  # "apt", "pipx", "gem", "github_release", "none"
    package_name: str | None
    subcommand: str | None = None
    verified_install_command: str | None = None
    verified_upgrade_command: str | None = None
    notes: str | None = None


PACKAGE_MAPPINGS: dict[str, ToolPackageMapping] = {
    # --- Verified Debian / Kali APT packages ---
    "nmap": ToolPackageMapping(
        component="nmap",
        executable_name="nmap",
        package_manager="apt",
        package_name="nmap",
        verified_install_command="sudo apt install nmap",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade nmap",
    ),
    "whatweb": ToolPackageMapping(
        component="whatweb",
        executable_name="whatweb",
        package_manager="apt",
        package_name="whatweb",
        verified_install_command="sudo apt install whatweb",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade whatweb",
    ),
    "httpx-toolkit": ToolPackageMapping(
        component="httpx-toolkit",
        executable_name="httpx-toolkit",
        package_manager="apt",
        package_name="httpx-toolkit",
        verified_install_command="sudo apt install httpx-toolkit",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade httpx-toolkit",
        notes="Berbeda dari CLI Python `httpx` (/usr/bin/httpx).",
    ),
    "katana": ToolPackageMapping(
        component="katana",
        executable_name="katana",
        package_manager="apt",
        package_name="katana",
        verified_install_command="sudo apt install katana",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade katana",
    ),
    "dnsx": ToolPackageMapping(
        component="dnsx",
        executable_name="dnsx",
        package_manager="apt",
        package_name="dnsx",
        verified_install_command="sudo apt install dnsx",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade dnsx",
    ),
    "subfinder": ToolPackageMapping(
        component="subfinder",
        executable_name="subfinder",
        package_manager="apt",
        package_name="subfinder",
        verified_install_command="sudo apt install subfinder",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade subfinder",
    ),
    "wafw00f": ToolPackageMapping(
        component="wafw00f",
        executable_name="wafw00f",
        package_manager="apt",
        package_name="wafw00f",
        verified_install_command="sudo apt install wafw00f",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade wafw00f",
    ),
    "nuclei": ToolPackageMapping(
        component="nuclei",
        executable_name="nuclei",
        package_manager="apt",
        package_name="nuclei",
        verified_install_command="sudo apt install nuclei",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade nuclei",
    ),
    "nikto": ToolPackageMapping(
        component="nikto",
        executable_name="nikto",
        package_manager="apt",
        package_name="nikto",
        verified_install_command="sudo apt install nikto",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade nikto",
    ),
    "owasp-zap": ToolPackageMapping(
        component="owasp-zap",
        executable_name="zaproxy",
        package_manager="apt",
        package_name="zaproxy",
        verified_install_command="sudo apt install zaproxy",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade zaproxy",
        notes="Nama paket APT Kali adalah `zaproxy` (bukan `owasp-zap`).",
    ),
    "sslscan": ToolPackageMapping(
        component="sslscan",
        executable_name="sslscan",
        package_manager="apt",
        package_name="sslscan",
        verified_install_command="sudo apt install sslscan",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade sslscan",
    ),
    "testssl": ToolPackageMapping(
        component="testssl",
        executable_name="testssl",
        package_manager="apt",
        package_name="testssl.sh",
        verified_install_command="sudo apt install testssl.sh",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade testssl.sh",
        notes="Executable `testssl` berasal dari paket APT `testssl.sh`.",
    ),
    "gitleaks": ToolPackageMapping(
        component="gitleaks",
        executable_name="gitleaks",
        package_manager="apt",
        package_name="gitleaks",
        subcommand="detect",
        verified_install_command="sudo apt install gitleaks",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade gitleaks",
    ),
    "trivy": ToolPackageMapping(
        component="trivy",
        executable_name="trivy",
        package_manager="apt",
        package_name="trivy",
        subcommand="fs",
        verified_install_command="sudo apt install trivy",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade trivy",
    ),
    "syft": ToolPackageMapping(
        component="syft",
        executable_name="syft",
        package_manager="apt",
        package_name="syft",
        subcommand="scan",
        verified_install_command="sudo apt install syft",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade syft",
    ),
    "lynis": ToolPackageMapping(
        component="lynis",
        executable_name="lynis",
        package_manager="apt",
        package_name="lynis",
        subcommand="audit system",
        verified_install_command="sudo apt install lynis",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade lynis",
    ),
    "npm-audit": ToolPackageMapping(
        component="npm-audit",
        executable_name="npm",
        subcommand="audit",
        package_manager="apt",
        package_name="npm",
        verified_install_command="sudo apt install npm",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade npm",
        notes="`audit` adalah subcommand dari executable `npm` (paket `npm`, bukan paket `npm-audit`).",
    ),
    "composer-audit": ToolPackageMapping(
        component="composer-audit",
        executable_name="composer",
        subcommand="audit",
        package_manager="apt",
        package_name="composer",
        verified_install_command="sudo apt install composer",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade composer",
        notes="`audit` adalah subcommand dari executable `composer` (paket `composer`, bukan paket `composer-audit`).",
    ),
    "bandit": ToolPackageMapping(
        component="bandit",
        executable_name="bandit",
        package_manager="apt",
        package_name="bandit",
        verified_install_command="sudo apt install bandit",
        verified_upgrade_command="sudo apt update && sudo apt install --only-upgrade bandit",
    ),
    # --- Non-APT / Upstream-managed tools (NO generic apt upgrade commands!) ---
    "semgrep": ToolPackageMapping(
        component="semgrep",
        executable_name="semgrep",
        subcommand="scan",
        package_manager="pipx",
        package_name="semgrep",
        verified_install_command="pipx install semgrep",
        verified_upgrade_command="pipx upgrade semgrep",
        notes="Dipasang terisolasi via pipx/venv agar tidak memodifikasi Python sistem.",
    ),
    "pip-audit": ToolPackageMapping(
        component="pip-audit",
        executable_name="pip-audit",
        package_manager="pipx",
        package_name="pip-audit",
        verified_install_command="pipx install pip-audit",
        verified_upgrade_command="pipx upgrade pip-audit",
        notes="Atau perbarui di dalam virtual environment proyek: pip install --upgrade pip-audit.",
    ),
    "checkov": ToolPackageMapping(
        component="checkov",
        executable_name="checkov",
        package_manager="pipx",
        package_name="checkov",
        verified_install_command="pipx install checkov",
        verified_upgrade_command="pipx upgrade checkov",
    ),
    "brakeman": ToolPackageMapping(
        component="brakeman",
        executable_name="brakeman",
        package_manager="gem",
        package_name="brakeman",
        verified_install_command="gem install brakeman",
        verified_upgrade_command="gem update brakeman",
    ),
    "gosec": ToolPackageMapping(
        component="gosec",
        executable_name="gosec",
        package_manager="github_release",
        package_name="securego/gosec",
        verified_install_command="Unduh rilis resmi dari https://github.com/securego/gosec/releases",
        verified_upgrade_command="Perbarui binary dari rilis resmi https://github.com/securego/gosec/releases",
    ),
    "osv-scanner": ToolPackageMapping(
        component="osv-scanner",
        executable_name="osv-scanner",
        subcommand="scan",
        package_manager="github_release",
        package_name="google/osv-scanner",
        verified_install_command="Unduh rilis resmi dari https://github.com/google/osv-scanner/releases",
        verified_upgrade_command="Perbarui binary dari rilis resmi https://github.com/google/osv-scanner/releases",
    ),
    "grype": ToolPackageMapping(
        component="grype",
        executable_name="grype",
        package_manager="github_release",
        package_name="anchore/grype",
        verified_install_command="Unduh rilis resmi dari https://github.com/anchore/grype/releases",
        verified_upgrade_command="Perbarui binary dari rilis resmi https://github.com/anchore/grype/releases",
    ),
    "kubescape": ToolPackageMapping(
        component="kubescape",
        executable_name="kubescape",
        subcommand="scan",
        package_manager="github_release",
        package_name="kubescape/kubescape",
        verified_install_command="Unduh rilis resmi dari https://github.com/kubescape/kubescape/releases",
        verified_upgrade_command="Perbarui binary dari rilis resmi https://github.com/kubescape/kubescape/releases",
    ),
    "kube-bench": ToolPackageMapping(
        component="kube-bench",
        executable_name="kube-bench",
        subcommand="run",
        package_manager="github_release",
        package_name="aquasecurity/kube-bench",
        verified_install_command="Unduh rilis resmi dari https://github.com/aquasecurity/kube-bench/releases",
        verified_upgrade_command="Perbarui binary dari rilis resmi https://github.com/aquasecurity/kube-bench/releases",
    ),
}


def get_package_mapping(component: str) -> ToolPackageMapping | None:
    """Return the explicit verified package mapping for a tool component, if any."""
    return PACKAGE_MAPPINGS.get(component.strip().lower())


def query_dpkg_owner(binary_path: str) -> str | None:
    """Return the Debian/Kali package owning binary_path via dpkg -S, if installed via APT."""
    if not binary_path or not shutil.which("dpkg"):
        return None
    resolved = str(Path(binary_path))
    try:
        res = run_safe_subprocess(["dpkg", "-S", resolved], timeout=3.0, isolate_home=False)
        if res.returncode != 0 or res.timed_out or not res.stdout.strip():
            return None
        first_line = res.stdout.strip().splitlines()[0]
        if ":" in first_line:
            pkg_part = first_line.split(":", 1)[0].strip()
            # Handle multi-arch suffix e.g. "nmap:amd64"
            return pkg_part.split(":", 1)[0].strip() or None
    except (OSError, ToolExecutionError):
        return None
    return None


def query_dpkg_owners_batch(binary_paths: list[str]) -> dict[str, str]:
    """Batch-resolve Debian/Kali package ownership for multiple binaries in one dpkg -S call."""
    unique = list(dict.fromkeys(p for p in binary_paths if p))
    if not unique or not shutil.which("dpkg"):
        return {}
    try:
        res = run_safe_subprocess(["dpkg", "-S", *unique], timeout=10.0, isolate_home=False)
        if res.timed_out or not res.stdout.strip():
            return {}
        owners: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if ": " not in line:
                continue
            pkg_part, path_part = line.split(": ", 1)
            pkg = pkg_part.split(":", 1)[0].strip()
            path_key = path_part.strip()
            if pkg and path_key and path_key not in owners:
                owners[path_key] = pkg
        return owners
    except (OSError, ToolExecutionError):
        return {}


def query_dpkg_versions_batch(package_names: list[str]) -> dict[str, str]:
    """Batch-query installed Debian/Kali package versions in one dpkg-query call."""
    unique = list(dict.fromkeys(p for p in package_names if p))
    if not unique or not shutil.which("dpkg-query"):
        return {}
    try:
        res = run_safe_subprocess(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n", *unique],
            timeout=5.0,
            isolate_home=False,
        )
        if res.timed_out or not res.stdout.strip():
            return {}
        versions: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "\t" not in line:
                continue
            pkg, ver = line.split("\t", 1)
            pkg = pkg.strip()
            ver = ver.strip()
            if pkg and ver:
                versions[pkg] = ver
        return versions
    except (OSError, ToolExecutionError):
        return {}


def query_dpkg_version(package_name: str) -> str | None:
    """Return the installed Debian/Kali package version via dpkg-query (read-only)."""
    if not package_name or not shutil.which("dpkg-query"):
        return None
    try:
        res = run_safe_subprocess(
            ["dpkg-query", "-W", "-f=${Version}", package_name],
            timeout=3.0,
            isolate_home=False,
        )
        if res.returncode != 0 or res.timed_out:
            return None
        ver = res.stdout.strip()
        return ver or None
    except (OSError, ToolExecutionError):
        return None
