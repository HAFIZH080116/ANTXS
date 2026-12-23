"""Strict target validation, DNS safety, redirect checking, and scope enforcement."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import yaml

from antxs.core.exceptions import PrivacyViolationError, ScanCancelledError, ScopeError
from antxs.core.models import ResolvedTarget, ScopeDefinition, TargetType
from antxs.security.dns_resolver import DEFAULT_DNS_TIMEOUT, resolve_host_bounded
from antxs.security.privacy import is_sensitive_path

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Cloud metadata endpoints always blocked to prevent SSRF accidents
METADATA_IPS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\s;|&`$<>(){}\[\]\\'\"!]")
_API_SCHEMA_SUFFIXES = (".json", ".yaml", ".yml")


def _is_valid_domain(value: str) -> bool:
    host = value.rstrip(".")
    if not host or len(host) > 253 or host.startswith("."):
        return False
    if host.lower() == "localhost":
        return True
    labels = host.split(".")
    if len(labels) < 2:
        return False
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


def _unwrap_ip(ip: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254) so SSRF guards match."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_internal_ip(ip: IPAddress) -> bool:
    uip = _unwrap_ip(ip)
    return (
        uip.is_private
        or uip.is_loopback
        or uip.is_link_local
        or uip.is_multicast
        or uip.is_reserved
        or uip.is_unspecified
    )


def _is_metadata_ip(ip: IPAddress) -> bool:
    return _unwrap_ip(ip) in METADATA_IPS


def _cidr_contains_metadata(net: IPNetwork) -> IPAddress | None:
    """Return the first cloud metadata IP contained within a CIDR network (IPv4, IPv6, or v4-mapped IPv6)."""
    for meta_ip in METADATA_IPS:
        u_meta = _unwrap_ip(meta_ip)
        if u_meta.version == net.version and u_meta in net:
            return u_meta
        if isinstance(net, ipaddress.IPv6Network) and isinstance(u_meta, ipaddress.IPv4Address):
            mapped = ipaddress.IPv6Address(f"::ffff:{u_meta}")
            if mapped in net:
                return mapped
    return None


def _url_matches_allowed_prefix(target_url: str, allowed_url: str) -> bool:
    """Match URL allowlist entry strictly by scheme, host, port, and path boundary."""
    t = urlparse(target_url)
    a = urlparse(allowed_url)
    if t.scheme.lower() != a.scheme.lower():
        return False
    t_host = (t.hostname or "").lower().rstrip(".")
    a_host = (a.hostname or "").lower().rstrip(".")
    if t_host != a_host:
        return False
    t_port = t.port or (443 if t.scheme.lower() == "https" else 80)
    a_port = a.port or (443 if a.scheme.lower() == "https" else 80)
    if t_port != a_port:
        return False
    a_path = (a.path or "/").rstrip("/")
    t_path = t.path or "/"
    if not a_path:
        return True
    return t_path == a_path or t_path.startswith(f"{a_path}/")


def _is_openapi_file(path: Path) -> bool:
    if path.suffix.lower() not in _API_SCHEMA_SUFFIXES or not path.is_file():
        return False
    try:
        content = path.read_text(encoding="utf-8", errors="replace")[:4096]
    except OSError:
        return False
    return (
        '"openapi"' in content
        or "openapi:" in content
        or '"swagger"' in content
        or "swagger:" in content
    )


def load_scope_file(path: Path) -> ScopeDefinition:
    """Load and validate a YAML or JSON scope definition file."""
    if is_sensitive_path(path):
        raise PrivacyViolationError(
            f"Akses ke file sensitif ditolak: {path.name}",
            hint="Gunakan file scope khusus (mis. scope.yaml) tanpa kredensial.",
        )
    if not path.is_file():
        raise ScopeError(f"File scope tidak ditemukan: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() in {".yaml", ".yml"}:
            data = yaml.safe_load(raw) or {}
        elif path.suffix.lower() == ".json":
            data = json.loads(raw)
        else:
            # Simple newline-delimited host/target list
            domains: list[str] = []
            ips: list[str] = []
            cidrs: list[str] = []
            urls: list[str] = []
            for line in raw.splitlines():
                item = line.strip()
                if not item or item.startswith("#"):
                    continue
                if item.startswith(("http://", "https://")):
                    urls.append(item)
                else:
                    try:
                        ipaddress.ip_network(item, strict=False)
                        if "/" in item:
                            cidrs.append(item)
                        else:
                            ips.append(item)
                    except ValueError:
                        domains.append(item.lower())
            data = {
                "allowed_domains": domains,
                "allowed_ips": ips,
                "allowed_cidrs": cidrs,
                "allowed_urls": urls,
            }
        if not isinstance(data, dict):
            raise ScopeError("Format file scope harus berupa objek/mapping atau daftar baris.")
        return ScopeDefinition.model_validate(data)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ScopeError(f"Gagal membaca file scope: {exc}") from exc


class ScopeManager:
    """Validates targets and strictly prevents scope expansion or unsafe destinations."""

    def __init__(self, scope: ScopeDefinition | None = None) -> None:
        self.scope = scope or ScopeDefinition()

    def has_explicit_allowlist(self) -> bool:
        return bool(
            self.scope.allowed_domains
            or self.scope.allowed_ips
            or self.scope.allowed_cidrs
            or self.scope.allowed_urls
            or self.scope.allowed_paths
        )

    def validate_target(
        self,
        raw_target: str,
        *,
        allow_internal: bool | None = None,
        resolve_dns: bool = False,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ResolvedTarget:
        """Validate target syntax, privacy rules, scope allowlist, and IP policy."""
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Pemindaian dibatalkan sebelum validasi target.")
        target = raw_target.strip()
        if not target:
            raise ScopeError(
                "Target tidak boleh kosong.",
                hint="Contoh: antxs scan example.com atau antxs scan ./my-project",
            )

        effective_internal = self.scope.allow_internal if allow_internal is None else allow_internal

        # 1. Local path check (before rejecting path chars)
        candidate_path = Path(target).expanduser()
        if (
            target.startswith(("./", "../", "/", "~/"))
            or target in {".", ".."}
            or candidate_path.exists()
        ):
            if "\x00" in target:
                raise ScopeError("Path mengandung karakter kontrol yang tidak valid.")
            if not candidate_path.exists():
                raise ScopeError(f"Path lokal tidak ditemukan: {target}")
            resolved_path = candidate_path.resolve(strict=True)
            if is_sensitive_path(candidate_path) or is_sensitive_path(resolved_path):
                raise PrivacyViolationError(
                    f"Target adalah file/direktori sensitif yang dilindungi: {resolved_path.name}",
                    hint="ANTXS melarang inspeksi file .env, private key, atau kredensial.",
                )
            t_type = (
                TargetType.API_SCHEMA if _is_openapi_file(resolved_path) else TargetType.LOCAL_PATH
            )
            resolved = ResolvedTarget(
                raw_input=raw_target,
                normalized=str(resolved_path),
                target_type=t_type,
                in_scope=True,
                is_internal=True,
            )
            self._enforce_allowlist(resolved)
            return resolved

        # 2. Reject control/shell/non-ASCII homograph chars for network targets
        if _FORBIDDEN_CHARS_RE.search(target) or not target.isascii():
            raise ScopeError(
                f"Target mengandung karakter tidak valid: {target!r}",
                hint="Gunakan domain ASCII/punycode, URL http/https, IP, CIDR, atau path lokal yang valid.",
            )
        if target.startswith("-"):
            raise ScopeError(
                f"Target tidak boleh diawali tanda '-': {target!r}",
                hint="Pastikan opsi CLI ditempatkan sebelum atau terpisah dari target.",
            )

        # 3. URL target
        if "://" in target:
            parsed = urlparse(target)
            if parsed.scheme.lower() not in {"http", "https"}:
                raise ScopeError(
                    f"Skema URL tidak didukung: {parsed.scheme!r}",
                    hint="Hanya skema http:// dan https:// yang diizinkan.",
                )
            if parsed.username or parsed.password:
                raise ScopeError(
                    "URL tidak boleh mengandung kredensial (username/password).",
                    hint="Hapus kredensial dari URL target demi keamanan.",
                )
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                raise ScopeError(f"Hostname tidak ditemukan pada URL: {target}")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ScopeError(f"Port URL tidak valid pada: {target}") from exc

            is_ip = False
            try:
                ip_obj = ipaddress.ip_address(host)
                is_ip = True
                self._check_ip_policy(ip_obj, allow_internal=effective_internal)
            except ValueError as exc:
                if not _is_valid_domain(host):
                    raise ScopeError(f"Hostname URL tidak valid: {host}") from exc

            # Reconstruct normalized URL without fragments
            netloc = f"[{host}]" if ":" in host else host
            if port and not (
                (parsed.scheme == "http" and port == 80)
                or (parsed.scheme == "https" and port == 443)
            ):
                netloc = f"{netloc}:{port}"
            path_part = parsed.path or "/"
            normalized = f"{parsed.scheme.lower()}://{netloc}{path_part}"
            if parsed.query:
                normalized += f"?{parsed.query}"

            warnings: list[str] = []
            resolved_ips: list[str] = []
            is_internal = False
            if is_ip:
                resolved_ips = [str(ip_obj)]
                is_internal = _is_internal_ip(ip_obj)
            elif host == "localhost":
                resolved_ips = ["127.0.0.1"]
                is_internal = True
                if not effective_internal:
                    raise ScopeError(
                        "Target internal/loopback (localhost) diblokir secara default.",
                        hint="Gunakan flag --allow-internal hanya untuk target lokal yang Anda otorisasi.",
                    )
            elif resolve_dns:
                resolved_ips, is_internal, dns_warn = self._safe_resolve_host(
                    host,
                    allow_internal=effective_internal,
                    port=port or (443 if parsed.scheme.lower() == "https" else 80),
                    deadline=deadline,
                    cancel_event=cancel_event,
                )
                warnings.extend(dns_warn)

            t_type = TargetType.URL
            lower_path = path_part.lower()
            if lower_path.endswith(
                ("openapi.json", "openapi.yaml", "swagger.json", "swagger.yaml")
            ):
                t_type = TargetType.API_SCHEMA

            resolved = ResolvedTarget(
                raw_input=raw_target,
                normalized=normalized,
                target_type=t_type,
                host=host,
                port=port or (443 if parsed.scheme.lower() == "https" else 80),
                scheme=parsed.scheme.lower(),
                resolved_ips=resolved_ips,
                is_internal=is_internal,
                warnings=warnings,
            )
            self._enforce_allowlist(resolved)
            return resolved

        # 4. CIDR target
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError as exc:
                raise ScopeError(f"Format CIDR tidak valid: {target}") from exc
            contained_meta = _cidr_contains_metadata(net)
            if contained_meta is not None:
                raise ScopeError(
                    f"Rentang CIDR {net} memuat alamat metadata cloud ({contained_meta}) yang dilarang keras demi keamanan.",
                    hint="Kecualikan alamat layanan metadata cloud dari target CIDR.",
                )
            if net.num_addresses > 1024 and not self.scope.authorization_granted:
                raise ScopeError(
                    f"Rentang CIDR terlalu besar ({net.num_addresses} alamat) tanpa otorisasi eksplisit.",
                    hint="Batasi rentang jaringan (maks. /22 untuk IPv4) atau lampirkan file scope yang diotorisasi.",
                )
            is_internal = _is_internal_ip(net.network_address) or _is_internal_ip(
                net.broadcast_address
            )
            if is_internal and not effective_internal:
                raise ScopeError(
                    f"Rentang IP internal {net} diblokir secara default.",
                    hint="Gunakan --allow-internal jika Anda memiliki izin eksplisit pada jaringan tersebut.",
                )
            resolved = ResolvedTarget(
                raw_input=raw_target,
                normalized=str(net),
                target_type=TargetType.CIDR,
                host=str(net),
                is_internal=is_internal,
            )
            self._enforce_allowlist(resolved)
            return resolved

        # 5. Single IP address
        single_ip: IPAddress | None = None
        try:
            single_ip = ipaddress.ip_address(target)
        except ValueError:
            single_ip = None
        if single_ip is not None:
            self._check_ip_policy(single_ip, allow_internal=effective_internal)
            resolved = ResolvedTarget(
                raw_input=raw_target,
                normalized=str(single_ip),
                target_type=TargetType.IP,
                host=str(single_ip),
                resolved_ips=[str(single_ip)],
                is_internal=_is_internal_ip(single_ip),
            )
            self._enforce_allowlist(resolved)
            return resolved

        # 6. Domain name (optionally with :port)
        host = target.lower().rstrip(".")
        port = None
        if host.count(":") == 1:
            host_part, port_part = host.split(":", 1)
            if not port_part.isdigit():
                raise ScopeError(f"Port tidak valid pada target: {target}")
            port = int(port_part)
            if not (1 <= port <= 65535):
                raise ScopeError(f"Port di luar rentang 1-65535: {port}")
            host = host_part

        if not _is_valid_domain(host):
            raise ScopeError(
                f"Format target tidak dikenali: {target!r}",
                hint="Gunakan domain (example.com), URL (https://example.com), IP, CIDR, atau path lokal.",
            )

        warnings = []
        resolved_ips = []
        is_internal = False
        if host == "localhost":
            is_internal = True
            resolved_ips = ["127.0.0.1"]
            if not effective_internal:
                raise ScopeError(
                    "Target localhost diblokir secara default.",
                    hint="Tambahkan --allow-internal jika Anda mengotorisasi pengujian lokal.",
                )
        elif resolve_dns:
            resolved_ips, is_internal, dns_warn = self._safe_resolve_host(
                host,
                allow_internal=effective_internal,
                port=port or 443,
                deadline=deadline,
                cancel_event=cancel_event,
            )
            warnings.extend(dns_warn)

        normalized = f"{host}:{port}" if port else host
        resolved = ResolvedTarget(
            raw_input=raw_target,
            normalized=normalized,
            target_type=TargetType.DOMAIN,
            host=host,
            port=port,
            resolved_ips=resolved_ips,
            is_internal=is_internal,
            warnings=warnings,
        )
        self._enforce_allowlist(resolved)
        return resolved

    def _check_ip_policy(self, ip_obj: IPAddress, *, allow_internal: bool) -> None:
        if _is_metadata_ip(ip_obj):
            raise ScopeError(
                f"Akses ke alamat metadata cloud ({ip_obj}) dilarang keras demi keamanan.",
                hint="Alamat layanan metadata tidak boleh dipindai.",
            )
        if _is_internal_ip(ip_obj) and not allow_internal:
            raise ScopeError(
                f"Alamat IP internal/privat ({ip_obj}) diblokir secara default.",
                hint="Gunakan --allow-internal hanya jika Anda memiliki otorisasi eksplisit.",
            )

    def _safe_resolve_host(
        self,
        host: str,
        *,
        allow_internal: bool,
        port: int = 443,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[str], bool, list[str]]:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Validasi target dibatalkan sebelum resolusi DNS.")
        timeout = DEFAULT_DNS_TIMEOUT
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScopeError(
                    f"Batas waktu resolusi DNS habis sebelum validasi {host} (fail-closed)."
                )
            timeout = min(DEFAULT_DNS_TIMEOUT, remaining)

        infos = resolve_host_bounded(
            host,
            port,
            timeout=timeout,
            cancel_event=cancel_event,
        )
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Validasi target dibatalkan setelah resolusi DNS.")

        warnings: list[str] = []
        ips: list[str] = []
        has_internal = False
        seen: set[str] = set()
        for info in infos:
            try:
                addr_str = str(info[4][0])
                ip_obj = ipaddress.ip_address(addr_str)
            except (IndexError, TypeError, ValueError) as exc:
                raise ScopeError(
                    f"Hasil resolusi DNS tidak valid untuk {host} (fail-closed)."
                ) from exc
            if addr_str in seen:
                continue
            seen.add(addr_str)
            self._check_ip_policy(ip_obj, allow_internal=allow_internal)
            if _is_internal_ip(ip_obj):
                has_internal = True
            ips.append(addr_str)
        if not ips:
            raise ScopeError(f"Tidak ada alamat IP valid yang teresolusi untuk {host}.")
        return ips, has_internal, warnings

    def _enforce_allowlist(self, target: ResolvedTarget) -> None:
        host = (target.host or "").lower()
        for excluded in self.scope.excluded_hosts:
            ex = excluded.lower().rstrip(".")
            if host and (host == ex or host.endswith(f".{ex}")):
                raise ScopeError(
                    f"Target {target.normalized} berada dalam daftar pengecualian (excluded_hosts)."
                )

        if not self.has_explicit_allowlist():
            return

        if target.target_type in {TargetType.LOCAL_PATH, TargetType.API_SCHEMA} and not target.host:
            target_path = Path(target.normalized).resolve()
            for allowed in self.scope.allowed_paths:
                allowed_path = Path(allowed).expanduser().resolve()
                if target_path == allowed_path or allowed_path in target_path.parents:
                    return
            raise ScopeError(
                f"Path lokal {target.normalized} tidak termasuk dalam allowed_paths pada file scope."
            )

        if target.target_type == TargetType.URL and (
            target.normalized in self.scope.allowed_urls
            or any(
                _url_matches_allowed_prefix(target.normalized, u) for u in self.scope.allowed_urls
            )
        ):
            return

        if host:
            for dom in self.scope.allowed_domains:
                d = dom.lower().rstrip(".")
                if host == d or host.endswith(f".{d}"):
                    return
            for allowed_ip in self.scope.allowed_ips:
                if host == allowed_ip.strip():
                    return
            try:
                ip_obj = ipaddress.ip_address(host)
                for cidr in self.scope.allowed_cidrs:
                    if ip_obj in ipaddress.ip_network(cidr, strict=False):
                        return
            except ValueError:
                pass
            if target.target_type == TargetType.CIDR:
                t_net = ipaddress.ip_network(host, strict=False)
                for cidr in self.scope.allowed_cidrs:
                    if t_net.subnet_of(ipaddress.ip_network(cidr, strict=False)):  # type: ignore[arg-type]
                        return

        raise ScopeError(
            f"Target {target.normalized} berada di luar scope yang diotorisasi.",
            hint="Perbarui file scope secara eksplisit jika target memang diizinkan.",
        )

    def is_redirect_in_scope(
        self,
        origin: ResolvedTarget,
        redirect_url: str,
        *,
        allow_internal: bool | None = None,
        resolve_dns: bool = False,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, str]:
        """Ensure HTTP redirects never silently expand target scope or hit internal/metadata IPs."""
        if not redirect_url or any(ch in redirect_url for ch in ("\r", "\n", "\x00")):
            return False, "URL redirect mengandung karakter kontrol tidak valid."
        parsed = urlparse(redirect_url)
        if parsed.scheme.lower() not in {"http", "https"}:
            return False, f"Skema redirect tidak diizinkan: {parsed.scheme!r}"
        if parsed.username or parsed.password:
            return False, "Redirect tidak boleh mengandung kredensial URL."
        redir_host = (parsed.hostname or "").lower().rstrip(".")
        if not redir_host:
            return False, "Hostname redirect kosong."

        origin_host = (origin.host or "").lower().rstrip(".")
        # Same host always allowed (subject to IP policy check below)
        same_host = redir_host == origin_host
        in_allowlist = False
        if not same_host and self.has_explicit_allowlist():
            for dom in self.scope.allowed_domains:
                d = dom.lower().rstrip(".")
                if redir_host == d or redir_host.endswith(f".{d}"):
                    in_allowlist = True
                    break
        if not same_host and not in_allowlist:
            return False, f"Redirect lintas domain keluar scope: {origin_host} -> {redir_host}"

        for excluded in self.scope.excluded_hosts:
            ex = excluded.lower().rstrip(".")
            if redir_host == ex or redir_host.endswith(f".{ex}"):
                return False, f"Redirect mengarah ke host yang dikecualikan: {redir_host}"

        effective_internal = self.scope.allow_internal if allow_internal is None else allow_internal
        try:
            ip_obj = ipaddress.ip_address(redir_host)
            self._check_ip_policy(ip_obj, allow_internal=effective_internal)
        except ValueError:
            if redir_host == "localhost" and not effective_internal:
                return False, "Redirect menuju localhost diblokir secara default."
            if resolve_dns:
                try:
                    self._safe_resolve_host(
                        redir_host,
                        allow_internal=effective_internal,
                        deadline=deadline,
                        cancel_event=cancel_event,
                    )
                except ScopeError as exc:
                    return False, exc.message
        except ScopeError as exc:
            return False, exc.message

        return True, "OK"

    def derive_base_scope(self, target: ResolvedTarget) -> ScopeDefinition:
        """Create an implicit locked scope strictly matching the single user-specified target."""
        if self.has_explicit_allowlist():
            return self.scope.model_copy(deep=True)
        derived = self.scope.model_copy(deep=True)
        if target.target_type == TargetType.DOMAIN and target.host:
            derived.allowed_domains = [target.host]
        elif target.target_type == TargetType.URL and target.host:
            derived.allowed_urls = [target.normalized]
            derived.allowed_domains = [target.host]
        elif target.target_type == TargetType.IP and target.host:
            derived.allowed_ips = [target.host]
        elif target.target_type == TargetType.CIDR and target.host:
            derived.allowed_cidrs = [target.host]
        elif target.target_type in {TargetType.LOCAL_PATH, TargetType.API_SCHEMA}:
            derived.allowed_paths = [target.normalized]
        return derived
