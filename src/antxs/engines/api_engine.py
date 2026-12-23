"""Built-in ANTXS API security configuration engine (OpenAPI/Swagger, JWT, GraphQL config)."""

from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path
from typing import Any

import yaml

from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    Severity,
    ToolExecutionResult,
)
from antxs.findings.normalizer import create_finding
from antxs.security.privacy import is_sensitive_path

TOOL_NAME = "antxs-api-engine"
# Cap OpenAPI/Swagger input size before read_text() to prevent excessive memory use on huge files.
MAX_SCHEMA_BYTES = 5 * 1024 * 1024  # 5 MiB

_SENSITIVE_QUERY_NAMES = {
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
}

_MUTATING_METHODS = {"post", "put", "patch", "delete"}
_ADMIN_PATH_HINTS = (
    "/admin",
    "/internal",
    "/debug",
    "/actuator",
    "/metrics",
    "/swagger",
    "/graphql",
)
_SENSITIVE_RESPONSE_FIELDS = frozenset(
    {
        "password",
        "password_hash",
        "hashed_password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "ssn",
        "access_token",
        "refresh_token",
        "cvv",
        "credit_card",
    }
)


def _resolve_local_schema_ref(schema: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    """Resolve a simple local #/components/schemas/<name> reference safely (no remote refs)."""
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        name = ref.split("/", 3)[-1]
        schemas = components.get("schemas")
        if isinstance(schemas, dict):
            resolved = schemas.get(name)
            if isinstance(resolved, dict):
                return resolved
    return schema


def prepare_graphql_assessment(schema_hint: str) -> dict[str, Any]:
    """Clean GraphQL protocol hook documenting readiness without fake active introspection."""
    return {
        "protocol": "graphql",
        "target": schema_hint,
        "status": "architecture_ready",
        "active_introspection_executed": False,
        "note": (
            "Antarmuka ekstensi GraphQL siap digunakan. Pengujian runtime (introspection, depth/cost limit, "
            "dan otorisasi resolver) memerlukan target staging berizin serta file skema SDL lokal."
        ),
    }


def inspect_jwt_configuration(
    token: str, *, asset: str = "jwt", location: str = "token"
) -> list[Finding]:
    """Safely inspect JWT header & payload metadata WITHOUT verifying signature or server authorization."""
    findings: list[Finding] = []
    jwt_note = (
        " Catatan: Decoding JWT hanya memeriksa metadata struktur header/payload "
        "dan TIDAK memverifikasi tanda tangan kriptografi atau perilaku otorisasi server."
    )
    parts = token.strip().split(".")
    if len(parts) < 2:
        return findings

    def _b64json(segment: str) -> dict[str, Any] | None:
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    header = _b64json(parts[0])
    payload = _b64json(parts[1])
    if not header:
        return findings

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or not alg:
        findings.append(
            create_finding(
                title="JWT Uses Insecure 'none' Algorithm",
                affected_asset=asset,
                location=location,
                discovery_tool=TOOL_NAME,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                evidence=f"JWT header alg={alg!r} (token value redacted).",
                description="Header JWT menggunakan algoritma 'none' tanpa verifikasi tanda tangan."
                + jwt_note,
                impact="Memungkinkan pemalsuan klaim identitas tanpa kunci penandatangan.",
                remediation="Tolak alg='none' di server dan terapkan allowlist algoritma eksplisit (mis. RS256/EdDSA).",
                cwe_ids=["CWE-347", "CWE-345"],
            )
        )
    elif alg.upper().startswith("HS"):
        findings.append(
            create_finding(
                title=f"JWT Uses Symmetric Algorithm ({alg})",
                affected_asset=asset,
                location=location,
                discovery_tool=TOOL_NAME,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence=f"JWT header alg={alg}",
                description=f"JWT memakai penandatanganan simetris ({alg}).",
                impact="Jika secret key lemah atau bocor, siapa pun dapat memalsukan token.",
                remediation="Pastikan secret acak minimal 256-bit atau pertimbangkan algoritma asimetris (RS256/ES256/EdDSA).",
                cwe_ids=["CWE-326"],
            )
        )

    if payload is not None:
        missing_claims = [c for c in ("exp", "iss", "aud") if c not in payload]
        if missing_claims:
            findings.append(
                create_finding(
                    title=f"JWT Missing Recommended Claims ({', '.join(missing_claims)})",
                    affected_asset=asset,
                    location=location,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM if "exp" in missing_claims else Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence=f"Klaim tidak ditemukan: {', '.join(missing_claims)} (nilai klaim tidak ditampilkan).",
                    description="Payload JWT tidak menyertakan klaim standar keamanan masa berlaku/penerbit/audiens."
                    + jwt_note,
                    impact="Token tanpa `exp` berlaku selamanya; tanpa `iss`/`aud` rentan disalahgunakan lintas layanan.",
                    remediation="Tambahkan serta validasi klaim `exp`, `iss`, dan `aud` pada setiap permintaan.",
                    cwe_ids=["CWE-345", "CWE-613"] if "exp" in missing_claims else ["CWE-345"],
                )
            )
    return findings


def _analyze_openapi_impl(
    doc: dict[str, Any],
    *,
    source_label: str,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], bool]:
    """Validate an OpenAPI 3.x / Swagger 2.0 specification with deadline/cancel support."""
    findings: list[Finding] = []
    truncated = False

    def _stopped() -> bool:
        nonlocal truncated
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Analisis skema API dibatalkan oleh pengguna.")
        if deadline is not None and time.monotonic() >= deadline:
            truncated = True
            return True
        return False

    if _stopped():
        return findings, True

    is_oas3 = "openapi" in doc
    is_swagger2 = "swagger" in doc
    if not is_oas3 and not is_swagger2:
        return (
            [
                create_finding(
                    title="Unrecognized API Schema Format",
                    affected_asset=source_label,
                    location=source_label,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    evidence="Key 'openapi' maupun 'swagger' tidak ditemukan.",
                    description="File JSON/YAML tidak mengikuti struktur OpenAPI 3.x atau Swagger 2.0.",
                    impact="Pemeriksaan kebijakan API otomatis terbatas.",
                    remediation="Gunakan spesifikasi OpenAPI 3.0/3.1 resmi untuk audit keamanan API.",
                )
            ],
            False,
        )

    # 1. Check server URLs using plaintext HTTP
    servers = doc.get("servers") or []
    if is_oas3 and isinstance(servers, list):
        for srv in servers:
            if isinstance(srv, dict):
                srv_url = str(srv.get("url", ""))
                if (
                    srv_url.lower().startswith("http://")
                    and "localhost" not in srv_url
                    and "127.0.0.1" not in srv_url
                ):
                    findings.append(
                        create_finding(
                            title="OpenAPI Server Uses Unencrypted HTTP",
                            affected_asset=source_label,
                            location=srv_url,
                            discovery_tool=TOOL_NAME,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            evidence=f"servers[].url: {srv_url}",
                            description="Spesifikasi API mendefinisikan server non-lokal dengan HTTP polos.",
                            impact="Lalu lintas API dan token autentikasi berisiko disadap.",
                            remediation="Ubah endpoint produksi/staging menjadi `https://`.",
                            cwe_ids=["CWE-319"],
                        )
                    )
    if is_swagger2:
        schemes = doc.get("schemes") or []
        if isinstance(schemes, list) and "http" in [str(s).lower() for s in schemes]:
            findings.append(
                create_finding(
                    title="Swagger Schema Allows Plaintext HTTP Scheme",
                    affected_asset=source_label,
                    location=source_label,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence=f"schemes: {schemes}",
                    description="Skema Swagger mengizinkan protokol `http`.",
                    impact="Klien berisiko berkomunikasi tanpa enkripsi TLS.",
                    remediation="Tetapkan `schemes: [https]` saja.",
                    cwe_ids=["CWE-319"],
                )
            )

    # 2. Check global security schemes & definitions
    raw_components = doc.get("components")
    components: dict[str, Any] = raw_components if isinstance(raw_components, dict) else {}
    sec_schemes = components.get("securitySchemes") if is_oas3 else doc.get("securityDefinitions")
    global_security = doc.get("security")
    if not sec_schemes:
        findings.append(
            create_finding(
                title="API Schema Defines No Authentication Schemes",
                affected_asset=source_label,
                location=source_label,
                discovery_tool=TOOL_NAME,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                evidence="components.securitySchemes / securityDefinitions kosong.",
                description="Spesifikasi API tidak mendefinisikan skema autentikasi apa pun.",
                impact="Risiko endpoint sensitif terekspos tanpa autentikasi yang jelas.",
                remediation="Definisikan securitySchemes (OAuth2/OIDC/Bearer JWT/API Key) dan terapkan di setiap operasi.",
                cwe_ids=["CWE-287", "CWE-862"],
            )
        )
    elif isinstance(sec_schemes, dict):
        for scheme_name, scheme_def in sec_schemes.items():
            if not isinstance(scheme_def, dict):
                continue
            if scheme_def.get("type") == "apiKey" and scheme_def.get("in") == "query":
                findings.append(
                    create_finding(
                        title=f"API Key Passed in Query String ({scheme_name})",
                        affected_asset=source_label,
                        location=f"securitySchemes.{scheme_name}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        evidence=f"type=apiKey, in=query, name={scheme_def.get('name')}",
                        description="API key dikirim melalui parameter URL query string.",
                        impact="Kunci berisiko tercatat di access log, history browser, dan header Referer.",
                        remediation="Pindahkan API key ke HTTP header (mis. `Authorization` atau header khusus).",
                        cwe_ids=["CWE-532", "CWE-200"],
                    )
                )
            if (
                scheme_def.get("type") == "http"
                and str(scheme_def.get("scheme", "")).lower() == "basic"
            ):
                findings.append(
                    create_finding(
                        title=f"API Uses HTTP Basic Authentication ({scheme_name})",
                        affected_asset=source_label,
                        location=f"securitySchemes.{scheme_name}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        evidence=f"type=http, scheme=basic ({scheme_name})",
                        description="API menggunakan skema autentikasi HTTP Basic.",
                        impact="Kredensial dikirim di setiap permintaan tanpa masa berlaku atau rotasi bawaan.",
                        remediation="Pertimbangkan OAuth2/OIDC atau token berjangka pendek di atas TLS.",
                        cwe_ids=["CWE-287"],
                    )
                )

    # 3. Inspect individual paths and operations
    paths = doc.get("paths") or {}
    if isinstance(paths, dict):
        for route, path_item in paths.items():
            if _stopped():
                break
            if not isinstance(path_item, dict):
                continue
            low_route = str(route).lower()
            route_auth_states: dict[str, bool] = {}

            if any(hint in low_route for hint in _ADMIN_PATH_HINTS):
                findings.append(
                    create_finding(
                        title=f"Exposed Administrative/Internal API Route ({route})",
                        category="api",
                        context="admin_route",
                        detection_method="openapi_schema",
                        affected_asset=source_label,
                        location=str(route),
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        evidence=f"Route '{route}' tercantum dalam skema API publik/dokumentasi.",
                        description="Endpoint administratif, internal, atau debug tampak diekspos pada spesifikasi API.",
                        impact="Memperluas permukaan serangan bila kontrol akses tingkat fungsi (BFLA) lemah.",
                        remediation="Batasi endpoint internal di belakang VPN/gateway privat dan terapkan RBAC ketat.",
                        cwe_ids=["CWE-200", "CWE-862"],
                    )
                )

            for method, op in path_item.items():
                if _stopped():
                    break
                if method.lower() not in {
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                    "options",
                    "head",
                }:
                    continue
                if not isinstance(op, dict):
                    continue
                op_sec = op.get("security")
                effective_sec = op_sec if op_sec is not None else global_security
                has_auth = bool(effective_sec)
                route_auth_states[method.upper()] = has_auth

                if method.lower() in _MUTATING_METHODS and (
                    effective_sec is None or effective_sec == []
                ):
                    findings.append(
                        create_finding(
                            title=f"Unauthenticated Mutating Endpoint ({method.upper()} {route})",
                            category="api",
                            context="missing_auth",
                            detection_method="openapi_schema",
                            affected_asset=source_label,
                            location=f"{method.upper()} {route}",
                            discovery_tool=TOOL_NAME,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            evidence=f"Operasi {method.upper()} {route} tidak memiliki requirement 'security'.",
                            description="Endpoint yang memodifikasi data tidak mewajibkan autentikasi pada skema API.",
                            impact="Berpotensi memungkinkan modifikasi atau penghapusan data tanpa otorisasi.",
                            remediation="Terapkan autentikasi dan pemeriksaan otorisasi (BOLA/BFLA) pada endpoint ini.",
                            cwe_ids=["CWE-862", "CWE-287"],
                        )
                    )

                # Excessive response data exposure check (OWASP API3:2023)
                responses = op.get("responses")
                if isinstance(responses, dict):
                    for code in ("200", "201"):
                        resp_def = responses.get(code)
                        if not isinstance(resp_def, dict):
                            continue
                        content = resp_def.get("content")
                        json_ct = (
                            content.get("application/json") if isinstance(content, dict) else None
                        )
                        resp_schema = (
                            json_ct.get("schema")
                            if isinstance(json_ct, dict)
                            else resp_def.get("schema")
                        )
                        if isinstance(resp_schema, dict):
                            resolved = _resolve_local_schema_ref(resp_schema, components)
                            props = resolved.get("properties")
                            if isinstance(props, dict):
                                leaked = sorted(
                                    k for k in props if str(k).lower() in _SENSITIVE_RESPONSE_FIELDS
                                )
                                if leaked:
                                    findings.append(
                                        create_finding(
                                            title=(
                                                f"Potentially Excessive Response Schema "
                                                f"({method.upper()} {route})"
                                            ),
                                            category="api",
                                            context="excessive_response_schema",
                                            detection_method="openapi_schema",
                                            affected_asset=source_label,
                                            location=f"{method.upper()} {route} (HTTP {code})",
                                            discovery_tool=TOOL_NAME,
                                            severity=Severity.HIGH,
                                            confidence=Confidence.HIGH,
                                            evidence=(
                                                f"Properti respons sensitif tercantum pada skema: "
                                                f"{', '.join(leaked)}"
                                            ),
                                            description=(
                                                "Skema respons mendefinisikan field sensitif (mis. password/secret/token/SSN) "
                                                "yang seharusnya tidak dikembalikan ke klien API."
                                            ),
                                            impact="Risiko kebocoran data sensitif (OWASP API3:2023).",
                                            remediation="Gunakan DTO/response schema terpisah yang mengecualikan field sensitif.",
                                            cwe_ids=["CWE-200", "CWE-213"],
                                        )
                                    )

                # JSON Schema requestBody mass-assignment / additionalProperties check
                req_body = op.get("requestBody")
                if method.lower() in _MUTATING_METHODS and isinstance(req_body, dict):
                    rb_content = req_body.get("content")
                    rb_json = (
                        rb_content.get("application/json") if isinstance(rb_content, dict) else None
                    )
                    rb_schema = rb_json.get("schema") if isinstance(rb_json, dict) else None
                    if isinstance(rb_schema, dict):
                        resolved_rb = _resolve_local_schema_ref(rb_schema, components)
                        if (
                            resolved_rb.get("type") == "object"
                            and "additionalProperties" not in resolved_rb
                        ):
                            findings.append(
                                create_finding(
                                    title=(
                                        f"Request Schema Allows Unbounded Properties "
                                        f"({method.upper()} {route})"
                                    ),
                                    category="api",
                                    context="json_schema_validation",
                                    detection_method="openapi_schema",
                                    affected_asset=source_label,
                                    location=f"{method.upper()} {route}",
                                    discovery_tool=TOOL_NAME,
                                    severity=Severity.LOW,
                                    confidence=Confidence.HIGH,
                                    evidence="additionalProperties tidak disetel ke false pada objek requestBody.",
                                    description=(
                                        "Skema JSON input tidak menolak properti tak dikenal secara eksplisit."
                                    ),
                                    impact="Jika backend mengikat body langsung ke model, berisiko mass assignment.",
                                    remediation="Tetapkan `additionalProperties: false` dan gunakan allowlist field input.",
                                    cwe_ids=["CWE-915", "CWE-20"],
                                )
                            )

                params = list(path_item.get("parameters") or []) + list(op.get("parameters") or [])
                for param in params:
                    if not isinstance(param, dict):
                        continue
                    p_name = str(param.get("name", "")).lower()
                    p_in = str(param.get("in", "")).lower()
                    if p_in == "query" and p_name in _SENSITIVE_QUERY_NAMES:
                        findings.append(
                            create_finding(
                                title=f"Sensitive Parameter in Query String ({param.get('name')})",
                                category="api",
                                context="sensitive_query_param",
                                detection_method="openapi_schema",
                                affected_asset=source_label,
                                location=f"{method.upper()} {route}?{param.get('name')}",
                                discovery_tool=TOOL_NAME,
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                evidence=f"Parameter sensitif '{param.get('name')}' dikirim via query string.",
                                description="Data sensitif pada URL query string rentan terekam di log proxy/server.",
                                impact="Risiko kebocoran kredensial, token, atau data pribadi.",
                                remediation="Kirim data sensitif melalui request body JSON terenkripsi atau HTTP header.",
                                cwe_ids=["CWE-532", "CWE-200"],
                            )
                        )

                if op.get("deprecated") is True:
                    findings.append(
                        create_finding(
                            title=f"Deprecated API Endpoint Present ({method.upper()} {route})",
                            category="api",
                            context="deprecated_endpoint",
                            detection_method="openapi_schema",
                            affected_asset=source_label,
                            location=f"{method.upper()} {route}",
                            discovery_tool=TOOL_NAME,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.HIGH,
                            evidence=f"deprecated: true pada {method.upper()} {route}",
                            description="Endpoint lama berstatus deprecated masih tercantum dalam spesifikasi.",
                            impact="Berisiko menjadi shadow/zombie API yang kurang dipelihara (OWASP API9:2023).",
                            remediation="Tetapkan jadwal penghentian dan pastikan endpoint lama tidak terekspos.",
                            cwe_ids=["CWE-1104"],
                        )
                    )

            # Inconsistent authentication across sibling methods on the same path
            if len(route_auth_states) >= 2 and len(set(route_auth_states.values())) > 1:
                authed = [m for m, ok in route_auth_states.items() if ok]
                unauthed = [m for m, ok in route_auth_states.items() if not ok]
                findings.append(
                    create_finding(
                        title=f"Inconsistent Authentication Requirements on Route ({route})",
                        category="api",
                        context="inconsistent_auth",
                        detection_method="openapi_schema",
                        affected_asset=source_label,
                        location=str(route),
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        evidence=(
                            f"Dengan security: {', '.join(authed)} | "
                            f"Tanpa security: {', '.join(unauthed)}"
                        ),
                        description=(
                            "Beberapa metode HTTP pada path yang sama memiliki kebijakan autentikasi berbeda."
                        ),
                        impact="Berpotensi menimbulkan celah akses tak sengaja pada metode tanpa autentikasi.",
                        remediation="Tinjau dan selaraskan persyaratan autentikasi/otorisasi di seluruh metode path.",
                        cwe_ids=["CWE-862"],
                    )
                )

            if truncated:
                break

    return findings, truncated


def analyze_openapi_document(
    doc: dict[str, Any],
    *,
    source_label: str,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> list[Finding]:
    """Validate an OpenAPI 3.x / Swagger 2.0 specification for common security misconfigurations."""
    findings, _truncated = _analyze_openapi_impl(
        doc,
        source_label=source_label,
        cancel_event=cancel_event,
        deadline=deadline,
    )
    return findings


def run_api_schema_scan(
    target: ResolvedTarget,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> ToolExecutionResult:
    """Inspect a local OpenAPI/Swagger file cleanly without external network calls."""
    start = time.monotonic()
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Analisis skema API dibatalkan sebelum file dibaca.")
    if deadline is not None and time.monotonic() >= deadline:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            duration_seconds=round(time.monotonic() - start, 3),
            warnings=["Batas waktu analisis skema API tercapai sebelum file dibaca."],
            metadata={"truncated_by_deadline": True},
        )

    path = Path(target.normalized)
    if not path.is_file():
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"File skema API tidak ditemukan: {path}",
        )
    if is_sensitive_path(path):
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            error_message="Akses ke file sensitif ditolak oleh kebijakan privasi ANTXS.",
        )

    try:
        file_size = path.stat().st_size
        if file_size > MAX_SCHEMA_BYTES:
            return ToolExecutionResult(
                tool_name=TOOL_NAME,
                tool_version="builtin-1.0",
                success=False,
                duration_seconds=round(time.monotonic() - start, 3),
                error_message=(
                    f"Ukuran file skema API ({file_size} byte) melebihi batas maksimum "
                    f"({MAX_SCHEMA_BYTES} byte / 5 MiB)."
                ),
            )
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Analisis skema API dibatalkan sebelum file dibaca.")
        if deadline is not None and time.monotonic() >= deadline:
            return ToolExecutionResult(
                tool_name=TOOL_NAME,
                tool_version="builtin-1.0",
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                warnings=["Batas waktu analisis skema API tercapai sebelum file dibaca."],
                metadata={"schema_file": str(path), "truncated_by_deadline": True},
            )
        raw = path.read_text(encoding="utf-8")
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Analisis skema API dibatalkan sebelum parsing.")
        if deadline is not None and time.monotonic() >= deadline:
            return ToolExecutionResult(
                tool_name=TOOL_NAME,
                tool_version="builtin-1.0",
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                warnings=["Batas waktu analisis skema API tercapai sebelum parsing."],
                metadata={"schema_file": str(path), "truncated_by_deadline": True},
            )
        doc = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
        if not isinstance(doc, dict):
            raise ValueError("Root dokumen harus berupa objek JSON/YAML.")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"Gagal mem-parse skema API {path.name}: {exc}",
        )

    findings, truncated = _analyze_openapi_impl(
        doc,
        source_label=path.name,
        cancel_event=cancel_event,
        deadline=deadline,
    )
    warnings: list[str] = []
    if truncated:
        warnings.append(
            "Batas waktu analisis skema API tercapai; sebagian route/operation tidak dianalisis (hasil belum lengkap)."
        )
    return ToolExecutionResult(
        tool_name=TOOL_NAME,
        tool_version="builtin-1.0",
        success=True,
        duration_seconds=round(time.monotonic() - start, 3),
        findings=findings,
        warnings=warnings,
        metadata={
            "schema_file": str(path),
            "paths_count": len(doc.get("paths") or {}),
            "truncated_by_deadline": truncated,
        },
    )
