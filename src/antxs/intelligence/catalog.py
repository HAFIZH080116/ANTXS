"""Versioned offline catalog for OWASP Top 10:2025, ASVS 5.0.0, and API Security Top 10:2023."""

from __future__ import annotations

INTELLIGENCE_VERSION = "2026.1-offline"
INTELLIGENCE_SOURCES: dict[str, str] = {
    "owasp_top10": "OWASP Top 10:2025 (https://owasp.org/Top10/2025/)",
    "owasp_asvs": "OWASP ASVS 5.0.0 (https://owasp.org/www-project-asvs/)",
    "owasp_api": "OWASP API Security Top 10:2023 (https://owasp.org/API-Security/)",
    "cwe": "MITRE Common Weakness Enumeration (https://cwe.mitre.org/)",
    "cis": "CIS Benchmarks (https://www.cisecurity.org/cis-benchmarks)",
}

OWASP_TOP10_2025: dict[str, str] = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}

OWASP_ASVS_5_CHAPTERS: dict[str, str] = {
    "V1": "Encoding and Sanitization",
    "V2": "Validation and Business Logic",
    "V3": "Web Frontend Security",
    "V4": "API and Web Service",
    "V5": "File Handling",
    "V6": "Authentication",
    "V7": "Session Management",
    "V8": "Authorization",
    "V9": "Self-contained Tokens",
    "V10": "OAuth and OIDC",
    "V11": "Cryptography",
    "V12": "Secure Communication",
    "V13": "Configuration",
    "V14": "Data Protection",
    "V15": "Secure Coding and Architecture",
    "V16": "Security Logging and Error Handling",
    "V17": "WebRTC",
}

OWASP_API_2023: dict[str, str] = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

# Conservative CWE -> OWASP mappings (only verified standard relationships)
CWE_TO_STANDARDS: dict[str, dict[str, list[str]]] = {
    "CWE-79": {"top10": ["A05:2025"], "asvs": ["V1", "V3"], "api": ["API8:2023"]},
    "CWE-89": {"top10": ["A05:2025"], "asvs": ["V1", "V2"], "api": ["API8:2023"]},
    "CWE-78": {"top10": ["A05:2025"], "asvs": ["V1", "V15"], "api": ["API8:2023"]},
    "CWE-94": {"top10": ["A05:2025"], "asvs": ["V1", "V15"], "api": ["API8:2023"]},
    "CWE-200": {
        "top10": ["A01:2025", "A02:2025"],
        "asvs": ["V13", "V14"],
        "api": ["API3:2023", "API8:2023"],
    },
    "CWE-209": {"top10": ["A10:2025"], "asvs": ["V16"], "api": ["API8:2023"]},
    "CWE-287": {"top10": ["A07:2025"], "asvs": ["V6"], "api": ["API2:2023"]},
    "CWE-295": {"top10": ["A04:2025"], "asvs": ["V12"], "api": ["API8:2023"]},
    "CWE-319": {"top10": ["A04:2025"], "asvs": ["V12"], "api": ["API8:2023"]},
    "CWE-326": {"top10": ["A04:2025"], "asvs": ["V11", "V12"], "api": ["API8:2023"]},
    "CWE-327": {"top10": ["A04:2025"], "asvs": ["V11", "V12"], "api": ["API8:2023"]},
    "CWE-345": {"top10": ["A08:2025"], "asvs": ["V9"], "api": ["API2:2023"]},
    "CWE-347": {"top10": ["A08:2025"], "asvs": ["V9"], "api": ["API2:2023"]},
    "CWE-352": {"top10": ["A01:2025"], "asvs": ["V3", "V7"], "api": ["API8:2023"]},
    "CWE-384": {"top10": ["A07:2025"], "asvs": ["V7"], "api": ["API2:2023"]},
    "CWE-494": {"top10": ["A08:2025"], "asvs": ["V15"], "api": ["API10:2023"]},
    "CWE-521": {"top10": ["A07:2025"], "asvs": ["V6"], "api": ["API2:2023"]},
    "CWE-524": {"top10": ["A02:2025"], "asvs": ["V14"], "api": ["API8:2023"]},
    "CWE-532": {"top10": ["A09:2025"], "asvs": ["V16"], "api": ["API8:2023"]},
    "CWE-614": {
        "top10": ["A02:2025", "A04:2025"],
        "asvs": ["V3", "V7", "V12"],
        "api": ["API8:2023"],
    },
    "CWE-693": {"top10": ["A02:2025"], "asvs": ["V3", "V13"], "api": ["API8:2023"]},
    "CWE-770": {"top10": ["A06:2025"], "asvs": ["V4"], "api": ["API4:2023"]},
    "CWE-798": {"top10": ["A07:2025", "A04:2025"], "asvs": ["V6", "V14"], "api": ["API2:2023"]},
    "CWE-862": {"top10": ["A01:2025"], "asvs": ["V8"], "api": ["API1:2023", "API5:2023"]},
    "CWE-918": {"top10": ["A01:2025"], "asvs": ["V1", "V4"], "api": ["API7:2023"]},
    "CWE-942": {"top10": ["A02:2025", "A01:2025"], "asvs": ["V3", "V4"], "api": ["API8:2023"]},
    "CWE-1004": {"top10": ["A02:2025"], "asvs": ["V3", "V7"], "api": ["API8:2023"]},
    "CWE-1021": {"top10": ["A02:2025"], "asvs": ["V3"], "api": ["API8:2023"]},
    "CWE-1035": {"top10": ["A03:2025"], "asvs": ["V15"], "api": ["API9:2023"]},
    "CWE-1104": {"top10": ["A03:2025"], "asvs": ["V15"], "api": ["API9:2023"]},
    "CWE-1275": {"top10": ["A02:2025"], "asvs": ["V3", "V7"], "api": ["API8:2023"]},
    "CWE-1395": {"top10": ["A03:2025"], "asvs": ["V15"], "api": ["API9:2023"]},
}
