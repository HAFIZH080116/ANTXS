"""Unit tests for external tool adapters (command safety, parsing fixtures, malformed output)."""

from __future__ import annotations

import json
from pathlib import Path

from antxs.adapters.code.analyzers import BanditAdapter, GitleaksAdapter
from antxs.adapters.dependencies.scanners import SyftAdapter, TrivyAdapter
from antxs.adapters.network.tls_tools import SslscanAdapter, TestsslAdapter
from antxs.adapters.recon.httpx_toolkit import HttpxToolkitAdapter
from antxs.adapters.recon.nmap import NmapAdapter
from antxs.adapters.recon.whatweb import WhatWebAdapter
from antxs.adapters.system.lynis import LynisAdapter
from antxs.adapters.web.scanners import NiktoAdapter, NucleiAdapter, ZapBaselineAdapter
from antxs.core.models import ScanProfile, Severity, VerificationStatus
from antxs.security.scope import ScopeManager


def test_nmap_command_and_xml_parsing(tmp_path: Path) -> None:
    target = ScopeManager().validate_target("example.com")
    adapter = NmapAdapter()
    cmd = adapter.build_command(
        "/usr/bin/nmap", target, profile=ScanProfile.STANDARD, output_dir=tmp_path
    )
    assert "-sT" in cmd
    assert "--" in cmd
    assert "--script" not in cmd

    xml_content = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="93.184.216.34" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="6379">
            <state state="open"/>
            <service name="redis" product="Redis"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    (tmp_path / "nmap.xml").write_text(xml_content, encoding="utf-8")
    findings = adapter.parse_output("", "", target=target, output_dir=tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "6379" in findings[0].location


def test_httpx_toolkit_avoids_python_httpx_collision() -> None:
    adapter = HttpxToolkitAdapter()
    assert adapter.metadata.binary == "httpx-toolkit"
    assert adapter.metadata.alternate_binaries == ()
    assert "no such option: -e" in adapter.metadata.forbidden_version_markers


def test_nuclei_command_excludes_intrusive_templates_and_parses_jsonl(tmp_path: Path) -> None:
    target = ScopeManager().validate_target("https://example.com/")
    adapter = NucleiAdapter()
    cmd = adapter.build_command(
        "/usr/bin/nuclei", target, profile=ScanProfile.STANDARD, output_dir=tmp_path
    )
    assert "-etags" in cmd
    etags = cmd[cmd.index("-etags") + 1]
    assert "dos" in etags and "exploit" in etags and "brute-force" in etags

    line = json.dumps(
        {
            "template-id": "http-missing-hsts",
            "matched-at": "https://example.com/",
            "info": {
                "name": "Missing HSTS",
                "severity": "medium",
                "classification": {"cwe-id": ["CWE-319"]},
            },
        }
    )
    findings = adapter.parse_output(line + "\nnot-json\n", "", target=target, output_dir=tmp_path)
    assert len(findings) == 1
    assert findings[0].cwe_ids == ["CWE-319"]


def test_other_adapter_parsers_handle_fixtures_and_bad_input(tmp_path: Path) -> None:
    target_url = ScopeManager().validate_target("https://example.com/")
    target_dir = ScopeManager().validate_target(str(tmp_path))

    # WhatWeb
    (tmp_path / "whatweb.json").write_text(
        json.dumps(
            [{"target": "https://example.com/", "plugins": {"Nginx": {"version": ["1.24"]}}}]
        ),
        encoding="utf-8",
    )
    assert len(WhatWebAdapter().parse_output("", "", target=target_url, output_dir=tmp_path)) == 1

    # Nikto
    (tmp_path / "nikto.json").write_text(
        json.dumps({"vulnerabilities": [{"id": "1", "msg": "Server leaks inodes", "url": "/"}]}),
        encoding="utf-8",
    )
    assert len(NiktoAdapter().parse_output("", "", target=target_url, output_dir=tmp_path)) == 1

    # OWASP ZAP
    (tmp_path / "zap.json").write_text(
        json.dumps(
            {
                "site": [
                    {
                        "alerts": [
                            {
                                "name": "X-Frame-Options Missing",
                                "riskcode": "2",
                                "cweid": "1021",
                                "instances": [{"uri": "https://example.com/"}],
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert (
        len(ZapBaselineAdapter().parse_output("", "", target=target_url, output_dir=tmp_path)) == 1
    )

    # SSLScan
    ssl_xml = '<?xml version="1.0"?><document><ssltest><protocol type="tls" version="1.1" enabled="1"/></ssltest></document>'
    assert (
        len(SslscanAdapter().parse_output(ssl_xml, "", target=target_url, output_dir=tmp_path)) == 1
    )

    # testssl.sh
    (tmp_path / "testssl.json").write_text(
        json.dumps([{"id": "TLS1_1", "severity": "HIGH", "finding": "offered", "cwe": "CWE-326"}]),
        encoding="utf-8",
    )
    assert len(TestsslAdapter().parse_output("", "", target=target_url, output_dir=tmp_path)) == 1

    # Trivy
    (tmp_path / "trivy.json").write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "requirements.txt",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-0001",
                                "PkgName": "demo",
                                "InstalledVersion": "1.0",
                                "FixedVersion": "1.1",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert len(TrivyAdapter().parse_output("", "", target=target_dir, output_dir=tmp_path)) == 1

    # Bandit
    bandit_json = json.dumps(
        {
            "results": [
                {
                    "test_id": "B101",
                    "issue_text": "Use of assert",
                    "issue_severity": "LOW",
                    "filename": "a.py",
                    "line_number": 2,
                }
            ]
        }
    )
    assert (
        len(BanditAdapter().parse_output(bandit_json, "", target=target_dir, output_dir=tmp_path))
        == 1
    )

    # Syft
    syft_json = json.dumps({"artifacts": [{"name": "pydantic", "version": "2.0"}]})
    assert (
        len(SyftAdapter().parse_output(syft_json, "", target=target_dir, output_dir=tmp_path)) == 1
    )

    # Gitleaks (ensure --redact flag is ALWAYS present!)
    gl_cmd = GitleaksAdapter().build_command(
        "/usr/bin/gitleaks", target_dir, profile=ScanProfile.QUICK, output_dir=tmp_path
    )
    assert "--redact" in gl_cmd
    (tmp_path / "gitleaks.json").write_text(
        json.dumps(
            [
                {
                    "RuleID": "generic-api-key",
                    "File": "app.py",
                    "StartLine": 5,
                    "Secret": "MUST_NOT_APPEAR",
                }
            ]
        ),
        encoding="utf-8",
    )
    gl_findings = GitleaksAdapter().parse_output("", "", target=target_dir, output_dir=tmp_path)
    assert len(gl_findings) == 1
    assert "MUST_NOT_APPEAR" not in gl_findings[0].evidence

    # Lynis
    (tmp_path / "lynis-report.dat").write_text(
        "warning[]=SSH-7408|Weak cipher\nsuggestion[]=AUTH-9286|Pass policy\n", encoding="utf-8"
    )
    assert len(LynisAdapter().parse_output("", "", target=target_dir, output_dir=tmp_path)) == 2

    # Malformed output never crashes
    assert BanditAdapter().parse_output("{broken", "", target=target_dir, output_dir=tmp_path) == []
    assert SyftAdapter().parse_output("not-json", "", target=target_dir, output_dir=tmp_path) == []


def test_sslscan_protocol_matrix_cipher_and_metadata(tmp_path: Path) -> None:
    target = ScopeManager().validate_target("https://example.com:8443/")
    adapter = SslscanAdapter()

    xml = """<?xml version="1.0"?>
    <document>
      <ssltest>
        <protocol type="tls" version="1.0" enabled="1"/>
        <protocol type="tls" version="1.1" enabled="1"/>
        <protocol type="tls" version="1.2" enabled="1"/>
        <protocol type="tls" version="1.3" enabled="1"/>
        <cipher status="accepted" strength="weak" bits="128" cipher="EXP-RC4-MD5"/>
      </ssltest>
    </document>"""
    findings = adapter.parse_output(xml, "", target=target, output_dir=tmp_path)
    proto_findings = [f for f in findings if f.detection_method == "sslscan_xml_protocol"]
    cipher_findings = [f for f in findings if f.detection_method == "sslscan_xml_cipher"]

    assert [f.raw_metadata["protocol_version"] for f in proto_findings] == ["1.0", "1.1"]
    for f in proto_findings:
        assert f.category == "tls"
        assert f.detection_method == "sslscan_xml_protocol"
        assert f.verification_status == VerificationStatus.SUSPECTED
        assert f.severity == Severity.HIGH
        assert f.raw_metadata["scanner"] == "sslscan"
        assert f.raw_metadata["protocol_type"] == "TLS"
        assert f.raw_metadata["enabled"] is True
        assert f.raw_metadata["port"] == 8443
        assert "enabled=1" in f.evidence
        assert "<?xml" not in str(f.raw_metadata)
        assert "<ssltest>" not in str(f.raw_metadata)

    # TLS 1.2 and TLS 1.3 enabled must NOT generate deprecated-protocol findings
    titles = " | ".join(f.title for f in proto_findings)
    assert "TLS 1.2" not in titles
    assert "TLS 1.3" not in titles

    # Disabled TLS 1.0 and TLS 1.1 must NOT generate findings
    disabled_xml = """<?xml version="1.0"?>
    <document><ssltest>
      <protocol type="tls" version="1.0" enabled="0"/>
      <protocol type="tls" version="1.1" enabled="0"/>
    </ssltest></document>"""
    assert adapter.parse_output(disabled_xml, "", target=target, output_dir=tmp_path) == []

    # Weak cipher keeps tls category, metadata, severity, and SUSPECTED status
    assert len(cipher_findings) == 1
    cf = cipher_findings[0]
    assert cf.category == "tls"
    assert cf.severity == Severity.MEDIUM
    assert cf.verification_status == VerificationStatus.SUSPECTED
    assert cf.raw_metadata["cipher"] == "EXP-RC4-MD5"
    assert cf.raw_metadata["strength"] == "weak"
    assert cf.raw_metadata["bits"] == 128
    assert cf.raw_metadata["port"] == 8443


def test_testssl_interprets_id_finding_ignores_warn_fatal_and_keeps_metadata(
    tmp_path: Path,
) -> None:
    target = ScopeManager().validate_target("https://example.com:9443/")
    adapter = TestsslAdapter()

    entries = [
        {"id": "TLS1_1", "severity": "HIGH", "finding": "offered (deprecated)", "cwe": "CWE-326"},
        {"id": "TLS1_1", "severity": "HIGH", "finding": "not offered", "cwe": "CWE-326"},
        {"id": "scanProblem", "severity": "WARN", "finding": "Timeout connecting"},
        {"id": "fatalError", "severity": "FATAL", "finding": "No TLS response"},
        {"id": "TLS1_2", "severity": "OK", "finding": "offered"},
    ]
    (tmp_path / "testssl.json").write_text(json.dumps(entries), encoding="utf-8")
    findings = adapter.parse_output("", "", target=target, output_dir=tmp_path)

    assert len(findings) == 1
    f = findings[0]
    assert f.category == "tls"
    assert f.detection_method == "testssl_json_check"
    assert f.verification_status == VerificationStatus.SUSPECTED
    assert f.severity == Severity.HIGH
    assert f.cwe_ids == ["CWE-326"]
    assert f.raw_metadata == {
        "id": "TLS1_1",
        "severity": "HIGH",
        "finding": "offered (deprecated)",
        "port": 9443,
    }
