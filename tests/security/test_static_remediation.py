"""Regression tests for static analysis remediation (defusedxml, Optional typing, chaining)."""

from __future__ import annotations

from pathlib import Path

import pytest

from antxs.adapters.network.tls_tools import SslscanAdapter
from antxs.adapters.recon.nmap import NmapAdapter
from antxs.core.exceptions import ScopeError
from antxs.core.models import TargetType
from antxs.engines.api_engine import analyze_openapi_document
from antxs.security.scope import ScopeManager

_XXE_XML = """<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ELEMENT foo ANY >
  <!ENTITY xxe SYSTEM "file:///etc/passwd" >
]>
<nmaprun><host><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>
"""

_BILLION_LAUGHS_XML = """<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<document><ssltest><protocol type="&lol3;" version="1.0" enabled="1"/></ssltest></document>
"""

_DTD_ONLY_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun SYSTEM "http://127.0.0.1/evil.dtd">
<nmaprun/>
"""


def test_nmap_xml_parser_rejects_xxe_dtd_expansion_malformed_and_oversized(tmp_path: Path) -> None:
    target = ScopeManager().validate_target("example.com")
    adapter = NmapAdapter()

    for name, payload in (
        ("xxe", _XXE_XML),
        ("lol", _BILLION_LAUGHS_XML),
        ("dtd", _DTD_ONLY_XML),
        ("bad", "<?xml version='1.0'?><nmaprun><unclosed>"),
    ):
        (tmp_path / "nmap.xml").write_text(payload, encoding="utf-8")
        assert adapter.parse_output("", "", target=target, output_dir=tmp_path) == [], name

    # Oversized XML (> 5 MiB) rejected cleanly
    (tmp_path / "nmap.xml").write_bytes(
        b"<?xml version='1.0'?><nmaprun>" + b"A" * (5 * 1024 * 1024 + 100)
    )
    assert adapter.parse_output("", "", target=target, output_dir=tmp_path) == []

    # Normal valid Nmap XML still parses accurately
    valid_xml = (
        '<?xml version="1.0"?><nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https"/></port></ports></host></nmaprun>'
    )
    (tmp_path / "nmap.xml").write_text(valid_xml, encoding="utf-8")
    findings = adapter.parse_output("", "", target=target, output_dir=tmp_path)
    assert len(findings) == 1
    assert "443/tcp" in findings[0].location


def test_sslscan_xml_parser_rejects_xxe_dtd_expansion_malformed_and_oversized(
    tmp_path: Path,
) -> None:
    target = ScopeManager().validate_target("https://example.com/")
    adapter = SslscanAdapter()

    for name, payload in (
        ("xxe", _XXE_XML),
        ("lol", _BILLION_LAUGHS_XML),
        ("dtd", _DTD_ONLY_XML),
        ("bad", "<?xml version='1.0'?><document><unclosed>"),
        ("oversized", "<?xml version='1.0'?><document>" + "A" * (5 * 1024 * 1024 + 100)),
    ):
        assert adapter.parse_output(payload, "", target=target, output_dir=tmp_path) == [], name

    valid = (
        '<?xml version="1.0"?><document><ssltest>'
        '<protocol type="tls" version="1.0" enabled="1"/>'
        "</ssltest></document>"
    )
    findings = adapter.parse_output(valid, "", target=target, output_dir=tmp_path)
    assert len(findings) == 1
    assert "TLS 1.0" in findings[0].title
    assert findings[0].category == "tls"
    assert findings[0].detection_method == "sslscan_xml_protocol"
    assert "<?xml" not in str(findings[0].raw_metadata)


def test_openapi_components_none_does_not_crash() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Null Components", "version": "1.0"},
        "components": None,
        "paths": {},
    }
    findings = analyze_openapi_document(doc, source_label="null-comp.json")
    assert any("No Authentication Schemes" in f.title for f in findings)


def test_scope_single_ip_and_chained_hostname_error() -> None:
    mgr = ScopeManager()
    ip_target = mgr.validate_target("93.184.216.34")
    assert ip_target.target_type == TargetType.IP
    assert ip_target.normalized == "93.184.216.34"

    with pytest.raises(ScopeError) as exc_info:
        mgr.validate_target("https://invalid_host_name_only/")
    assert isinstance(exc_info.value.__cause__, ValueError)
