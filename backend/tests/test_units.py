"""Unit tests: port risk, targets, nmap parsing, hashing, drift, passwords."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from app.data.catalogue import NETWORK_RULES
from app.security import hash_password, verify_password
from app.services.evidence import GENESIS_HASH, HASHED_FIELDS, classify_drift, compute_hash
from app.services.scanner.nmap_parser import parse_nmap_xml
from app.services.scanner.risk_rules import classify_port, evaluate_rules, is_risky
from app.services.scanner.targets import TargetError, parse_port_list, parse_target
from app.services.wazuh_client import cis_reference, normalise_result, sentinelproof_id

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------- port risk (F3)
@pytest.mark.parametrize("port,level", [(23, "critical"), (3389, "high"), (445, "high"), (21, "high"),
                                        (2375, "critical"), (443, "info"), (80, "low"), (12345, "info")])
def test_classify_port(port, level):
    assert classify_port(port) == level


def test_risky_ports():
    assert is_risky(23) and is_risky(3389)
    assert not is_risky(443)


@pytest.mark.parametrize("bad", [0, 70000, -1])
def test_classify_port_rejects_invalid(bad):
    with pytest.raises(ValueError):
        classify_port(bad)


@pytest.mark.parametrize("bad", [65536, "22", 22.0, None])
def test_classify_port_rejects_out_of_range_and_non_integers(bad):
    with pytest.raises(ValueError, match="invalid port"):
        classify_port(bad)


@pytest.mark.parametrize("port,level", [(1, "info"), (65535, "info"), (25, "low"), (53, "low"), (8443, "info"),
                                        (111, "medium"), (135, "medium"), (110, "medium"), (143, "medium")])
def test_classify_port_bounds_defaults_and_medium_ports(port, level):
    assert classify_port(port) == level


@pytest.mark.parametrize("port,risky", [(2375, True), (445, True), (135, False), (80, False), (12345, False)])
def test_is_risky_starts_at_high(port, risky):
    assert is_risky(port) is risky


def test_ssh_port_is_low_risk_on_its_own():
    # Whether the host is approved is decided by NET-SSH-UNEXPECTED, not by the port number.
    assert classify_port(22) == "low"


def _by_id(results):
    return {r.check_id: r for r in results}


def test_rules_flag_telnet_and_first_scan_baseline():
    res = _by_id(evaluate_rules("10.0.0.5", [{"port": 23, "service": "telnet"}, {"port": 443}],
                                previous_ports=None, ssh_allowed_hosts=set()))
    assert res["NET-TELNET"].result == "fail"
    assert "23/tcp" in res["NET-TELNET"].observed
    assert res["NET-RDP"].result == "pass"
    assert res["NET-NEW-PORTS"].result == "pass"  # first scan records a baseline


def test_rules_detect_new_port():
    res = _by_id(evaluate_rules("10.0.0.5", [{"port": 22}, {"port": 8080}], previous_ports={22},
                                ssh_allowed_hosts={"10.0.0.5"}))
    assert res["NET-NEW-PORTS"].result == "fail"
    assert "8080" in res["NET-NEW-PORTS"].observed
    assert res["NET-SSH-UNEXPECTED"].result == "pass"


def test_rules_ssh_on_unapproved_host():
    res = _by_id(evaluate_rules("10.0.0.9", [{"port": 22}], previous_ports=set(), ssh_allowed_hosts={"10.0.0.5"}))
    assert res["NET-SSH-UNEXPECTED"].result == "fail"


def _rules(ports, previous=None, allowed=()):
    return _by_id(evaluate_rules("10.0.0.5", ports, previous_ports=previous, ssh_allowed_hosts=set(allowed)))


@pytest.fixture
def builtin_vulns_only(monkeypatch):
    monkeypatch.setattr("app.services.vulns.custom_feed", lambda: [])


def test_rules_give_one_result_per_rule_and_pass_without_open_ports():
    res = evaluate_rules("10.0.0.5", [], previous_ports=None, ssh_allowed_hosts=set())
    assert [r.check_id for r in res] == [r["check_id"] for r in NETWORK_RULES]
    assert {r.result for r in res} == {"pass"}


def test_rules_report_only_the_ports_that_matched():
    res = _rules([{"port": 445}, {"port": 443}, {"port": 3306, "protocol": "tcp", "service": "mysql"}])
    assert (res["NET-SMB"].result, res["NET-SMB"].observed) == ("fail", "open: 445/tcp")
    assert res["NET-SMB"].expected == "closed: 445, 139"
    assert res["NET-DATABASE"].observed == "open: 3306/tcp mysql"


def test_rules_new_ports_empty_previous_scan_is_not_a_first_scan():
    ports = [{"port": 443}, {"port": 80}]
    assert _rules(ports, previous=None)["NET-NEW-PORTS"].result == "pass"
    res = _rules(ports, previous=set())["NET-NEW-PORTS"]
    assert res.result == "fail"
    assert res.observed == "new: [80, 443]; closed since last scan: none"


def test_rules_closed_port_is_reported_but_passes():
    res = _rules([{"port": 443}], previous={80, 443})["NET-NEW-PORTS"]
    assert res.result == "pass"
    assert res.observed == "new: none; closed since last scan: [80]"


def test_rules_ssh_observed_and_expected_text():
    closed = _rules([{"port": 443}])["NET-SSH-UNEXPECTED"]
    assert (closed.result, closed.observed) == ("pass", "22/tcp closed")
    assert closed.expected == "SSH only on: no host approved"
    approved = _rules([{"port": 22}], allowed=["10.0.0.9", "10.0.0.5"])["NET-SSH-UNEXPECTED"]
    assert (approved.result, approved.observed) == ("pass", "22/tcp open (host approved)")
    assert approved.expected == "SSH only on: 10.0.0.5, 10.0.0.9"


def test_rules_known_vulnerable_version(builtin_vulns_only):
    res = _rules([{"port": 21, "product": "vsftpd", "version": "2.3.4"}])["NET-KNOWN-VULN"]
    assert res.result == "fail"
    assert res.observed == "21/tcp vsftpd 2.3.4: CVE-2011-2523 (critical)"


def test_rules_patched_version_passes(builtin_vulns_only):
    res = _rules([{"port": 21, "product": "vsftpd", "version": "3.0.5"}, {"port": 443}])["NET-KNOWN-VULN"]
    assert res.result == "pass"
    assert res.observed.startswith("1 service version(s) checked")


# ---------------------------------------------------------------- targets
def test_parse_target_ok():
    assert str(parse_target("192.168.56.0/24")) == "192.168.56.0/24"
    assert parse_target("192.168.1.0/26").num_addresses == 64
    assert str(parse_target("10.0.0.7")) == "10.0.0.7/32"


@pytest.mark.parametrize("bad", ["", "hello", "192.168.1.0/33", "8.8.8.0/24", "10.0.0.0/8", "fe80::/64",
                                 "192.168.1.1; rm -rf /"])
def test_parse_target_rejects(bad):
    with pytest.raises(TargetError):
        parse_target(bad)


def test_parse_target_public_allowed_when_enabled():
    assert parse_target("8.8.8.8", allow_public=True)


def test_parse_target_normalises_input():
    assert str(parse_target("  192.168.56.0/24\n")) == "192.168.56.0/24"
    assert str(parse_target("192.168.56.17/24")) == "192.168.56.0/24"  # host bits are dropped


@pytest.mark.parametrize("target", ["10.1.2.3", "172.16.0.0/24", "172.31.255.0/24", "192.168.0.0/24",
                                    "127.0.0.1", "169.254.10.0/24"])
def test_parse_target_accepts_local_ranges(target):
    assert str(parse_target(target)).startswith(target)


@pytest.mark.parametrize("bad", [None, "   ", "192.168.1", "192.168.1.256", "192.168.1.0/-1", "192.168.1.0/24/24",
                                 "192.168.1.1-20", "192.168.1.1,192.168.1.2", "-oN /tmp/x", "1" * 44, "::1"])
def test_parse_target_rejects_malformed(bad):
    with pytest.raises(TargetError):
        parse_target(bad)


@pytest.mark.parametrize("public", ["172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "11.0.0.0"])
def test_parse_target_rejects_addresses_next_to_private_ranges(public):
    with pytest.raises(TargetError, match="Only private ranges"):
        parse_target(public)


def test_parse_target_host_limit():
    assert parse_target("10.0.0.0/22").num_addresses == 1024  # exactly the default limit
    with pytest.raises(TargetError, match="2048 addresses"):
        parse_target("10.0.0.0/21")
    assert parse_target("10.0.0.0/21", max_hosts=2048).num_addresses == 2048
    with pytest.raises(TargetError, match="too large"):  # allowing public ranges keeps the size limit
        parse_target("8.0.0.0/8", allow_public=True)


def test_port_list():
    assert parse_port_list("22,80-82, 443") == [22, 80, 81, 82, 443]
    with pytest.raises(TargetError):
        parse_port_list("0")


def test_port_list_sorts_and_removes_duplicates():
    assert parse_port_list("443,22,80-81,81,22") == [22, 80, 81, 443]


def test_port_list_bounds():
    assert parse_port_list("1,65535") == [1, 65535]
    assert parse_port_list("80-80") == [80]
    assert len(parse_port_list("1-65535")) == 65535


def test_port_list_ignores_blank_items():
    assert parse_port_list(" 22, ,80 - 81,") == [22, 80, 81]


@pytest.mark.parametrize("empty", ["", "  ", ",", " , ,"])
def test_port_list_rejects_empty(empty):
    with pytest.raises(TargetError, match="No port"):
        parse_port_list(empty)


@pytest.mark.parametrize("bad", ["http", "22,abc", "80-", "-80", "20-25-30", "22;80", "80.5"])
def test_port_list_rejects_non_numeric(bad):
    with pytest.raises(TargetError, match="is not a valid port"):
        parse_port_list(bad)


@pytest.mark.parametrize("bad", ["65536", "0-10", "65530-65536", "90-80", "22,70000"])
def test_port_list_rejects_out_of_range(bad):
    with pytest.raises(TargetError):
        parse_port_list(bad)


# ---------------------------------------------------------------- nmap XML
def test_parse_nmap_xml():
    hosts = parse_nmap_xml((FIXTURES / "nmap_sample.xml").read_text())
    assert [h.ip for h in hosts] == ["192.168.56.10", "192.168.56.20"]
    bad = hosts[1]
    assert bad.mac == "08:00:27:AA:BB:CC" and bad.vendor == "Oracle VirtualBox virtual NIC"
    assert {p.port for p in bad.ports} == {22, 23}
    assert next(p for p in bad.ports if p.port == 23).service == "telnet"
    assert hosts[0].hostname == "linux-good.lab"


def _parse_host(body, status='<status state="up" reason="syn-ack"/>'):
    return parse_nmap_xml(f"<nmaprun><host>{status}{body}</host></nmaprun>")


IPV4 = '<address addr="10.0.0.5" addrtype="ipv4"/>'


@pytest.mark.parametrize("empty", ["", " \n", "<nmaprun/>"])
def test_parse_nmap_xml_without_hosts(empty):
    assert parse_nmap_xml(empty) == []


def test_parse_nmap_xml_truncated_output_is_an_error():
    with pytest.raises(ET.ParseError):  # an interrupted scan must not look like an empty network
        parse_nmap_xml("<nmaprun><host>")


def test_parse_nmap_xml_skips_hosts_without_ipv4():
    assert _parse_host('<address addr="fe80::1" addrtype="ipv6"/>') == []


def test_parse_nmap_xml_minimal_host():
    [host] = _parse_host(IPV4, status="")
    assert (host.ip, host.status, host.reason) == ("10.0.0.5", "up", None)
    assert (host.mac, host.vendor, host.hostname, host.os, host.ports) == (None, None, None, None, [])


def test_parse_nmap_xml_keeps_only_open_ports():
    states = ["open", "closed", "filtered", "open|filtered"]
    ports = "".join(f'<port protocol="tcp" portid="{i}"><state state="{st}"/></port>' for i, st in enumerate(states, 1))
    [host] = _parse_host(f'{IPV4}<ports>{ports}<port protocol="tcp" portid="9"/></ports>')
    assert [p.port for p in host.ports] == [1]
    assert (host.ports[0].service, host.ports[0].product, host.ports[0].version) == (None, None, None)


def test_parse_nmap_xml_service_details_and_reason():
    host = parse_nmap_xml((FIXTURES / "nmap_sample.xml").read_text())[0]
    ssh = host.ports[0]
    assert (ssh.port, ssh.protocol, ssh.service, ssh.product, ssh.version) == (22, "tcp", "ssh", "OpenSSH", "8.9p1")
    assert host.reason == "arp-response"


def test_parse_nmap_xml_os_match_wins_over_service_os():
    ports = ('<ports><port protocol="tcp" portid="22"><state state="open"/>'
             '<service name="ssh" ostype="Linux"/></port></ports>')
    assert _parse_host(IPV4 + ports)[0].os == "Linux"
    assert _parse_host(IPV4 + ports + '<os><osmatch name="Linux 5.4"/></os>')[0].os == "Linux 5.4"


def test_nat_phantoms_dropped():
    import ipaddress
    from app.services.scanner.nmap_parser import HostInfo
    from app.services.scanner.nmap_runner import drop_nat_phantoms
    net = ipaddress.ip_network("192.168.56.0/24")
    hosts = [HostInfo(ip=str(ip), reason="reset") for ip in net] + [HostInfo(ip="192.168.56.1", reason="arp-response")]
    kept, note = drop_nat_phantoms(hosts, net, lambda ips: {"192.168.56.20"})
    assert {h.ip for h in kept} == {"192.168.56.1", "192.168.56.20"}
    assert "phantom" in note


def test_real_hosts_with_resets_kept():
    import ipaddress
    from app.services.scanner.nmap_parser import HostInfo
    from app.services.scanner.nmap_runner import drop_nat_phantoms
    net = ipaddress.ip_network("10.0.0.0/24")
    hosts = [HostInfo(ip=f"10.0.0.{i}", reason="reset") for i in range(1, 6)]
    kept, note = drop_nat_phantoms(hosts, net, lambda ips: set())
    assert len(kept) == 5 and note is None  # a handful of hosts: no NAT suspicion


# ---------------------------------------------------------------- hashing & drift
def _record(**over):
    base = {k: None for k in HASHED_FIELDS}
    base.update(source="network", device_id=1, device_ip="10.0.0.1", check_id="NET-TELNET", title="t",
                result="fail", collected_at="2026-11-20T09:14:03Z", drift="new", prev_hash=GENESIS_HASH)
    base.update(over)
    return base


def test_hash_is_deterministic_and_sensitive():
    h1 = compute_hash(_record())
    assert h1 == compute_hash(_record())
    assert h1.startswith("sha256:") and len(h1) == 7 + 64
    assert compute_hash(_record(observed_value="PasswordAuthentication yes")) != \
        compute_hash(_record(observed_value="PasswordAuthentication yeS"))


@pytest.mark.parametrize("old,new,expected", [
    ("pass", "pass", "unchanged"), ("pass", "fail", "pass_to_fail"),
    ("fail", "pass", "fail_to_pass"), ("fail", "fail", "unchanged"),
    (None, "fail", "new"), ("not_applicable", "fail", "changed"),
])
def test_drift(old, new, expected):
    assert classify_drift(old, new) == expected


# ---------------------------------------------------------------- passwords
def test_bcrypt_salted():
    a, b = hash_password("S3cret-password"), hash_password("S3cret-password")
    assert a != b
    assert verify_password("S3cret-password", a) and verify_password("S3cret-password", b)
    assert not verify_password("wrong", a)


# ---------------------------------------------------------------- wazuh parsing
def test_wazuh_helpers():
    c = {"result": "failed", "compliance": [{"key": "cis", "value": "5.2.10"},
                                            {"key": "sentinelproof", "value": "SP-L-001"}]}
    assert normalise_result(c) == "fail"
    assert normalise_result({"result": "passed"}) == "pass"
    assert normalise_result({"result": "not applicable"}) == "not_applicable"
    assert cis_reference(c) == "5.2.10"
    assert sentinelproof_id(c) == "SP-L-001"
