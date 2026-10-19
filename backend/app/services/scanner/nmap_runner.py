"""Device discovery (F1) and port/service scan (F2).

Uses nmap when it is installed (ARP discovery on the local LAN when privileged, ICMP/TCP
otherwise). Commands are always built as argument lists from validated values, never by
joining user text into a shell string. A pure-Python TCP connect scanner is the fallback
when nmap is missing (e.g. development on Windows without nmap).
"""
from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

from app.services.scanner.nmap_parser import HostInfo, PortInfo, parse_nmap_xml

log = logging.getLogger(__name__)

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
    1433: "ms-sql-s", 1521: "oracle", 2375: "docker", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    9200: "elasticsearch", 11211: "memcache", 27017: "mongodb",
}


class ScanError(RuntimeError):
    pass


def nmap_available(nmap_path: str = "nmap") -> bool:
    return shutil.which(nmap_path) is not None


def is_privileged() -> bool:
    """True when nmap may use raw sockets (root, or file capabilities + NMAP_PRIVILEGED)."""
    if os.environ.get("NMAP_PRIVILEGED"):
        return True
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def _run_nmap(args: list[str], timeout: int) -> str:
    log.info("running: %s", " ".join(args))
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ScanError(f"nmap did not finish within {timeout}s") from None
    except OSError as exc:
        raise ScanError(f"could not start nmap: {exc}") from None
    if proc.returncode != 0:
        raise ScanError(f"nmap exited with code {proc.returncode}: {proc.stderr.strip()[:500]}")
    return proc.stdout


def discover_hosts_nmap(net: ipaddress.IPv4Network, nmap_path: str) -> tuple[list[HostInfo], str, str | None]:
    """Return (live hosts, raw XML, note). The note explains hosts dropped as NAT phantoms."""
    args = [nmap_path, "-sn", "-T4", "--max-retries", "2", "-oX", "-"]
    if is_privileged():
        args.insert(1, "--privileged")  # ARP on the local segment, ICMP echo otherwise
    else:
        # Unprivileged: nmap can only do TCP connect probes, so probe a few common ports.
        args[2:2] = ["-PS22,80,135,139,443,445,3389"]
    args.append(str(net))
    xml = _run_nmap(args, timeout=max(120, net.num_addresses // 2))
    hosts = parse_nmap_xml(xml)
    hosts, note = drop_nat_phantoms(hosts, net, lambda ips: _icmp_confirm(ips, nmap_path))
    return hosts, xml, note


def drop_nat_phantoms(hosts: list[HostInfo], net: ipaddress.IPv4Network, icmp_confirm) -> tuple[list[HostInfo], str | None]:
    """Remove hosts that only "exist" because a NAT gateway or proxy answers for them.

    Behind Docker Desktop's NAT (and some firewalls), a TCP probe to *any* address gets a
    reset from the gateway, so nmap reports the whole range as up. Real hosts are rarely
    all up with only a TCP reset as evidence. When most of the range looks like that, the
    reset-only hosts are re-checked with ICMP (echo + timestamp) and kept only if they answer.
    """
    reset_only = [h for h in hosts if h.reason == "reset"]
    if len(reset_only) < max(8, net.num_addresses // 2):
        return hosts, None
    confirmed = icmp_confirm([h.ip for h in reset_only])
    kept = [h for h in hosts if h.reason != "reset" or h.ip in confirmed]
    dropped = len(hosts) - len(kept)
    note = (f"{dropped} of {net.num_addresses} addresses answered only with a TCP reset from a "
            f"NAT gateway or firewall and did not answer ICMP; they were ignored as phantom hosts.")
    log.warning(note)
    return kept, note


def _icmp_confirm(ips: list[str], nmap_path: str) -> set[str]:
    if not ips or not is_privileged():
        return set()
    args = [nmap_path, "--privileged", "-sn", "-PE", "-PP", "-T4", "--max-retries", "1", "-oX", "-"]
    for ip in ips:
        ipaddress.IPv4Address(ip)
        args.append(ip)
    try:
        xml = _run_nmap(args, timeout=max(60, len(ips) // 2))
    except ScanError:
        return set()
    return {h.ip for h in parse_nmap_xml(xml)}


def port_scan_nmap(
    ips: list[str], ports: list[int], nmap_path: str, *, host_timeout: int, service_detection: bool
) -> tuple[list[HostInfo], str]:
    if not ips:
        return [], ""
    priv = is_privileged()
    args = [nmap_path]
    if priv:
        args += ["--privileged", "-sS", "-O", "--osscan-limit"]
    else:
        args += ["-sT"]
    args += ["-Pn", "-T4", "--open", "-p", ",".join(map(str, ports)), "--host-timeout", f"{host_timeout}s"]
    if service_detection:
        args += ["-sV", "--version-light"]
    args += ["-oX", "-"]
    for ip in ips:
        ipaddress.IPv4Address(ip)  # defence in depth: only literal addresses reach nmap
        args.append(ip)
    total_timeout = min(3600, 60 + host_timeout * max(1, len(ips) // 4 + 1))
    xml = _run_nmap(args, timeout=total_timeout)
    return parse_nmap_xml(xml), xml


# --------------------------------------------------------------------------- fallback
def _probe(ip: str, port: int, timeout: float) -> str:
    """'open', 'closed' (RST: host alive) or 'none' (no answer / filtered)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "none"


def _reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def scan_python(net: ipaddress.IPv4Network, ports: list[int], timeout: float = 0.6) -> tuple[list[HostInfo], str]:
    """TCP connect scan without nmap. Slower and less precise, but never needs privileges."""
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 1 else [net.network_address])]
    pairs = [(ip, port) for ip in hosts for port in ports]

    # Probe every (host, port) pair in parallel: a refused connection can take seconds on
    # Windows, so probing ports one after the other would be very slow.
    with ThreadPoolExecutor(max_workers=128) as pool:
        states = list(pool.map(lambda pair: _probe(pair[0], pair[1], timeout), pairs))
    alive: dict[str, list[PortInfo]] = {}
    for (ip, port), state in zip(pairs, states):
        if state == "none":
            continue
        alive.setdefault(ip, [])
        if state == "open":
            alive[ip].append(PortInfo(port=port, service=COMMON_SERVICES.get(port)))
    with ThreadPoolExecutor(max_workers=32) as pool:
        names = dict(zip(alive, pool.map(_reverse_dns, list(alive))))
    results = [HostInfo(ip=ip, hostname=names[ip], ports=plist) for ip, plist in alive.items()]
    raw = "python-connect-scan\n" + "\n".join(
        f"{h.ip} open={[p.port for p in h.ports]}" for h in results
    )
    return results, raw


def run_network_scan(
    net: ipaddress.IPv4Network,
    ports: list[int],
    *,
    nmap_path: str = "nmap",
    host_timeout: int = 90,
    service_detection: bool = True,
) -> tuple[list[HostInfo], dict]:
    """Discovery + port scan. Returns the hosts and raw outputs kept for the evidence."""
    if not nmap_available(nmap_path):
        log.warning("nmap not found, using the Python TCP connect fallback scanner")
        hosts, raw = scan_python(net, ports)
        return hosts, {"engine": "python-connect", "discovery": raw, "ports": raw}

    discovered, disc_xml, note = discover_hosts_nmap(net, nmap_path)
    by_ip = {h.ip: h for h in discovered}
    scanned, ports_xml = port_scan_nmap(
        list(by_ip), ports, nmap_path, host_timeout=host_timeout, service_detection=service_detection
    )
    for s in scanned:
        base = by_ip.get(s.ip)
        if base is None:
            by_ip[s.ip] = s
            continue
        base.ports = s.ports
        base.os = s.os or base.os
        base.hostname = base.hostname or s.hostname
        base.mac = base.mac or s.mac
        base.vendor = base.vendor or s.vendor
    for h in by_ip.values():
        if not h.hostname:
            h.hostname = _reverse_dns(h.ip)
    engine = "nmap (privileged)" if is_privileged() else "nmap (unprivileged)"
    return list(by_ip.values()), {"engine": engine, "discovery": disc_xml, "ports": ports_xml, "note": note}
