"""Validation of scan targets. Runs before anything is passed to nmap."""
from __future__ import annotations

import ipaddress


class TargetError(ValueError):
    pass


def parse_target(target: str, *, allow_public: bool = False, max_hosts: int = 1024) -> ipaddress.IPv4Network:
    """Accept a single IPv4 address or a CIDR range, e.g. 192.168.56.0/24.

    * Only IPv4 (ARP discovery and the lab are IPv4).
    * Only private / link-local / loopback ranges unless `allow_public` (legal guard rail:
      scan only networks you own or are authorised to scan).
    * At most `max_hosts` addresses so a typo like /8 does not launch a huge scan.
    """
    text = (target or "").strip()
    if not text or len(text) > 43:
        raise TargetError("Target must be an IPv4 address or CIDR range such as 192.168.56.0/24")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise TargetError(f"'{text}' is not a valid IPv4 address or CIDR range") from None
    if net.version != 4:
        raise TargetError("Only IPv4 ranges are supported")
    if net.num_addresses > max_hosts:
        raise TargetError(f"Range too large: {net.num_addresses} addresses (limit {max_hosts})")
    if not allow_public and not (net.is_private or net.is_loopback or net.is_link_local):
        raise TargetError(
            "Only private ranges (RFC 1918) can be scanned. Scan only networks you own or are "
            "authorised to scan; set SCAN_ALLOW_PUBLIC=true to override."
        )
    return net


def parse_port_list(ports: str) -> list[int]:
    out: set[int] = set()
    for part in ports.split(","):
        part = part.strip()
        if not part:
            continue
        first, dash, last = part.partition("-")
        try:
            lo, hi = int(first), int(last if dash else first)
        except ValueError:
            raise TargetError(f"'{part}' is not a valid port or port range") from None
        if dash:
            if not (1 <= lo <= hi <= 65535):
                raise TargetError(f"Invalid port range {part}")
            out.update(range(lo, hi + 1))
        else:
            if not 1 <= lo <= 65535:
                raise TargetError(f"Invalid port {lo}")
            out.add(lo)
    if not out:
        raise TargetError("No port to scan: set SCAN_PORTS to a list such as 22,80,8000-8100")
    return sorted(out)
