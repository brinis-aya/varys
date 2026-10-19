"""Parse nmap XML output (-oX) into plain dataclasses."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field


@dataclass
class PortInfo:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    product: str | None = None
    version: str | None = None


@dataclass
class HostInfo:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    os: str | None = None
    status: str = "up"
    reason: str | None = None  # why nmap thinks the host is up: arp-response, echo-reply, reset, syn-ack...
    ports: list[PortInfo] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def parse_nmap_xml(xml_text: str) -> list[HostInfo]:
    """Return the hosts that are up, with their open ports."""
    if not xml_text.strip():
        return []
    root = ET.fromstring(xml_text)
    hosts: list[HostInfo] = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = mac = vendor = None
        for addr in h.findall("address"):
            t = addr.get("addrtype")
            if t == "ipv4":
                ip = addr.get("addr")
            elif t == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor")
        if not ip:
            continue
        hostname = None
        hn = h.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")
        os_name = None
        osm = h.find("os/osmatch")
        if osm is not None:
            os_name = osm.get("name")
        info = HostInfo(ip=ip, mac=mac, vendor=vendor, hostname=hostname, os=os_name,
                        reason=status.get("reason") if status is not None else None)
        for p in h.findall("ports/port"):
            st = p.find("state")
            state = st.get("state") if st is not None else "unknown"
            if state != "open":
                continue
            svc = p.find("service")
            info.ports.append(PortInfo(
                port=int(p.get("portid")),
                protocol=p.get("protocol", "tcp"),
                state=state,
                service=svc.get("name") if svc is not None else None,
                product=svc.get("product") if svc is not None else None,
                version=svc.get("version") if svc is not None else None,
            ))
            if os_name is None and svc is not None and svc.get("ostype"):
                info.os = svc.get("ostype")
        hosts.append(info)
    return hosts
