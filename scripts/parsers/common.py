# -*- coding: utf-8 -*-
"""Helpers shared by vendor parsers."""
import ipaddress
import re


def clean_name(name):
    name = str(name).strip().strip("'").strip('"')
    name = re.sub(r"\s+", "_", name)
    return name or "UNNAMED"


def mask_to_prefix(mask):
    """'255.255.255.0' or '24' -> 24 (None when invalid)."""
    try:
        return ipaddress.IPv4Network("0.0.0.0/%s" % str(mask).strip()).prefixlen
    except Exception:
        try:
            return int(mask)
        except Exception:
            return None


def net_addr(ip, prefix):
    try:
        return str(ipaddress.ip_network("%s/%s" % (ip, prefix), strict=False).network_address)
    except Exception:
        return ip


def host_addr(name, ip, desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"kind": "host", "ip": ip}], "members": []}


def subnet_addr(name, ip, mask, desc=""):
    p = mask_to_prefix(mask)
    if p is None:
        return None
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"kind": "subnet", "ip": net_addr(ip, p), "prefix": p}], "members": []}


def range_addr(name, start, end, desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"kind": "range", "start": start, "end": end}], "members": []}


def group_addr(name, members, desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "group",
            "entries": [], "members": [clean_name(m) for m in members]}


def tcp_svc(name, dst, src=(0, 65535), desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"proto": "tcp", "dst": list(dst), "src": list(src)}], "members": []}


def udp_svc(name, dst, src=(0, 65535), desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"proto": "udp", "dst": list(dst), "src": list(src)}], "members": []}


def icmp_svc(name, itype=None, icode=None, desc=""):
    e = {"proto": "icmp"}
    if itype is not None:
        e["icmp_type"] = int(itype)
    if icode is not None:
        e["icmp_code"] = list(icode)
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [e], "members": []}


def proto_svc(name, number, desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "object",
            "entries": [{"proto": "proto", "number": int(number)}], "members": []}


def group_svc(name, members, desc=""):
    return {"name": clean_name(name), "desc": desc, "type": "group",
            "entries": [], "members": [clean_name(m) for m in members]}


def add_once(ir, key, obj):
    """Append object if the name is not already present (first definition wins)."""
    for existing in ir[key]:
        if existing["name"] == obj["name"]:
            return existing
    ir[key].append(obj)
    return obj


def literal_address(ir, ip, prefix=32):
    """Return an address object name for a policy literal address, creating it once."""
    name = "XLAT-%s_%s" % (ip, prefix)
    add_once(ir, "addresses", {
        "name": name, "desc": "literal address in policy", "type": "object",
        "entries": [{"kind": "subnet", "ip": net_addr(ip, prefix), "prefix": prefix}],
        "members": [],
    })
    return name


def literal_service(ir, proto, port=None, name=None):
    """Return a service object name for an inline policy service, creating it once."""
    if proto in ("icmp",):
        nm = name or "XLAT-icmp"
        add_once(ir, "services", icmp_svc(nm))
        return nm
    if proto in ("tcp", "udp"):
        ports = port or (0, 65535)
        nm = name or "XLAT-%s-%s-%s" % (proto, ports[0], ports[1])
        obj = tcp_svc(nm, ports) if proto == "tcp" else udp_svc(nm, ports)
        add_once(ir, "services", obj)
        return nm
    nm = name or "XLAT-proto-%s" % proto
    try:
        add_once(ir, "services", proto_svc(nm, int(proto)))
    except Exception:
        add_once(ir, "services", proto_svc(nm, 0))
    return nm


def split_ports(text):
    """'80' / '80-90' / '80 to 90' -> (80,80) / (80,90)."""
    text = str(text).strip()
    m = re.match(r"^(\d+)\s*(?:-|to|:)\s*(\d+)$", text)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.match(r"^(\d+)$", text)
    if m:
        return int(m.group(1)), int(m.group(1))
    return (0, 65535)
