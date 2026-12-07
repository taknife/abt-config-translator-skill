# -*- coding: utf-8 -*-
"""Cisco ASA config parser -> IR (objects, groups, ACLs, NAT)."""
import re

from . import common
from ir import add_unsupported, new_ir

VENDOR = "cisco_asa"

ZONE_HINT = {"inside": "trust", "outside": "untrust", "dmz": "DMZ", "management": "trust"}


def detect(text):
    score = 0
    for token in (": Saved", "ASA Version", "object network", "access-list", "access-group",
                  "nat (inside,outside)", "object-group network"):
        if token in text:
            score += 1
    return score >= 3


def _zone_for(ifname):
    if not ifname:
        return "any"
    key = ifname.strip().lower()
    for k, v in ZONE_HINT.items():
        if k in key:
            return v
    return "any"


def parse(text, source=""):
    ir = new_ir(VENDOR, source)
    lines = text.splitlines()
    i = 0
    access_groups = {}
    acl_entries = []

    while i < len(lines):
        s = lines[i].strip()
        if not s or s.startswith(":"):
            i += 1
            continue

        m = re.match(r"object network (\S+)$", s)
        if m:
            name = common.clean_name(m.group(1))
            obj = {"name": name, "desc": "", "type": "object", "entries": [], "members": []}
            i += 1
            while i < len(lines) and lines[i].startswith(" ") and lines[i].strip():
                t = lines[i].strip()
                if t.startswith("host "):
                    obj["entries"].append({"kind": "host", "ip": t.split()[1]})
                elif t.startswith("subnet "):
                    p = t.split()
                    obj["entries"].append({"kind": "subnet", "ip": common.net_addr(p[1], common.mask_to_prefix(p[2])),
                                           "prefix": common.mask_to_prefix(p[2])})
                elif t.startswith("range "):
                    p = t.split()
                    obj["entries"].append({"kind": "range", "start": p[1], "end": p[2]})
                elif t.startswith("nat "):
                    _object_nat(ir, name, t)
                i += 1
            common.add_once(ir, "addresses", obj)
            continue

        m = re.match(r"object-group network (\S+)$", s)
        if m:
            name = common.clean_name(m.group(1))
            members = []
            i += 1
            while i < len(lines) and lines[i].startswith(" ") and lines[i].strip():
                t = lines[i].strip()
                if t.startswith("network-object host "):
                    ip = t.split()[-1]
                    members.append(common.literal_address(ir, ip, 32))
                elif t.startswith("network-object object "):
                    members.append(common.clean_name(t.split()[-1]))
                elif t.startswith("network-object "):
                    p = t.split()
                    if len(p) >= 3:
                        pref = common.mask_to_prefix(p[2])
                        members.append(common.literal_address(ir, p[1], pref))
                elif t.startswith("group-object "):
                    members.append(common.clean_name(t.split()[-1]))
                i += 1
            common.add_once(ir, "addresses", common.group_addr(name, members))
            continue

        m = re.match(r"object service (\S+)$", s)
        if m:
            name = common.clean_name(m.group(1))
            entries = []
            i += 1
            while i < len(lines) and lines[i].startswith(" ") and lines[i].strip():
                t = lines[i].strip()
                e = _asa_service(t)
                if e:
                    entries.append(e)
                i += 1
            ir["services"].append({"name": name, "desc": "", "type": "object",
                                   "entries": entries, "members": []})
            continue

        m = re.match(r"object-group service (\S+)(?: (tcp|udp|tcp-udp))?$", s)
        if m:
            name = common.clean_name(m.group(1))
            proto = (m.group(2) or "tcp").split("-")[0]
            entries = []
            i += 1
            while i < len(lines) and lines[i].startswith(" ") and lines[i].strip():
                t = lines[i].strip()
                if t.startswith("port-object "):
                    rest = t[len("port-object "):]
                    if rest.startswith("eq "):
                        p = int(rest.split()[1])
                        entries.append({"proto": proto, "dst": [p, p], "src": [0, 65535]})
                    elif rest.startswith("range "):
                        q = rest.split()
                        entries.append({"proto": proto, "dst": [int(q[1]), int(q[2])], "src": [0, 65535]})
                i += 1
            ir["services"].append({"name": name, "desc": "", "type": "object",
                                   "entries": entries, "members": []})
            continue

        m = re.match(r"access-group (\S+) in interface (\S+)$", s)
        if m:
            access_groups[m.group(1)] = m.group(2)
            i += 1
            continue

        m = re.match(r"access-list (\S+) extended (\S+) (\S+) (.+)$", s)
        if m:
            acl_entries.append({"acl": m.group(1), "action": m.group(2), "proto": m.group(3),
                                "rest": m.group(4), "line": s})
            i += 1
            continue

        m = re.match(r"nat \((\S+),(\S+)\) source (dynamic|static) (.+)$", s)
        if m:
            _asa_nat(ir, m.group(3), m.group(1), m.group(2), m.group(4))
            i += 1
            continue

        i += 1

    for e in acl_entries:
        r = _acl_to_policy(ir, e, access_groups.get(e["acl"]))
        if r:
            ir["policies"].append(r)
    return ir


def _asa_service(t):
    m = re.match(r"service (tcp|udp) destination (eq|range) (.+)$", t)
    if m:
        proto = m.group(1)
        if m.group(2) == "eq":
            p = int(m.group(3).split()[0])
            return {"proto": proto, "dst": [p, p], "src": [0, 65535]}
        q = m.group(3).split()
        return {"proto": proto, "dst": [int(q[0]), int(q[1])], "src": [0, 65535]}
    m = re.match(r"service icmp (.+)$", t)
    if m:
        return {"proto": "icmp"}
    return None


def _acl_to_policy(ir, e, ifname):
    rest = e["rest"]
    # tokens: src srcmask/object/any [op port] dst dstmask/object/any [op port]
    tokens = rest.split()
    if not tokens:
        return None
    src, idx = _acl_addr_token(ir, tokens, 0)
    dst, idx2 = _acl_addr_token(ir, tokens, idx)
    proto = e["proto"].lower()
    svc = "any"
    tail = tokens[idx2:]
    if proto in ("tcp", "udp") and tail:
        if tail[0] == "eq" and len(tail) > 1:
            svc = common.literal_service(ir, proto, (int(tail[1]), int(tail[1])))
        elif tail[0] == "range" and len(tail) > 2:
            svc = common.literal_service(ir, proto, (int(tail[1]), int(tail[2])))
        else:
            svc = common.literal_service(ir, proto, (0, 65535), name="XLAT-%s-all" % proto)
    elif proto == "icmp":
        svc = "icmp"
    elif proto == "ip":
        svc = "any"
    else:
        svc = common.literal_service(ir, proto if proto in ("tcp", "udp") else "0")
    zone = _zone_for(ifname)
    if zone == "any":
        add_unsupported(ir, "policy", e["line"], "无法从 access-group 推断安全域，按 any→any 处理", e["line"])
    return {"seq": len(ir["policies"]) + 1, "name": "%s-%d" % (e["acl"], len(ir["policies"]) + 1),
            "desc": e["line"], "src_zones": [zone], "dst_zones": ["any"],
            "src": [src] if src != "any" else [], "dst": [dst] if dst != "any" else [],
            "services": [svc] if svc != "any" else [], "action": "permit" if e["action"] == "permit" else "deny",
            "log": False, "apps": [], "time_range": ""}


def _acl_addr_token(ir, tokens, i):
    if i >= len(tokens):
        return "any", i
    t = tokens[i]
    if t == "any":
        return "any", i + 1
    if t == "host" and i + 1 < len(tokens):
        return common.literal_address(ir, tokens[i + 1], 32), i + 2
    if t == "object" and i + 1 < len(tokens):
        return common.clean_name(tokens[i + 1]), i + 2
    if t == "object-group" and i + 1 < len(tokens):
        return common.clean_name(tokens[i + 1]), i + 2
    if t == "interface" and i + 1 < len(tokens):
        return "any", i + 2
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", t):
        if i + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[i + 1]):
            pref = common.mask_to_prefix(tokens[i + 1])
            return common.literal_address(ir, t, pref), i + 2
        return common.literal_address(ir, t, 32), i + 1
    return "any", i + 1


def _object_nat(ir, name, line):
    m = re.search(r"nat \((\S+),(\S+)\) static (\S+)", line)
    if m:
        ir["nat"]["static"].append({"if_out": m.group(2), "local": name, "global": m.group(3),
                                    "desc": line})
    else:
        add_unsupported(ir, "nat", name, "object nat 形式未解析", line)


def _asa_nat(ir, kind, if_in, if_out, rest):
    parts = rest.split()
    if kind == "dynamic":
        src = parts[0] if parts else "any"
        target = parts[1] if len(parts) > 1 else "interface"
        if target == "interface":
            ir["nat"]["source"].append({"if_out": if_out, "src": src, "dst": "any",
                                        "service": "any", "trans": "interface", "pool": "",
                                        "desc": "%s->%s" % (if_in, if_out)})
        else:
            ir["nat"]["source"].append({"if_out": if_out, "src": src, "dst": "any",
                                        "service": "any", "trans": "pool", "pool": target,
                                        "desc": "%s->%s" % (if_in, if_out)})
    elif kind == "static":
        local = parts[0] if parts else ""
        global_ = parts[1] if len(parts) > 1 else ""
        ir["nat"]["static"].append({"if_out": if_out, "local": local, "global": global_,
                                    "desc": "%s->%s" % (if_in, if_out)})
