# -*- coding: utf-8 -*-
"""Fortinet FortiGate config parser -> IR (address, addrgrp, service, policy, vip)."""
import re

from . import common
from ir import add_unsupported, new_ir

VENDOR = "fortinet"


def detect(text):
    score = 0
    for token in ("config firewall address", "config firewall policy", "config firewall addrgrp",
                  "config firewall service custom", "set srcintf", "set dstintf", "set extip"):
        if token in text:
            score += 1
    return score >= 3


def _blocks(text):
    """Yield (section, obj_name, {set_key: value})."""
    section = None
    name = None
    vals = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        m = re.match(r"config (.+)$", s)
        if m:
            section = m.group(1).strip()
            continue
        if s == "end":
            section = None
            continue
        m = re.match(r'edit "?([^"]+)"?$', s)
        if m:
            name, vals = m.group(1), {}
            continue
        if s == "next":
            if section and name is not None:
                yield section, name, vals
            name, vals = None, {}
            continue
        m = re.match(r"set (\S+) (.*)$", s)
        if m and name is not None:
            vals[m.group(1)] = m.group(2).strip()
    if section and name is not None:
        yield section, name, vals


def _unquote(v):
    return v.strip().strip('"')


def _split_members(v):
    return [common.clean_name(_unquote(x)) for x in re.findall(r'"[^"]*"|\S+', v)]


def _port_ranges(v):
    out = []
    for tok in _unquote(v).split():
        if re.match(r"^\d+-\d+$", tok):
            a, b = tok.split("-")
            out.append([int(a), int(b)])
        elif tok.isdigit():
            out.append([int(tok), int(tok)])
    return out


def parse(text, source=""):
    ir = new_ir(VENDOR, source)
    policies = {}
    for section, name, vals in _blocks(text):
        nm = common.clean_name(name)
        if section == "firewall address":
            typ = _unquote(vals.get("type", "subnet"))
            if "subnet" in vals and typ in ("subnet", "ipmask"):
                p = vals["subnet"].split()
                if len(p) >= 2:
                    pref = common.mask_to_prefix(p[1])
                    ir["addresses"].append({"name": nm, "desc": _unquote(vals.get("comment", "")),
                                            "type": "object",
                                            "entries": [{"kind": "subnet", "ip": common.net_addr(p[0], pref),
                                                         "prefix": pref}], "members": []})
                    continue
            if typ == "iprange" and "start-ip" in vals and "end-ip" in vals:
                ir["addresses"].append({"name": nm, "desc": _unquote(vals.get("comment", "")),
                                        "type": "object",
                                        "entries": [{"kind": "range", "start": _unquote(vals["start-ip"]),
                                                     "end": _unquote(vals["end-ip"])}], "members": []})
                continue
            add_unsupported(ir, "address", nm, "FortiGate 地址类型 %s 暂不支持" % typ, str(vals))
        elif section == "firewall addrgrp":
            members = _split_members(vals.get("member", ""))
            ir["addresses"].append(common.group_addr(nm, members, _unquote(vals.get("comment", ""))))
        elif section == "firewall service custom":
            entries = []
            for key, proto in (("tcp-portrange", "tcp"), ("udp-portrange", "udp")):
                if key in vals:
                    for pr in _port_ranges(vals[key]):
                        entries.append({"proto": proto, "dst": pr, "src": [0, 65535]})
            if "protocol" in vals:
                m = re.match(r"IP\s+(\d+)", vals["protocol"])
                if m:
                    entries.append({"proto": "proto", "number": int(m.group(1))})
            if not entries:
                add_unsupported(ir, "service", nm, "服务未包含可识别端口", str(vals))
            ir["services"].append({"name": nm, "desc": _unquote(vals.get("comment", "")),
                                   "type": "object", "entries": entries, "members": []})
        elif section == "firewall policy":
            policies[nm] = vals
        elif section == "firewall vip":
            extip = _unquote(vals.get("extip", ""))
            mapped = _unquote(vals.get("mappedip", ""))
            extport = _unquote(vals.get("extport", ""))
            mappedport = _unquote(vals.get("mappedport", ""))
            if extip and mapped:
                pool = "POOL-" + mapped.replace(".", "_")
                ir["nat"]["pools"].append({"name": pool, "start": mapped, "end": mapped})
                svc = "any"
                if extport:
                    svc = common.literal_service(ir, "tcp", common.split_ports(extport),
                                                 name="XLAT-tcp-%s" % extport.split("-")[0])
                ir["nat"]["destination"].append({
                    "if_out": "", "src": "any", "dst": common.literal_address(ir, extip, 32),
                    "service": svc, "pool": pool, "desc": "vip %s" % nm,
                })

    for idx, (nm, vals) in enumerate(sorted(policies.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0)):
        src_zones = [_unquote(x) for x in _split_members(vals.get("srcintf", ""))]
        dst_zones = [_unquote(x) for x in _split_members(vals.get("dstintf", ""))]
        src = _split_members(vals.get("srcaddr", ""))
        dst = _split_members(vals.get("dstaddr", ""))
        svcs = _split_members(vals.get("service", ""))
        action = "permit" if _unquote(vals.get("action", "deny")) in ("accept", "permit") else "deny"
        ir["policies"].append({
            "seq": idx + 1, "name": "policy-%s" % nm, "desc": _unquote(vals.get("comments", "")),
            "src_zones": src_zones or ["any"], "dst_zones": dst_zones or ["any"],
            "src": [x for x in src if x.lower() != "all"],
            "dst": [x for x in dst if x.lower() != "all"],
            "services": [x for x in svcs if x.lower() != "all"],
            "action": action, "log": _unquote(vals.get("logtraffic", "")) not in ("", "disable"),
            "apps": [], "time_range": _unquote(vals.get("schedule", "")),
        })
        if _unquote(vals.get("nat", "")) == "enable":
            ir["context"].setdefault("notes", []).append("policy %s 启用源 NAT（需单独翻译）" % nm)
    return ir
