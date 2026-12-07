# -*- coding: utf-8 -*-
"""Palo Alto PAN-OS `set` style config parser -> IR (address, service, rules, nat)."""
import re

from . import common
from ir import add_unsupported, new_ir

VENDOR = "paloalto"


def detect(text):
    score = 0
    for token in ("set address ", "set address-group", "set service ", "set rulebase security rules",
                  "set rulebase nat rules", "set zone "):
        if token in text:
            score += 1
    return score >= 3


def _vals(line):
    """'set ... [ a b ]' -> tokens, brackets flattened."""
    t = line.strip()
    t = t[t.find(" ") + 1:]
    t = t.replace("[", " ").replace("]", " ")
    return t.split()


def _members(rest):
    return [common.clean_name(x) for x in rest if x not in ("[", "]", "members", "static")]


def parse(text, source=""):
    ir = new_ir(VENDOR, source)
    addr = {}
    svc = {}
    rules = {}

    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("set "):
            continue
        body = s[4:]
        m = re.match(r"address (\S+) (ip-netmask|ip-range|ip-wildcard|fqdn) (.+)$", body)
        if m:
            name, kind, val = common.clean_name(m.group(1)), m.group(2), m.group(3).strip()
            if kind == "ip-netmask":
                if "/" in val:
                    net = val
                    ip, pref = net.split("/")
                    addr[name] = {"name": name, "desc": "", "type": "object",
                                  "entries": [{"kind": "subnet", "ip": common.net_addr(ip, int(pref)),
                                               "prefix": int(pref)}], "members": []}
            elif kind == "ip-range":
                a, b = (val.split("-") + [""])[:2]
                if a and b:
                    addr[name] = {"name": name, "desc": "", "type": "object",
                                  "entries": [{"kind": "range", "start": a.strip(), "end": b.strip()}],
                                  "members": []}
            else:
                add_unsupported(ir, "address", name, "PA 地址类型 %s 暂不支持" % kind, s)
            continue
        m = re.match(r"address-group (\S+) (static|dynamic) (.+)$", body)
        if m:
            name = common.clean_name(m.group(1))
            addr[name] = common.group_addr(name, _members(m.group(3).split()))
            continue
        m = re.match(r"service (\S+) protocol (tcp|udp) port (.+)$", body)
        if m:
            name = common.clean_name(m.group(1))
            entries = []
            for tok in m.group(3).split(","):
                tok = tok.strip()
                if not tok or tok == "any":
                    entries.append({"proto": m.group(2), "dst": [0, 65535], "src": [0, 65535]})
                else:
                    entries.append({"proto": m.group(2), "dst": list(common.split_ports(tok)),
                                    "src": [0, 65535]})
            svc[name] = {"name": name, "desc": "", "type": "object", "entries": entries, "members": []}
            continue
        m = re.match(r"service-group (\S+) members (.+)$", body)
        if m:
            name = common.clean_name(m.group(1))
            svc[name] = common.group_svc(name, _members(m.group(2).split()))
            continue
        m = re.match(r"rulebase security rules (\S+) (.+)$", body)
        if m:
            name = common.clean_name(m.group(1))
            rest = m.group(2)
            r = rules.setdefault(name, {"seq": len(rules) + 1, "name": name, "desc": "",
                                        "src_zones": [], "dst_zones": [], "src": [], "dst": [],
                                        "services": [], "action": "", "log": False,
                                        "apps": [], "time_range": ""})
            _apply_rule_kv(r, rest)
            continue
        m = re.match(r"rulebase nat rules (\S+) (.+)$", body)
        if m:
            name = common.clean_name(m.group(1))
            rest = m.group(2)
            if "source-translation" in rest or "dynamic-ip" in rest:
                add_unsupported(ir, "nat", name, "PA 源 NAT 形式需人工确认", s)
            elif "destination-translation" in rest:
                add_unsupported(ir, "nat", name, "PA 目的 NAT 形式需人工确认", s)
            continue

    ir["addresses"].extend(addr.values())
    ir["services"].extend(svc.values())
    ir["policies"].extend(rules.values())
    return ir


def _apply_rule_kv(r, rest):
    rest = rest.replace("[", " ").replace("]", " ")
    m = re.search(r"\bfrom\s+(\S+)", rest)
    if m:
        r["src_zones"].append(m.group(1))
    m = re.search(r"\bto\s+(\S+)", rest)
    if m:
        r["dst_zones"].append(m.group(1))
    for key, field in (("source", "src"), ("destination", "dst"), ("service", "services")):
        m = re.search(r"\b%s\s+(\S+)" % key, rest)
        if m and m.group(1) not in ("any", "["):
            r[field].append(common.clean_name(m.group(1)))
    m = re.search(r"\baction\s+(\S+)", rest)
    if m:
        r["action"] = "permit" if m.group(1) in ("allow", "permit") else "deny"
    if "log-end" in rest or "log-start" in rest:
        r["log"] = True
