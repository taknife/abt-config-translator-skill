# -*- coding: utf-8 -*-
"""Huawei USG / VRP security config parser -> IR."""
import re

from . import common
from ir import add_unsupported, new_ir

VENDOR = "huawei_usg"


def detect(text):
    score = 0
    for token in ("Huawei Versatile Routing Platform", "security-policy", "ip address-set",
                  "ip service-set", "firewall zone", "USG6", "sysname"):
        if token in text:
            score += 1
    return score >= 3


def _addr_entry(line):
    parts = line.split()
    body = parts[2:] if parts and parts[0] == "address" else parts
    if not body:
        return None
    if body[0] == "range" and len(body) >= 3:
        return {"kind": "range", "start": body[1], "end": body[2]}
    if "mask" in body:
        ip = body[0]
        p = common.mask_to_prefix(body[body.index("mask") + 1])
        if p is None:
            return None
        return {"kind": "subnet", "ip": common.net_addr(ip, p), "prefix": p}
    ip = body[0]
    last = body[1] if len(body) > 1 else "0"
    if ":" in ip:
        return {"kind": "ipv6", "ip": ip, "prefix": 128 if last == "128" else (int(last) if last.isdigit() else 128)}
    if last == "0":
        return {"kind": "host", "ip": ip}
    if last.isdigit():
        return {"kind": "subnet", "ip": common.net_addr(ip, int(last)), "prefix": int(last)}
    return None


def _svc_entry(line):
    body = line.split()[2:]
    proto = None
    for i, t in enumerate(body):
        if t == "protocol" and i + 1 < len(body):
            proto = body[i + 1]
            break
    e = {"proto": proto or "unknown"}
    if "destination-port" in body:
        i = body.index("destination-port")
        rest = body[i + 1:]
        if len(rest) >= 3 and rest[1] == "to":
            e["dst"] = [int(rest[0]), int(rest[2])]
        elif rest:
            e["dst"] = [int(rest[0]), int(rest[0])]
    if "source-port" in body:
        i = body.index("source-port")
        rest = body[i + 1:]
        if len(rest) >= 3 and rest[1] == "to":
            e["src"] = [int(rest[0]), int(rest[2])]
        elif rest:
            e["src"] = [int(rest[0]), int(rest[0])]
    return e


def parse(text, source=""):
    ir = new_ir(VENDOR, source)
    addr, svc, rules, nat_rules = {}, {}, [], []
    mode = None
    cur = None
    cur_rule = None
    cur_zone = None

    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue

        m = re.match(r"ip address-set (.+?) type (object|group)", s)
        if m:
            mode, cur = "addr", {"name": common.clean_name(m.group(1)), "desc": "",
                                 "type": m.group(2), "entries": [], "members": []}
            addr[cur["name"]] = cur
            continue
        m = re.match(r"ip service-set ['\"]?(.+?)['\"]? type (object|group)", s)
        if m:
            mode, cur = "svc", {"name": common.clean_name(m.group(1)), "desc": "",
                                "type": m.group(2), "entries": [], "members": []}
            svc[cur["name"]] = cur
            continue
        if s == "security-policy":
            mode, cur, cur_rule = "policy", None, None
            continue
        if s.startswith("rule name ") and mode == "policy":
            cur_rule = {"seq": len(rules) + 1, "name": common.clean_name(s[10:]), "desc": "",
                        "src_zones": [], "dst_zones": [], "src": [], "dst": [],
                        "services": [], "action": "", "log": False, "apps": [], "time_range": "",
                        "profiles": []}
            rules.append(cur_rule)
            continue
        if s == "nat-policy":
            mode, cur, cur_rule = "natpolicy", None, None
            continue
        if s.startswith("firewall zone "):
            cur_zone = s[len("firewall zone "):].strip()
            ir["context"]["zones"].append({"name": cur_zone, "interfaces": []})
            mode = "zone"
            continue

        if mode == "addr" and cur is not None:
            if s.startswith("description "):
                cur["desc"] = s[12:]
            elif s.startswith("address-set "):
                cur["members"].append(common.clean_name(s[12:]))
            elif s.startswith("address "):
                e = _addr_entry(s)
                if e:
                    cur["entries"].append(e)
                else:
                    add_unsupported(ir, "address", cur["name"], "无法解析地址条目", s)
            continue

        if mode == "svc" and cur is not None:
            if s.startswith("service-set "):
                cur["members"].append(common.clean_name(s[12:]))
            elif s.startswith("service "):
                e = _svc_entry(s)
                if e.get("proto") in ("tcp", "udp", "icmp"):
                    cur["entries"].append(e)
                else:
                    add_unsupported(ir, "service", cur["name"], "不支持的协议条目", s)
            continue

        if mode == "policy" and cur_rule is not None:
            if s.startswith("description "):
                cur_rule["desc"] = s[12:]
            elif s.startswith("source-zone "):
                cur_rule["src_zones"].append(s[12:].strip())
            elif s.startswith("destination-zone "):
                cur_rule["dst_zones"].append(s[17:].strip())
            elif s.startswith("source-address "):
                cur_rule["src"].append(_addr_ref(ir, s[15:].strip()))
            elif s.startswith("destination-address "):
                cur_rule["dst"].append(_addr_ref(ir, s[20:].strip()))
            elif s.startswith("service "):
                cur_rule["services"].append(_svc_ref(ir, s[8:].strip(), set(svc)))
            elif s.startswith("application "):
                cur_rule["apps"].append(s[12:].strip())
            elif s.startswith("profile "):
                cur_rule["profiles"].append(s[8:].strip())
            elif s.startswith("time-range "):
                cur_rule["time_range"] = s[11:].strip()
            elif s.startswith("action "):
                cur_rule["action"] = "permit" if "permit" in s else ("deny" if "deny" in s else s[7:].strip())
            elif "logging" in s:
                cur_rule["log"] = True
            continue

        if s.startswith("nat server "):
            _nat_server(ir, s)
            continue

        if mode == "natpolicy":
            if s.startswith("rule name "):
                cur_rule = {"name": common.clean_name(s[10:]), "src_zones": [], "dst_zones": [],
                            "src": [], "dst": [], "action": "", "desc": ""}
                nat_rules.append(cur_rule)
            elif cur_rule is not None:
                if s.startswith("source-zone "):
                    cur_rule["src_zones"].append(s[12:].strip())
                elif s.startswith("destination-zone "):
                    cur_rule["dst_zones"].append(s[17:].strip())
                elif s.startswith("source-address "):
                    cur_rule["src"].append(_addr_ref(ir, s[15:].strip()))
                elif s.startswith("destination-address "):
                    cur_rule["dst"].append(_addr_ref(ir, s[20:].strip()))
                elif s.startswith("action "):
                    cur_rule["action"] = s[7:].strip()
            continue

        if s.startswith("nat server "):
            _nat_server(ir, s)
            continue
        if mode == "zone" and s.startswith("add interface "):
            for z in ir["context"]["zones"]:
                if z["name"] == cur_zone:
                    z["interfaces"].append(s[len("add interface "):].strip())
            continue
        m = re.match(r"ip route-static (\S+) (\S+) (\S+)", s)
        if m:
            ir["context"]["routes"].append({"dest": m.group(1), "mask": m.group(2), "next": m.group(3)})

    for v in addr.values():
        if v["type"] == "group" and not v["members"] and v["entries"]:
            v["type"] = "object"
        ir["addresses"].append(v)
    for v in svc.values():
        if v["type"] == "group" and not v["members"] and v["entries"]:
            v["type"] = "object"
        ir["services"].append(v)

    for r in nat_rules:
        action = r.get("action", "")
        if "source-nat" not in action and "easy-ip" not in action:
            add_unsupported(ir, "nat", r["name"], "不支持的 NAT 动作：%s" % action, "")
            continue
        trans = "interface"
        pool = ""
        m = re.search(r"address-group\s+(\S+)", action)
        if m:
            trans, pool = "pool", common.clean_name(m.group(1))
        ir["nat"]["source"].append({
            "if_out": "", "src": r["src"][0] if r["src"] else "any",
            "dst": r["dst"][0] if r["dst"] else "any", "service": "any",
            "trans": trans, "pool": pool, "desc": r["name"],
        })

    ir["policies"] = rules
    for r in rules:
        if r.get("profiles"):
            add_unsupported(ir, "policy", r["name"],
                            "AV/IPS profile 未映射：%s" % ", ".join(r["profiles"]))
    return ir


def _nat_server(ir, line):
    """nat server [protocol tcp] global <ip> [port] inside <ip> [port]"""
    t = line.split()
    if "global" not in t or "inside" not in t:
        return
    gi, ii = t.index("global"), t.index("inside")
    global_ip = t[gi + 1] if gi + 1 < len(t) else ""
    inside_ip = t[ii + 1] if ii + 1 < len(t) else ""
    proto, gport, iport = "any", None, None
    if "protocol" in t:
        pi = t.index("protocol")
        if pi + 1 < len(t):
            proto = t[pi + 1]
    def _port(after):
        if after < len(t) and t[after].isdigit():
            return int(t[after])
        return None
    gport = _port(gi + 2)
    iport = _port(ii + 2)
    pool = "POOL-" + inside_ip.replace(".", "_")
    ir["nat"]["pools"].append({"name": pool, "start": inside_ip, "end": inside_ip})
    svc = "any"
    if proto in ("tcp", "udp") and gport:
        svc = common.literal_service(ir, proto, (gport, gport), name="XLAT-%s-%s" % (proto, gport))
    ir["nat"]["destination"].append({
        "if_out": "", "src": "any",
        "dst": "LIT:%s/32" % global_ip,
        "service": svc, "pool": pool, "desc": "nat server %s" % line,
    })


def _addr_ref(ir, ref):
    if ref.startswith("address-set "):
        return common.clean_name(ref[12:])
    m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+mask\s+(\S+)$", ref)
    if m:
        p = common.mask_to_prefix(m.group(2))
        if p is not None:
            return "LIT:%s/%s" % (m.group(1), p)
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ref):
        return "LIT:%s/32" % ref
    return "any"


def _svc_ref(ir, ref, defined=None):
    defined = defined or set()
    if ref.startswith("protocol "):
        proto = ref[9:].strip().lower()
        if proto == "icmp":
            return "icmp"
        if proto == "tcp":
            common.add_once(ir, "services", common.proto_svc("HW-TCP", 6))
            return "HW-TCP"
        if proto == "udp":
            common.add_once(ir, "services", common.proto_svc("HW-UDP", 17))
            return "HW-UDP"
        add_unsupported(ir, "service", ref, "整协议规则无法映射", ref)
        return "any"
    name = common.clean_name(ref)
    if name not in defined:
        if name == "snmptrap":
            common.add_once(ir, "services", common.udp_svc("snmptrap", (162, 162)))
        elif name in ("snmp", "syslog", "icmp"):
            pass
        else:
            add_unsupported(ir, "service", name, "策略引用了未定义服务", ref)
    return name
