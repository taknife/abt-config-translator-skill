# -*- coding: utf-8 -*-
"""IR -> ABT CLI emitter (address / service / NAT / policy)."""
import ipaddress

BUILTIN_ADDR = {"any", "private", "ChinaUnicom", "ChinaTelecom", "ChinaEducation", "ChinaMobile"}
BUILTIN_SVC = {"any", "icmp", "snmp", "syslog", "http", "https", "ftp", "dns", "telnet",
               "ssh", "smtp", "pop3", "imap", "ntp", "ping", "tcp", "udp"}
ZONE_MAP = {"trust": "trust", "untrust": "untrust", "dmz": "DMZ",
            "inside": "trust", "outside": "untrust", "management": "trust"}


def _uniq(name, used, reserved):
    base = name or "UNNAMED"
    candidate = base
    i = 2
    while candidate in used or candidate in reserved:
        candidate = "%s_%d" % (base, i)
        i += 1
    used.add(candidate)
    return candidate


def _zone(z):
    key = str(z).strip().lower()
    if key in ("any", ""):
        return "any"
    return ZONE_MAP.get(key, "any")


def _skip_reason(p):
    if p.get("apps") and not p.get("services") and not p.get("src") and not p.get("dst"):
        return "应用控制规则（源/目的/服务均为 any，ABT 应用名不同）"
    if p.get("time_range"):
        return "引用时间段 %s，需人工确认 ABT 时间对象" % p["time_range"]
    raw_src = p.get("src_zones") or ["any"]
    raw_dst = p.get("dst_zones") or ["any"]
    src = [z for z in raw_src if str(z).strip().lower() != "local"]
    dst = [z for z in raw_dst if str(z).strip().lower() != "local"]
    if not src or not dst:
        return "local 域（设备自身流量），ABT 由接口服务管理"
    return ""


def _materialize_literals(ir):
    """Turn 'LIT:ip/prefix' policy refs into concrete XLAT- address objects."""
    existing = {a["name"] for a in ir["addresses"]}

    def fix(ref):
        if not isinstance(ref, str) or not ref.startswith("LIT:"):
            return ref
        body = ref[4:]
        ip, _, pref = body.partition("/")
        pref = int(pref or 32)
        name = "XLAT-%s_%s" % (ip, pref)
        if name not in existing:
            net = ipaddress.ip_network("%s/%s" % (ip, pref), strict=False)
            ir["addresses"].append({
                "name": name, "desc": "literal address from policy", "type": "object",
                "entries": [{"kind": "subnet", "ip": str(net.network_address), "prefix": pref}],
                "members": [],
            })
            existing.add(name)
        return name

    for p in ir["policies"]:
        if _skip_reason(p):
            continue
        p["src"] = [fix(x) for x in p.get("src", [])]
        p["dst"] = [fix(x) for x in p.get("dst", [])]
    for r in ir["nat"].get("source", []) + ir["nat"].get("destination", []):
        r["src"] = fix(r.get("src"))
        r["dst"] = fix(r.get("dst"))


def emit(ir, categories):
    _materialize_literals(ir)
    out = {
        "address_lines": [], "service_lines": [], "nat_lines": [], "policy_lines": [],
        "counts": {}, "warnings": [], "skipped": [], "policy_mapping": [],
        "address_names": set(), "service_names": set(),
    }
    addr_map, svc_map = {}, {}
    used_addr, used_svc = set(), set()

    # ---- addresses ----
    addr_lines = []
    for a in ir["addresses"]:
        new = _uniq(a["name"], used_addr, BUILTIN_ADDR)
        if new != a["name"]:
            out["warnings"].append("地址对象重名/保留名，已改名：%s -> %s" % (a["name"], new))
        addr_map[a["name"]] = new
        if a.get("type") == "group":
            addr_lines.append("address-group %s" % new)
            if a.get("desc"):
                addr_lines.append(" description %s" % _desc(a["desc"]))
            for m in a.get("members", []):
                addr_lines.append(" member %s" % addr_map.get(m, m))
            addr_lines.append(" exit")
        else:
            addr_lines.append("address %s" % new)
            if a.get("desc"):
                addr_lines.append(" description %s" % _desc(a["desc"]))
            for e in a.get("entries", []):
                k = e.get("kind")
                if k == "host":
                    addr_lines.append(" ip address %s" % e["ip"])
                elif k == "subnet":
                    try:
                        net = ipaddress.ip_network("%s/%s" % (e["ip"], e["prefix"]), strict=False)
                        addr_lines.append(" ip subnet %s/%s" % (net.network_address, net.prefixlen))
                    except Exception:
                        out["skipped"].append(("address", a["name"], "无法解析子网 %s" % e))
                elif k == "range":
                    addr_lines.append(" ip range %s %s" % (e["start"], e["end"]))
                elif k == "ipv6":
                    if e.get("prefix", 128) in (128, None):
                        addr_lines.append(" ipv6 address %s" % e["ip"])
                    else:
                        try:
                            net = ipaddress.ip_network("%s/%s" % (e["ip"], e["prefix"]), strict=False)
                            addr_lines.append(" ipv6 subnet %s/%s" % (net.network_address, net.prefixlen))
                        except Exception:
                            out["skipped"].append(("address", a["name"], "无法解析 IPv6 %s" % e))
            addr_lines.append(" exit")
        out["address_names"].add(new)
    out["address_lines"] = addr_lines

    # ---- services ----
    svc_lines = []
    for s in ir["services"]:
        new = _uniq(s["name"], used_svc, BUILTIN_SVC)
        if new != s["name"]:
            out["warnings"].append("服务对象重名/保留名，已改名：%s -> %s" % (s["name"], new))
        svc_map[s["name"]] = new
        if s.get("type") == "group":
            svc_lines.append("service-group %s" % new)
            if s.get("desc"):
                svc_lines.append(" description %s" % _desc(s["desc"]))
            for m in s.get("members", []):
                svc_lines.append(" member %s" % svc_map.get(m, m))
            svc_lines.append(" exit")
        else:
            svc_lines.append("service %s" % new)
            if s.get("desc"):
                svc_lines.append(" description %s" % _desc(s["desc"]))
            for e in s.get("entries", []):
                proto = e.get("proto")
                if proto in ("tcp", "udp"):
                    dst = e.get("dst") or [0, 65535]
                    src = e.get("src") or [0, 65535]
                    svc_lines.append(" %s dst-port %s %s src-port %s %s" % (proto, dst[0], dst[1], src[0], src[1]))
                elif proto == "icmp":
                    if e.get("icmp_type") is not None:
                        code = e.get("icmp_code") or [0, 0]
                        svc_lines.append(" icmp type %s code %s %s" % (e["icmp_type"], code[0], code[1]))
                    else:
                        svc_lines.append(" protocol 1")
                elif proto == "proto":
                    svc_lines.append(" protocol %s" % e.get("number", 0))
                else:
                    out["skipped"].append(("service", s["name"], "未知协议 %s" % proto))
            svc_lines.append(" exit")
        out["service_names"].add(new)
    out["service_lines"] = svc_lines

    # ---- NAT ----
    nat_lines = []
    nat_id = 1
    pool_names = set()
    for p in ir["nat"].get("pools", []):
        pool_names.add(p["name"])
        nat_lines.append("ip nat pool %s" % p["name"])
        nat_lines.append(" ip address %s %s" % (p["start"], p["end"]))
        nat_lines.append(" exit")

    def _ref_addr(name):
        if not name or name == "any":
            return "any"
        return addr_map.get(name, name)

    def _ref_svc(name):
        if not name or name == "any":
            return "any"
        return svc_map.get(name, name)

    for r in ir["nat"].get("source", []):
        if not r.get("if_out"):
            out["skipped"].append(("nat", r.get("desc") or "source-nat",
                                   "无法确定 ABT 出接口（源配置为域或接口名）"))
            continue
        trans = "interface" if r.get("trans") != "pool" else "pool %s" % r.get("pool", "")
        nat_lines.append("ip nat source %s %s %s %s %s %s" % (
            r["if_out"], _ref_addr(r.get("src")), _ref_addr(r.get("dst")),
            _ref_svc(r.get("service")), trans, nat_id))
        if r.get("desc"):
            nat_lines.append(" description %s" % _desc(r["desc"]))
        nat_lines.append(" exit")
        nat_id += 1
    for r in ir["nat"].get("destination", []):
        if not r.get("if_out"):
            out["skipped"].append(("nat", r.get("desc") or "destination-nat",
                                   "无法确定 ABT 出接口（源配置为域或接口名）"))
            continue
        nat_lines.append("ip nat destination %s %s %s %s pool %s %s" % (
            r["if_out"], _ref_addr(r.get("src")), _ref_addr(r.get("dst")),
            _ref_svc(r.get("service")), r.get("pool", ""), nat_id))
        if r.get("desc"):
            nat_lines.append(" description %s" % _desc(r["desc"]))
        nat_lines.append(" exit")
        nat_id += 1
    for r in ir["nat"].get("static", []):
        if not r.get("if_out"):
            out["skipped"].append(("nat", r.get("desc") or "static-nat", "无法确定 ABT 出接口"))
            continue
        nat_lines.append("ip nat static %s %s %s %s" % (
            r["if_out"], _ref_addr(r.get("local")), _ref_addr(r.get("global")), nat_id))
        nat_lines.append(" exit")
        nat_id += 1
    out["nat_lines"] = nat_lines
    out["counts"]["nat"] = sum(1 for ln in nat_lines if ln.startswith("ip nat source")
                               or ln.startswith("ip nat destination") or ln.startswith("ip nat static"))
    if out["counts"]["nat"]:
        out["warnings"].append("NAT 出接口沿用源配置命名，下发前请替换为 ABT 实际接口名（如 ge10）")

    # ---- policies ----
    lines = []
    pid = 1
    for p in ir["policies"]:
        srcs = [addr_map.get(x, x) for x in p.get("src", [])] or ["any"]
        dsts = [addr_map.get(x, x) for x in p.get("dst", [])] or ["any"]
        svcs = [svc_map.get(x, x) for x in p.get("services", [])] or ["any"]
        if p.get("apps") and not p.get("services") and not p.get("src") and not p.get("dst"):
            out["skipped"].append(("policy", p.get("name", ""),
                                   "应用控制规则（源/目的/服务均为 any，ABT 应用名不同）"))
            continue
        if p.get("time_range"):
            out["skipped"].append(("policy", p.get("name", ""),
                                   "引用时间段 %s，需人工确认 ABT 时间对象" % p["time_range"]))
            continue
        raw_src_zones = p.get("src_zones") or ["any"]
        raw_dst_zones = p.get("dst_zones") or ["any"]
        szs = [_zone(z) for z in raw_src_zones if str(z).strip().lower() != "local"]
        dzs = [_zone(z) for z in raw_dst_zones if str(z).strip().lower() != "local"]
        if not szs or not dzs:
            out["skipped"].append(("policy", p.get("name", ""),
                                   "local 域（设备自身流量），ABT 由接口服务管理"))
            continue
        if p.get("apps"):
            out["warnings"].append("规则 %s 的应用控制未映射，仅按地址/服务匹配" % p.get("name", ""))
        for sz in szs:
            for dz in dzs:
                lines.append("policy %s %s %s %s %s /any/ any always any %s %d" % (
                    sz, dz, srcs[0], dsts[0], svcs[0], p.get("action", "permit"), pid))
                for a in srcs[1:]:
                    lines.append(" source-address %s" % a)
                for a in dsts[1:]:
                    lines.append(" dest-address %s" % a)
                for s in svcs[1:]:
                    lines.append(" service %s" % s)
                lines.append(" description %s" % _desc(p.get("desc") or p.get("name") or "rule-%d" % pid))
                if p.get("log"):
                    lines.append(" log enable")
                lines.append(" enable")
                lines.append(" exit")
                out["policy_mapping"].append({"hw_rule": p.get("name", ""), "action": p.get("action", ""),
                                              "abt_policy_id": pid})
                pid += 1
    out["policy_lines"] = lines
    out["counts"]["policies"] = pid - 1

    for category, item, reason in out["skipped"]:
        ir["unsupported"].append({"category": category, "item": item, "reason": reason, "source": ""})

    out["counts"]["addresses"] = len([a for a in ir["addresses"] if a.get("type") != "group"])
    out["counts"]["address_entries"] = sum(len(a.get("entries", [])) for a in ir["addresses"])
    out["counts"]["services"] = len([s for s in ir["services"] if s.get("type") != "group"])
    out["counts"]["service_entries"] = sum(len(s.get("entries", [])) for s in ir["services"])
    return out


def _desc(text, limit=200):
    return str(text).replace("\r", " ").replace("\n", " ").strip()[:limit]
