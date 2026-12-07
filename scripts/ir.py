# -*- coding: utf-8 -*-
"""Intermediate representation (IR) shared by all vendor parsers and the ABT emitter.

Every parser returns an IR dict. The emitter never reads vendor syntax directly,
so adding a vendor means adding one parser module only.

IR schema
---------
{
  "vendor": "huawei_usg" | "cisco_asa" | "fortinet" | "paloalto" | "generic",
  "source": "<path>",
  "addresses": [
     {"name", "desc", "type": "object"|"group",
      "entries": [{"kind": "host|subnet|range|ipv6", ...}],
      "members": ["addr-name", ...]}          # only for type=group
  ],
  "services": [
     {"name", "desc", "type": "object"|"group",
      "entries": [{"proto": "tcp|udp|icmp|proto", "dst": [min,max], "src": [min,max],
                   "icmp_type": int, "icmp_code": [min,max], "number": int}],
      "members": ["svc-name", ...]}           # only for type=group
  ],
  "nat": {
     "source":      [{"if_out","src","dst","service","trans":"interface|pool",
                      "pool","desc"}],
     "destination": [{"if_out","src","dst","service","pool","desc"}],
     "static":      [{"if_out","local","global","desc"}],
     "pools":       [{"name","start","end"}]
  },
  "policies": [
     {"seq", "name", "desc", "src_zones": [], "dst_zones": [],
      "src": ["addr-name"], "dst": ["addr-name"], "services": ["svc-name"],
      "action": "permit|deny", "log": bool, "apps": [], "time_range": ""}
  ],
  "unsupported": [{"category","item","reason","source"}],
  "context": {"interfaces": [...], "zones": [...], "routes": [...]}
}
"""
import re
from collections import Counter

CATEGORIES = [
    ("address", "地址对象/地址组"),
    ("service", "服务对象/服务组"),
    ("nat", "NAT 策略"),
    ("policy", "控制策略"),
]
CATEGORY_KEYS = [k for k, _ in CATEGORIES]
CATEGORY_ALIASES = {
    "address": "address", "地址": "address", "地址对象": "address", "地址组": "address",
    "service": "service", "服务": "service", "服务对象": "service", "服务组": "service",
    "nat": "nat", "nat策略": "nat", "nat policy": "nat",
    "policy": "policy", "策略": "policy", "控制策略": "policy", "安全策略": "policy",
    "all": "all", "全部": "all", "所有": "all",
}


def new_ir(vendor, source):
    return {
        "vendor": vendor,
        "source": source,
        "addresses": [],
        "services": [],
        "nat": {"source": [], "destination": [], "static": [], "pools": []},
        "policies": [],
        "unsupported": [],
        "context": {"interfaces": [], "zones": [], "routes": []},
    }


def add_unsupported(ir, category, item, reason, source=""):
    ir["unsupported"].append(
        {"category": category, "item": str(item), "reason": reason, "source": str(source)[:200]}
    )


def finalize(ir):
    aux_addr = [a for a in ir["addresses"] if a["name"].startswith("XLAT-")]
    aux_svc = [s for s in ir["services"]
               if s["name"].startswith(("XLAT-", "HW-")) or s["name"] == "snmptrap"]
    ir["stats"] = {
        "addresses": len([a for a in ir["addresses"] if a.get("type") != "group"]),
        "address_groups": len([a for a in ir["addresses"] if a.get("type") == "group"]),
        "address_entries": sum(len(a.get("entries", [])) for a in ir["addresses"]),
        "aux_addresses": len(aux_addr),
        "aux_address_entries": sum(len(a.get("entries", [])) for a in aux_addr),
        "services": len([s for s in ir["services"] if s.get("type") != "group"]),
        "service_groups": len([s for s in ir["services"] if s.get("type") == "group"]),
        "service_entries": sum(len(s.get("entries", [])) for s in ir["services"]),
        "aux_services": len(aux_svc),
        "aux_service_entries": sum(len(s.get("entries", [])) for s in aux_svc),
        "nat_rules": sum(len(v) for k, v in ir["nat"].items() if k != "pools"),
        "nat_pools": len(ir["nat"].get("pools", [])),
        "policies": len(ir["policies"]),
        "policy_actions": dict(Counter(p.get("action", "") for p in ir["policies"])),
        "unsupported": len(ir["unsupported"]),
    }
    return ir


def normalize_category(value):
    v = str(value).strip().lower()
    return CATEGORY_ALIASES.get(v, v)


def parse_categories(text):
    """'1,3' / 'address,policy' / '全部' -> ['address','policy']"""
    if not text:
        return []
    if normalize_category(text) == "all":
        return list(CATEGORY_KEYS)
    out = []
    for part in re.split(r"[,，、\s]+", text.strip()):
        if not part:
            continue
        c = normalize_category(part)
        if c.isdigit():
            idx = int(c) - 1
            if 0 <= idx < len(CATEGORIES):
                c = CATEGORIES[idx][0]
        if c == "all":
            return list(CATEGORY_KEYS)
        if c in CATEGORY_KEYS and c not in out:
            out.append(c)
    return out


def menu_text(ir):
    s = ir.get("stats", {})
    addr_total = s.get("addresses", 0) + s.get("address_groups", 0)
    svc_total = s.get("services", 0) + s.get("service_groups", 0)
    return "\n".join([
        "请勾选要翻译的类别（可多选）：",
        "  [ ] 1. 地址对象/地址组    （%d 个对象 / %d 条）" % (addr_total, s.get("address_entries", 0)),
        "  [ ] 2. 服务对象/服务组    （%d 个对象 / %d 条）" % (svc_total, s.get("service_entries", 0)),
        "  [ ] 3. NAT 策略           （%d 条）" % s.get("nat_rules", 0),
        "  [ ] 4. 控制策略           （%d 条）" % s.get("policies", 0),
        "  [ ] 5. 全部（1-4）",
        "",
        "回复示例：1,2,4   或   全部",
    ])
