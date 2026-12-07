# -*- coding: utf-8 -*-
"""Vendor parser registry."""
from . import cisco_asa, fortinet, huawei_usg, paloalto

PARSERS = {
    huawei_usg.VENDOR: huawei_usg,
    cisco_asa.VENDOR: cisco_asa,
    fortinet.VENDOR: fortinet,
    paloalto.VENDOR: paloalto,
}

LABELS = {
    "huawei_usg": "华为 USG / VRP",
    "cisco_asa": "Cisco ASA",
    "fortinet": "Fortinet FortiGate",
    "paloalto": "Palo Alto PAN-OS",
    "unknown": "未识别厂商",
}


def detect_vendor(text):
    best, best_score = "unknown", 0
    for key, mod in PARSERS.items():
        try:
            ok = mod.detect(text)
        except Exception:
            ok = False
        if ok:
            score = sum(1 for token in _signature(key) if token in text)
            if score > best_score:
                best, best_score = key, score
    return best


def _signature(vendor):
    return {
        "huawei_usg": ("security-policy", "ip address-set", "ip service-set", "firewall zone"),
        "cisco_asa": ("object network", "access-list", "nat (inside,outside)", "access-group"),
        "fortinet": ("config firewall address", "set srcintf", "set dstintf", "config firewall policy"),
        "paloalto": ("set address ", "set rulebase security rules", "set service "),
    }.get(vendor, ())


def parse(text, source="", vendor=None):
    vendor = vendor or detect_vendor(text)
    if vendor in PARSERS:
        return PARSERS[vendor].parse(text, source)
    from ir import add_unsupported, new_ir
    ir = new_ir("unknown", source)
    add_unsupported(ir, "all", "整个配置文件",
                    "未能识别厂商语法（支持：华为 USG、Cisco ASA、FortiGate、Palo Alto）")
    return ir
