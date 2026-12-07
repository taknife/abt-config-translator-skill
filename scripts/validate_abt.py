# -*- coding: utf-8 -*-
"""Validate emitted ABT CLI references."""
import re

BUILTIN_ADDR = {"any", "private", "ChinaUnicom", "ChinaTelecom", "ChinaEducation", "ChinaMobile"}
BUILTIN_SVC = {
    "any", "ah", "aol", "bgp", "bootpc", "bootps", "daytime", "dhcp", "dns", "discard", "esp",
    "finger", "ftp", "gopher", "gre", "h323", "hostname", "http", "https", "icmp", "icmpv6",
    "igmp", "ike", "imap", "irc", "l2tp", "ldap", "mysql", "netmeeting", "netbios-dgm",
    "netbios-ns", "netbios-ssn", "nfs", "nntp", "ntp", "ospf", "ping", "pop2", "pop3", "pptp",
    "smtp", "snmp", "snmp-trap", "snmptrap", "ssh", "syslog", "telnet", "tftp", "tcp", "udp",
}


def validate(address_lines, service_lines, policy_lines, nat_lines):
    addr = set(BUILTIN_ADDR)
    svc = set(BUILTIN_SVC)
    pools = set()
    for ln in address_lines:
        m = re.match(r"^(?:address|address-group) (\S+)$", ln)
        if m:
            addr.add(m.group(1))
    for ln in service_lines:
        m = re.match(r"^(?:service|service-group) (\S+)$", ln)
        if m:
            svc.add(m.group(1))
    for ln in nat_lines:
        m = re.match(r"^ip nat pool (\S+)$", ln)
        if m:
            pools.add(m.group(1))

    missing_addr, missing_svc, missing_pool = set(), set(), set()
    for ln in policy_lines:
        s = ln.strip()
        if s.startswith("policy "):
            t = s.split()
            if len(t) >= 6:
                for a in (t[3], t[4]):
                    if a not in addr:
                        missing_addr.add(a)
                if t[5] not in svc:
                    missing_svc.add(t[5])
        elif s.startswith("source-address "):
            a = s[len("source-address "):]
            if a not in addr:
                missing_addr.add(a)
        elif s.startswith("dest-address "):
            a = s[len("dest-address "):]
            if a not in addr:
                missing_addr.add(a)
        elif s.startswith("service ") and not s.startswith("service-group "):
            a = s[len("service "):]
            if a not in svc:
                missing_svc.add(a)
    for ln in nat_lines:
        s = ln.strip()
        if s.startswith("ip nat source "):
            t = s.split()
            # ip nat source <if> <src> <dst> <svc> <trans> [pool <name>] <id>
            if len(t) >= 8:
                for a in (t[4], t[5]):
                    if a != "any" and a not in addr:
                        missing_addr.add(a)
                if t[6] != "any" and t[6] not in svc:
                    missing_svc.add(t[6])
                if t[7] == "pool" and len(t) >= 9 and t[8] not in pools:
                    missing_pool.add(t[8])
        elif s.startswith("ip nat destination "):
            t = s.split()
            # ip nat destination <if> <src> <dst> <svc> pool <name> <id>
            if len(t) >= 9:
                for a in (t[4], t[5]):
                    if a != "any" and a not in addr:
                        missing_addr.add(a)
                if t[6] != "any" and t[6] not in svc:
                    missing_svc.add(t[6])
                if t[8] not in pools:
                    missing_pool.add(t[8])
        elif s.startswith("ip nat static "):
            t = s.split()
            # ip nat static <if> <local> <global> <id>
            if len(t) >= 6:
                for a in (t[4], t[5]):
                    if a != "any" and a not in addr:
                        missing_addr.add(a)

    ok = not (missing_addr or missing_svc or missing_pool)
    return {
        "ok": ok,
        "missing_addresses": sorted(missing_addr),
        "missing_services": sorted(missing_svc),
        "missing_pools": sorted(missing_pool),
        "address_count": len(addr),
        "service_count": len(svc),
    }
