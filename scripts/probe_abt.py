# -*- coding: utf-8 -*-
"""Probe an ABT firewall: version, counts, running-config baseline, syntax samples.

    FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** python probe_abt.py --out device-baseline
"""
import argparse
import json
import os
import re
import sys

from push_abt import connect, read_until_quiet


def run(ch, cmd, quiet=1.5, wait=180):
    ch.send(cmd + "\r")
    return read_until_quiet(ch, quiet, wait).decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("FW_HOST", ""))
    ap.add_argument("--user", default=os.environ.get("FW_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("FW_PWD", ""))
    ap.add_argument("--port", type=int, default=int(os.environ.get("FW_PORT", "22")))
    ap.add_argument("--out", default="device-baseline")
    args = ap.parse_args()
    if not (args.host and args.password):
        raise SystemExit("缺少测试机地址：请先向用户确认本次要连的 IP/账号（--host/--password 或 FW_HOST/FW_PWD），不要使用默认地址")

    os.makedirs(args.out, exist_ok=True)
    c, ch = connect(args.host, args.port, args.user, args.password)
    read_until_quiet(ch, 1.0, 20)
    for cmd in ("en", "terminal length 0"):
        ch.send(cmd + "\r")
        read_until_quiet(ch, 1.0, 20)

    outputs = {}
    for cmd, fname in [("show version", "version.txt"), ("show address", "address.txt"),
                       ("show service", "service.txt"), ("show policy config", "policy.txt"),
                       ("show running-config", "running-config.txt")]:
        text = run(ch, cmd, quiet=2.0, wait=240)
        outputs[cmd] = text
        open(os.path.join(args.out, fname), "w", encoding="utf-8").write(text)
        print("captured %-22s %d bytes" % (cmd, len(text)))

    ch.send("end\r")
    ch.close()
    c.close()

    version = outputs.get("show version", "")
    model = ""
    m = re.search(r"Model\s*:\s*(\S+)", version)
    if m:
        model = m.group(1)
    ver = ""
    m = re.search(r"V(\d+\.\d+)", version)
    if m:
        ver = m.group(1)

    conf = outputs.get("show running-config", "")
    samples = {}
    for key, prefix in (("address", "address "), ("address_group", "address-group "),
                        ("service", "service "), ("service_group", "service-group "),
                        ("policy", "policy "), ("nat", "ip nat ")):
        lines = [ln.strip() for ln in conf.splitlines() if ln.strip().startswith(prefix)]
        samples[key] = lines[:3]
    zones = re.findall(r"^zone (\S+)", conf, re.M)

    profile = {
        "host": args.host, "model": model, "version": ver,
        "address_objects": len(set(re.findall(r"^address (\S+)\s*$", conf, re.M))),
        "address_groups": len(set(re.findall(r"^address-group (\S+)\s*$", conf, re.M))),
        "service_objects": len(set(re.findall(r"^service (\S+)\s*$", conf, re.M))),
        "policies": len(re.findall(r"^policy .+\b(?:permit|deny)\s+\d+\s*$", conf, re.M)),
        "zones": zones,
        "samples": samples,
        "files": sorted(os.listdir(args.out)),
    }
    open(os.path.join(args.out, "device-profile.json"), "w", encoding="utf-8").write(
        json.dumps(profile, ensure_ascii=False, indent=1))

    print("\n型号：%s  版本：V%s" % (model or "?", ver or "?"))
    print("对象：地址 %d / 地址组 %d / 服务 %d / 策略 %d" % (
        profile["address_objects"], profile["address_groups"],
        profile["service_objects"], profile["policies"]))
    print("安全域：%s" % (", ".join(zones) or "无"))
    print("基线已保存：%s" % os.path.abspath(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
