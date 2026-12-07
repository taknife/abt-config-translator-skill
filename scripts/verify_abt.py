# -*- coding: utf-8 -*-
"""ABT syntax smoke test on a real device: create 1 address + 1 service + 1 policy,
verify with show commands, then clean up.

    FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** python verify_abt.py --out device-baseline
"""
import argparse
import os
import re
import sys
import time

from push_abt import connect, read_until_quiet

ADDR = "ABT-SMOKE-A"
SVC = "ABT-SMOKE-S"
PATTERN_ERR = re.compile(r"^\s*(%.*|Error:.*)$", re.M)


def send(ch, cmd, quiet=0.8, wait=60):
    ch.send(cmd + "\r")
    return read_until_quiet(ch, quiet, wait).decode("utf-8", "replace")


def errors(text):
    return [m.group(1).strip() for m in PATTERN_ERR.finditer(text)]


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
    send(ch, "en")
    send(ch, "terminal length 0")
    send(ch, "system-view")

    log = []
    failed = []

    def step(cmd, expect_ok=True):
        out = send(ch, cmd)
        errs = errors(out)
        log.append({"cmd": cmd, "errors": errs, "output": out[-500:]})
        if expect_ok and errs:
            failed.append((cmd, errs))
        return out

    # choose a free policy id
    pid = 65000
    while pid < 65010:
        out = send(ch, "show policy config %d" % pid)
        if "permit %d" % pid not in out:
            break
        pid += 1

    step("address %s" % ADDR)
    step(" ip address 198.51.100.1")
    step(" ip range 198.51.100.10 198.51.100.20")
    step(" exit")
    step("service %s" % SVC)
    step(" tcp dst-port 8080 8080 src-port 0 65535")
    step(" udp dst-port 5353 5353 src-port 0 65535")
    step(" icmp type 8 code 0 0")
    step(" exit")
    step("policy any any %s %s %s /any/ any always any permit %d" % (ADDR, ADDR, SVC, pid))
    step(" description abt-skill-smoke")
    step(" log enable")
    step(" exit")
    step(" end")

    addr_out = send(ch, "show address %s" % ADDR)
    svc_out = send(ch, "show service %s" % SVC)
    pol_out = send(ch, "show policy config %d" % pid)
    checks = {
        "address": "198.51.100.1" in addr_out,
        "service": "8080" in svc_out,
        "policy": ("permit %d" % pid) in pol_out,
    }

    send(ch, "system-view")
    step("no policy %d" % pid)
    step("no address %s" % ADDR)
    step("no service %s" % SVC)
    step("end")
    cleanup = {
        "policy": "permit %d" % pid not in send(ch, "show policy config %d" % pid),
        "address": "Name:" not in send(ch, "show address %s" % ADDR),
        "service": "Name:" not in send(ch, "show service %s" % SVC),
    }

    ch.close()
    c.close()

    ok = all(checks.values()) and all(cleanup.values()) and not failed
    report = ["# ABT 设备语法验证", "",
              "| 项 | 值 |", "|---|---|",
              "| 设备 | %s |" % args.host,
              "| 时间 | %s |" % time.strftime("%Y-%m-%d %H:%M:%S"),
              "| 结果 | %s |" % ("通过" if ok else "失败"),
              "| 测试策略 ID | %d |" % pid, "",
              "## 校验", "",
              "| 对象 | 结果 |", "|---|---|"]
    for k, v in checks.items():
        report.append("| 创建并 show 到 %s | %s |" % (k, "是" if v else "否"))
    for k, v in cleanup.items():
        report.append("| 清理 %s | %s |" % (k, "是" if v else "否"))
    if failed:
        report += ["", "## 失败命令", ""]
        for cmd, errs in failed:
            report.append("- `%s` → %s" % (cmd, "; ".join(errs)))
        report += ["", "下一步：用 `probe_abt.py` 抓 `show running-config` 对照真实语法，",
                   "更新 `scripts/emit_abt.py` 与 `references/abt-cli.md` 后重试；",
                   "仍无法确定时向用户索取该型号的命令行配置手册。"]
    open(os.path.join(args.out, "device-verification.md"), "w", encoding="utf-8").write("\n".join(report))

    print("checks:", checks)
    print("cleanup:", cleanup)
    print("RESULT:", "PASS" if ok else "FAIL")
    print("report:", os.path.join(args.out, "device-verification.md"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
