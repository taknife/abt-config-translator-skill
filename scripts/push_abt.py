# -*- coding: utf-8 -*-
"""Push generated ABT CLI files to a firewall (optional, explicit apply only).

Credentials come from environment variables or flags; nothing is written to disk.

    FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** python push_abt.py --file out/01-address-objects.txt

    python push_abt.py --file out/abt-full-config.txt --apply --save
"""
import argparse
import os
import re
import sys
import time


def load_paramiko():
    try:
        import paramiko
        return paramiko
    except Exception:
        sys.stderr.write("需要 paramiko：pip install paramiko\n")
        return None


def connect(host, port, user, password):
    paramiko = load_paramiko()
    if not paramiko:
        raise SystemExit(1)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(hostname=host, port=port, username=user, password=password,
              timeout=20, banner_timeout=30, auth_timeout=30,
              look_for_keys=False, allow_agent=False)
    ch = c.invoke_shell(width=400, height=200)
    ch.settimeout(0.5)
    return c, ch


def read_until_quiet(ch, quiet=1.0, max_wait=60):
    buf = b""
    start = last = time.time()
    while time.time() - start < max_wait:
        try:
            data = ch.recv(65535)
            if data:
                buf += data
                last = time.time()
                continue
        except Exception:
            pass
        if time.time() - last > quiet:
            break
        time.sleep(0.02)
    return buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True, help="CLI file, one command per line")
    ap.add_argument("--host", default=os.environ.get("FW_HOST", ""))
    ap.add_argument("--user", default=os.environ.get("FW_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("FW_PWD", ""))
    ap.add_argument("--port", type=int, default=int(os.environ.get("FW_PORT", "22")))
    ap.add_argument("--chunk", type=int, default=40)
    ap.add_argument("--apply", action="store_true", help="really send (default: dry run)")
    ap.add_argument("--save", action="store_true", help="run save config after push")
    args = ap.parse_args()

    lines = [ln.strip() for ln in open(args.file, encoding="utf-8") if ln.strip()]
    if not lines:
        raise SystemExit("empty file")
    if not args.apply:
        print("dry-run: %d commands; add --apply to send" % len(lines))
        for ln in lines[:20]:
            print("  " + ln)
        return 0
    if not (args.host and args.password):
        raise SystemExit("缺少测试机地址：请先向用户确认本次要连的 IP/账号（--host/--password 或 FW_HOST/FW_PWD），不要使用默认地址")

    c, ch = connect(args.host, args.port, args.user, args.password)
    read_until_quiet(ch, 1.0, 20)
    for cmd in ("en", "terminal length 0", "system-view"):
        ch.send(cmd + "\r")
        read_until_quiet(ch, 1.0, 20)

    err_re = re.compile(r"^\s*(%.*|Error:.*)$", re.M)
    bad = 0
    for i in range(0, len(lines), args.chunk):
        part = lines[i:i + args.chunk]
        ch.send("".join(x + "\r" for x in part))
        buf = read_until_quiet(ch, 0.9, 120).decode("utf-8", "replace")
        errors = [m.group(1).strip() for m in err_re.finditer(buf)]
        if errors:
            bad += len(errors)
            print("[!] batch %d: %s" % (i, errors[:5]))
        print("%d/%d" % (min(i + args.chunk, len(lines)), len(lines)), flush=True)
    if args.save:
        ch.send("save config\r")
        print(read_until_quiet(ch, 2.0, 120).decode("utf-8", "replace")[-200:])
    ch.send("end\r")
    ch.close()
    c.close()
    print("errors:", bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
