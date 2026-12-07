# -*- coding: utf-8 -*-
"""ABT config translator CLI.

    python abt_translate.py analyze   <config> [--vendor auto] [--out DIR]
    python abt_translate.py translate <config> --categories 1,2,4 [--out DIR]
    python abt_translate.py menu      <config>

Exit codes: 0 ok, 2 needs category selection, 1 error.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import emit_abt
import parsers
import report
import validate_abt
from ir import CATEGORIES, finalize, menu_text, parse_categories


def read_text(path):
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def load_ir(path, vendor=None):
    text = read_text(path)
    ir = parsers.parse(text, path, vendor=None if vendor in (None, "auto") else vendor)
    return finalize(ir), text


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def inventory_md(ir):
    s = ir["stats"]
    lines = ["# 配置盘点：%s" % parsers.LABELS.get(ir["vendor"], ir["vendor"]), ""]
    lines += ["| 类别 | 数量 |", "|---|---|",
              "| 地址对象 | %d |" % s["addresses"],
              "| 地址组 | %d |" % s["address_groups"],
              "| 地址条目 | %d |" % s["address_entries"],
              "| 服务对象 | %d |" % s["services"],
              "| 服务组 | %d |" % s["service_groups"],
              "| 服务条目 | %d |" % s["service_entries"],
              "| NAT 规则 | %d |" % s["nat_rules"],
              "| NAT 地址池 | %d |" % s["nat_pools"],
              "| 控制策略 | %d |" % s["policies"],
              ""]
    if ir["policies"]:
        acts = {}
        for p in ir["policies"]:
            acts[p.get("action", "")] = acts.get(p.get("action", ""), 0) + 1
        lines.append("策略动作：%s" % acts)
        lines.append("")
    if ir["unsupported"]:
        lines.append("## 解析阶段发现的不可翻译项")
        for u in ir["unsupported"][:50]:
            lines.append("- [%s] %s：%s" % (u["category"], u["item"], u["reason"]))
        lines.append("")
    if ir["context"].get("zones"):
        lines.append("## 源配置安全域")
        for z in ir["context"]["zones"]:
            lines.append("- %s（接口：%s）" % (z["name"], ", ".join(z.get("interfaces", [])) or "无"))
    return "\n".join(lines)


def do_analyze(args):
    ir, text = load_ir(args.config, args.vendor)
    out = args.out or "abt-translate-out"
    os.makedirs(out, exist_ok=True)
    write(os.path.join(out, "intermediate.json"), json.dumps(ir, ensure_ascii=False, indent=1))
    write(os.path.join(out, "inventory.md"), inventory_md(ir))
    menu = menu_text(ir)
    write(os.path.join(out, "menu.txt"), menu)
    print("厂商：%s" % parsers.LABELS.get(ir["vendor"], ir["vendor"]))
    print("盘点：地址 %d 个 / 服务 %d 个 / NAT %d 条 / 策略 %d 条" % (
        ir["stats"]["addresses"] + ir["stats"]["address_groups"],
        ir["stats"]["services"] + ir["stats"]["service_groups"],
        ir["stats"]["nat_rules"], ir["stats"]["policies"]))
    print("")
    print(menu)
    print("")
    print("AWAITING_CATEGORY_SELECTION")
    return 2


def do_translate(args):
    ir, text = load_ir(args.config, args.vendor)
    selected = parse_categories(args.categories)
    if not selected:
        print(menu_text(ir))
        print("AWAITING_CATEGORY_SELECTION")
        return 2
    if "policy" in selected and args.auto_deps:
        for dep in ("address", "service"):
            if dep not in selected:
                selected.append(dep)
    out = args.out or "abt-translate-out"
    os.makedirs(out, exist_ok=True)

    result = emit_abt.emit(ir, selected)
    files = {}
    order = [("address", "01-address-objects.txt", result["address_lines"], "地址对象/地址组"),
             ("service", "02-service-objects.txt", result["service_lines"], "服务对象/服务组"),
             ("nat", "03-nat-policies.txt", result["nat_lines"], "NAT 策略"),
             ("policy", "04-control-policies.txt", result["policy_lines"], "控制策略")]
    combined = []
    for key, fname, lines, desc in order:
        if key in selected:
            write(os.path.join(out, fname), "\n".join(lines))
            files[fname] = desc
            combined.extend(lines)

    validation = validate_abt.validate(result["address_lines"], result["service_lines"],
                                       result["policy_lines"], result["nat_lines"])
    write(os.path.join(out, "validation.txt"), json.dumps(validation, ensure_ascii=False, indent=1))
    files["validation.txt"] = "引用校验结果（JSON）"

    write(os.path.join(out, "abt-full-config.txt"), "\n".join(combined))
    files["abt-full-config.txt"] = "全部所选类别的合并配置（按对象→NAT→策略顺序）"
    files["intermediate.json"] = "解析后的中间格式（可复用/可改）"
    files["inventory.md"] = "源配置盘点"
    files["menu.txt"] = "类别菜单文本"
    files["translation-report.md"] = "本翻译报告"

    if result["policy_mapping"]:
        import csv
        with open(os.path.join(out, "policy-mapping.csv"), "w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["hw_rule", "action", "abt_policy_id"])
            w.writeheader()
            w.writerows(result["policy_mapping"])
        files["policy-mapping.csv"] = "源规则 → ABT 策略 ID 对照"

    report_text = report.build_report(ir, selected, result, validation, files, args.config)
    write(os.path.join(out, "translation-report.md"), report_text)
    write(os.path.join(out, "intermediate.json"), json.dumps(ir, ensure_ascii=False, indent=1))

    print("已生成：%s" % out)
    print("  地址对象 %d、服务对象 %d、NAT %d、策略 %d" % (
        result["counts"].get("addresses", 0), result["counts"].get("services", 0),
        result["counts"].get("nat", 0), result["counts"].get("policies", 0)))
    print("  校验：%s" % ("通过" if validation["ok"] else "存在缺失引用，见 validation.txt"))
    if ir["unsupported"]:
        print("  未翻译/降级：%d 项（见报告第 3 节）" % len(ir["unsupported"]))
    print("  报告：%s" % os.path.join(out, "translation-report.md"))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Translate firewall configs to ABT CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("analyze", "translate", "menu"):
        p = sub.add_parser(name)
        p.add_argument("config")
        p.add_argument("--vendor", default="auto",
                       help="auto | huawei_usg | cisco_asa | fortinet | paloalto")
        p.add_argument("--out", default=None)
        if name == "translate":
            p.add_argument("--categories", default="",
                           help="1,2,3,4 / 地址对象,服务对象 / 全部")
            p.add_argument("--no-auto-deps", dest="auto_deps", action="store_false")
            p.set_defaults(auto_deps=True)
    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        return do_analyze(args)
    if args.cmd == "menu":
        ir, _ = load_ir(args.config, args.vendor)
        print(menu_text(ir))
        return 0
    return do_translate(args)


if __name__ == "__main__":
    sys.exit(main())
