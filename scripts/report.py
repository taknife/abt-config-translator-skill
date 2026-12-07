# -*- coding: utf-8 -*-
"""Generate the Markdown translation report."""
import time

from parsers import LABELS

METHODS = {
    "address": [
        "主机地址（host / `address N ip 0` / `host x.x.x.x`）→ `ip address x.x.x.x`",
        "子网/掩码（`mask`、`/24`、`ip-netmask`）→ `ip subnet x.x.x.x/24`，自动换算网络地址",
        "地址范围（`range`、`start-ip/end-ip`）→ `ip range 起始 结束`",
        "IPv6（`ipv6 address` / `ipv6 subnet`）按前缀长度区分主机与网段",
        "地址组 → `address-group` + `member`；策略里直写的 IP 自动生成 `XLAT-` 辅助对象",
    ],
    "service": [
        "TCP/UDP 端口（单端口、范围）→ `tcp|udp dst-port 最小 最大 src-port 最小 最大`",
        "华为省略 source-port 时补 `0 65535`（Any），语义不变",
        "ICMP 无类型 → `protocol 1`；带类型 → `icmp type X code Y Z`",
        "整协议（`protocol tcp/udp`、IP 协议号）→ `protocol 6/17/<号>`",
        "服务组 → `service-group` + `member`；内置同名服务（icmp/snmp/syslog 等）直接复用",
    ],
    "nat": [
        "源 NAT（easy-ip / 出接口转换）→ `ip nat source 出接口 源 目的 服务 interface <ID>`",
        "源 NAT 地址池 → 先 `ip nat pool`，再 `ip nat source ... pool <池名> <ID>`",
        "目的 NAT / 端口映射 → `ip nat destination 出接口 源 公网地址 服务 pool <池名> <ID>`",
        "静态 1:1 → `ip nat static 出接口 内部地址 公网地址 <ID>`",
        "源配置只给了安全域、无法确定出接口时，列为未翻译并提示人工指定接口",
    ],
    "policy": [
        "按源配置顺序生成策略 ID（ABT 按 ID 升序匹配，保持原优先级）",
        "无安全域 → `policy any any`；trust/untrust/dmz/inside/outside 映射到 ABT 域",
        "一条规则含多个源/目的域时，拆成多条 ABT 策略（域对笛卡尔积）",
        "local 域（设备自身流量）不翻译，ABT 由接口 service-manage 管控",
        "多地址/多服务：主策略行用第一个，其余用 `source-address`/`dest-address`/`service` 追加",
        "日志（policy/session logging、logtraffic）→ `log enable`",
    ],
}


def build_report(ir, selected, result, validation, files, source_label=""):
    stats = ir.get("stats", {})
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    labels = {"address": "地址对象/地址组", "service": "服务对象/服务组",
              "nat": "NAT 策略", "policy": "控制策略"}
    addr_src = stats.get("addresses", 0) + stats.get("address_groups", 0) - stats.get("aux_addresses", 0)
    addr_src_entries = stats.get("address_entries", 0) - stats.get("aux_address_entries", 0)
    svc_src = stats.get("services", 0) + stats.get("service_groups", 0) - stats.get("aux_services", 0)
    svc_src_entries = stats.get("service_entries", 0) - stats.get("aux_service_entries", 0)
    out = []
    A = out.append
    A("# %s → ABT 防火墙配置翻译报告" % LABELS.get(ir["vendor"], ir["vendor"]))
    A("")
    A("| 项 | 值 |")
    A("|---|---|")
    A("| 源配置文件 | `%s` |" % (source_label or ir.get("source", "")))
    A("| 源厂商/语法 | %s |" % LABELS.get(ir["vendor"], ir["vendor"]))
    A("| 生成时间 | %s |" % now)
    A("| 勾选类别 | %s |" % "、".join(labels.get(c, c) for c in selected))
    A("| 生成方式 | ABT 配置翻译 skill（自动解析 + 生成 + 校验） |")
    A("")

    A("## 1. 翻译总量")
    A("")
    A("| 类别 | 源配置 | ABT 生成 | 未翻译/降级 |")
    A("|---|---|---|---|")
    A("| 地址对象/地址组 | %d 个 / %d 条 | %d 个 / %d 条 | %d |" % (
        addr_src, addr_src_entries,
        result["counts"].get("addresses", 0), result["counts"].get("address_entries", 0),
        len([u for u in ir["unsupported"] if u["category"] == "address"])))
    A("| 服务对象/服务组 | %d 个 / %d 条 | %d 个 / %d 条 | %d |" % (
        svc_src, svc_src_entries,
        result["counts"].get("services", 0), result["counts"].get("service_entries", 0),
        len([u for u in ir["unsupported"] if u["category"] == "service"])))
    A("| NAT 策略 | %d 条 | %d 条 | %d |" % (
        stats.get("nat_rules", 0), result["counts"].get("nat", 0),
        len([u for u in ir["unsupported"] if u["category"] == "nat"])))
    A("| 控制策略 | %d 条 | %d 条 | %d |" % (
        stats.get("policies", 0), result["counts"].get("policies", 0),
        len([u for u in ir["unsupported"] if u["category"] == "policy"])))
    if result["counts"].get("policies", 0) > stats.get("policies", 0):
        A("")
        A("> 策略条数增加是因为源配置中一条规则含多个安全域，按域对拆分成了多条 ABT 策略。")
    A("")

    A("## 2. 翻译方法")
    for idx, cat in enumerate(selected, 1):
        A("")
        A("### 2.%d %s" % (idx, labels.get(cat, cat)))
        for line in METHODS.get(cat, []):
            A("- %s" % line)
        sample = {"address": result["address_lines"], "service": result["service_lines"],
                  "nat": result["nat_lines"], "policy": result["policy_lines"]}.get(cat, [])
        sample = [x for x in sample if not x.strip().startswith(("exit", "enable"))][:6]
        if sample:
            A("")
            A("生成结果示例：")
            A("```")
            for x in sample:
                A(x)
            A("```")

    A("")
    A("## 3. 无法翻译 / 降级项")
    A("")
    items = [u for u in ir["unsupported"] if u["category"] in selected + ["all"]]
    if not items:
        A("无。所选类别全部完成一对一翻译。")
    else:
        A("| 类别 | 对象/规则 | 原因 | 建议 |")
        A("|---|---|---|---|")
        for u in items:
            A("| %s | %s | %s | %s |" % (u["category"], u["item"], u["reason"], _suggest(u)))

    A("")
    A("## 4. 校验结果")
    A("")
    if validation["ok"]:
        A("通过：策略/NAT 引用的地址对象、服务对象、NAT 地址池均已在本文件中定义。")
    else:
        A("**存在未解析引用**，需先补齐对象或确认目标设备上已有：")
        if validation["missing_addresses"]:
            A("- 缺失地址对象：%s" % "、".join(validation["missing_addresses"]))
        if validation["missing_services"]:
            A("- 缺失服务对象：%s" % "、".join(validation["missing_services"]))
        if validation["missing_pools"]:
            A("- 缺失 NAT 地址池：%s" % "、".join(validation["missing_pools"]))
    if result.get("warnings"):
        A("")
        A("其他提示：")
        for w in result["warnings"]:
            A("- %s" % w)

    A("")
    A("## 5. 产物文件")
    A("")
    A("| 文件 | 内容 |")
    A("|---|---|")
    for name, desc in files.items():
        A("| `%s` | %s |" % (name, desc))

    A("")
    A("## 6. 下发与回滚")
    A("")
    A("1. 登录 ABT：`ssh admin@<设备IP>`，`en` → `system-view`")
    A("2. 先下发对象文件，再下发策略文件；每条命令可整段粘贴")
    A("3. 核对：`show address`、`show service`、`show policy config`")
    A("4. 确认无误后 `save config`")
    A("")
    A("回滚（按生成顺序反向删除）：")
    A("```")
    A("system-view")
    A("no policy <ID>        # 策略 ID 见 mapping.csv")
    A("no ip nat source <ID> / no ip nat destination <ID> / no ip nat static <ID>")
    A("no address <名称> / no address-group <名称>")
    A("no service <名称> / no service-group <名称>")
    A("```")
    A("")

    A("## 7. 假设与限制")
    A("")
    A("- 策略按源配置顺序分配 ID；若目标设备已有策略，请先规划起始 ID 或删除旧策略。")
    A("- 本报告只覆盖勾选的类别；接口、路由、安全域绑定、管理员、SNMP、VPN 等不在本次范围。")
    A("- 源配置中的密码/密钥一律不迁移，需要在 ABT 上重新设置。")
    A("- 安全域策略要生效，ABT 侧必须先把接口绑定到对应安全域。")
    A("- 源配置引用的应用（application）与 AV/IPS profile 若无法一一对应，会列入第 3 节。")
    return "\n".join(out)


def _suggest(u):
    cat, reason = u["category"], u["reason"]
    if cat == "policy" and "local" in reason:
        return "用接口 service-manage / SNMP 配置实现"
    if cat == "nat" and "出接口" in reason:
        return "人工指定出接口后补 `ip nat ...`"
    if cat == "service" and "未定义" in reason:
        return "在 ABT 上补建同名服务对象"
    if cat == "policy" and "应用" in reason:
        return "用 ABT 应用对象近似或人工处理"
    if cat == "policy" and "profile" in reason.lower():
        return "在 ABT 策略上挂 IPS 模板/AV，或确认不需要"
    return "人工确认后补配"
