# ABT 配置翻译 skill

把其他厂商的防火墙配置翻译成安博通 ABT 的 CLI 配置，并交付翻译报告。

**特点**

- 支持华为 USG/VRP、Cisco ASA、FortiGate、Palo Alto（自动识别，可强制指定）
- 解析后先给一份**可多选的类别清单**（地址/服务/NAT/策略/全部），只翻译勾选项
- 自动生成**翻译报告**：怎么翻、翻多少、哪些完全不能翻
- **支持设备实测**：本地有测试机时，先问能否 SSH；能连就抓基线、冒烟测试、刷入并 `show` 核对
- 实测报错会走**学习回路**：用 `show running-config` 对照真实语法修正生成器；学不到就向用户要命令行手册
- 解析/生成/报告零第三方依赖；下发才需要 `paramiko`
- 不绑定任何 agent：DSH、Claude Code、WorkBuddy、豆包、纯 prompt 都能用

## 目录

```
abt-config-translator/
├── SKILL.md                    # 主说明（agent 入口）
├── README.md
├── agents/compatibility.md     # 各 agent 安装与降级方式
├── references/
│   ├── abt-cli.md              # ABT 语法/限制（实测）
│   ├── vendor-mapping.md       # 各厂商 → ABT 映射细则
│   └── report-guide.md         # 报告规范
├── templates/report-template.md
├── scripts/
│   ├── abt_translate.py        # CLI：analyze / translate / menu
│   ├── ir.py                   # 中间格式
│   ├── parsers/                # huawei_usg / cisco_asa / fortinet / paloalto
│   ├── emit_abt.py             # IR → ABT CLI
│   ├── validate_abt.py         # 引用校验
│   ├── report.py               # 报告生成
│   ├── probe_abt.py            # 设备探测 + running-config 基线
│   ├── verify_abt.py           # 设备语法冒烟测试（创建/核对/清理）
│   ├── push_abt.py             # 可选下发
│   └── selftest.py             # 四种厂商样例自测
└── examples/                   # 四种厂商小样例
```

## 快速开始

```bash
# 1) 盘点，打印类别菜单
python scripts/abt_translate.py analyze examples/huawei_sample.conf --out out

# 2) 用户勾选后翻译（1=地址 2=服务 3=NAT 4=策略）
python scripts/abt_translate.py translate examples/huawei_sample.conf --categories 1,2,4 --out out

# 3) 有测试设备时：抓基线 + 语法冒烟测试
FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** python scripts/probe_abt.py --out out/device-baseline
FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** python scripts/verify_abt.py --out out/device-baseline

# 4) 自测
python scripts/selftest.py
```

## 安装

- DSH：复制到 `%USERPROFILE%\.dsh\skills\`（Windows）或 `~/.dsh/skills/`
- Claude Code：`.claude/skills/`
- WorkBuddy / 豆包：上传 `SKILL.md` + `references/`，有代码沙箱则连同 `scripts/` 一起
- 详见 `agents/compatibility.md`

## 边界

只翻译四类：地址对象/组、服务对象/组、NAT、控制策略。接口、路由、域绑定、管理员、SNMP、VPN 等不自动翻译，报告里列为“未纳入”。

不迁移密码/密钥/证书；不默认下发设备。

## License

MIT © taknife
