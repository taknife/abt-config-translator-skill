---
name: abt-config-translator
description: "把其他厂商（华为 USG/VRP、Cisco ASA、FortiGate、Palo Alto 等）的防火墙配置翻译成安博通 ABT 防火墙 CLI 配置。解析后先给用户一个可多选的类别清单（地址对象、服务对象、NAT 策略、控制策略、全部），只翻译勾选的类别，并生成翻译报告：怎么翻译的、翻译了多少、哪些完全不能翻译。用户提供防火墙配置文件/配置文本，要求“翻译成 ABT/安博通配置”“迁移到 ABT”时使用。"
---

# ABT 防火墙配置翻译

把任意厂商的防火墙配置解析成中间格式，再生成安博通 ABT 的 CLI 配置，并交付一份可核对的翻译报告。

**本 skill 的核心约定：先盘点，再让用户勾选类别，只翻译勾选项，最后必须出报告。**

## 0. 边界

做：

- 地址对象 / 地址组
- 服务对象 / 服务组
- NAT 策略（源 NAT、目的 NAT、静态 NAT）
- 控制策略（安全策略）

不做（在报告里列为“未纳入本次翻译”，等用户确认后再单独处理）：

- 接口、安全域绑定、路由、VLAN
- 管理员/AAA/ACL/SSH/SNMP
- VPN（IPsec/SSL/L2TP）、URL 分类、应用识别、AV/IPS 模板
- 密码、密钥、证书（一律不迁移）

## 1. 工作流（按顺序执行）

### 1.1 定位输入

用户可能给：文件路径、粘贴的配置文本、或设备地址。先把内容落到本地文件（UTF-8）。

> Windows 下如果路径含中文，PowerShell 传给 Python 可能乱码。先把输入复制成 ASCII 路径，例如 `cp 集团华为.txt /tmp/in.conf`，再执行脚本。

### 1.2 解析并盘点

```bash
python <skill_dir>/scripts/abt_translate.py analyze <配置路径> --out <输出目录>
```

输出 `intermediate.json`、`inventory.md`、`menu.txt`，打印厂商与数量。若厂商未识别，脚本会返回 `unknown`，此时在报告里说明，并请用户确认厂商或提供更完整的配置。

支持的厂商（自动识别）：

| vendor 值 | 厂商/语法 |
|---|---|
| `huawei_usg` | 华为 USG / VRP（`ip address-set`、`security-policy`、`nat-policy`） |
| `cisco_asa` | Cisco ASA（`object network`、`access-list`、`nat (...)`） |
| `fortinet` | FortiGate（`config firewall address/policy`、`vip`） |
| `paloalto` | Palo Alto（`set address`、`set rulebase security rules`） |

识别错误时加 `--vendor <值>` 强制指定。

### 1.3 确认测试设备（必须问）

在翻译前先问用户，**不要假设本地一定有设备**：

```text
开始翻译前请确认：
1. 本地有没有可测试的 ABT 防火墙？（测试机/实验室设备，不要用生产设备）
2. 它的 SSH（22 端口）能连吗？
3. 测试机 IP 是多少？
如果不能测，我就只生成配置文件 + 报告；
如果能测，请给我 IP、用户名、密码（或告诉我用 FW_HOST / FW_USER / FW_PWD 环境变量）。
```

**设备地址规则（硬性）：**

- 测试机 IP **必须由用户在当前会话中明确给出**。
- 禁止使用任何默认值、示例值或历史会话里的地址（过去连过的任何设备都只是历史，不是默认设备）。
- 用户没给 IP → 只问，不连；用户说“用上次那个” → 先复述地址让用户确认，再连。
- 每次会话重新确认，不缓存、不复用上一轮连接的设备。

- 用户已经在这条消息里给了 IP/账号 → 跳过提问，直接按 1.7 实测。
- 用户说不能测/没有设备 → 跳过 1.7，报告里写“未做设备实测”。
- 如果当前 agent 支持一次问多个问题，把这段和 1.4 的类别菜单**放在同一轮**问，减少往返。
- 凭据只放在环境变量或命令参数里，不写进产物、不写进报告。

### 1.4 让用户勾选类别（强制步骤）

**不要默认翻译全部，也不要自己替用户勾选。**

- 如果当前 agent 有 `ask_user_question` 之类的多选工具：用**多选**，选项与描述用下面 1.4.1 的文案，`multi_select=true`。
- 如果没有交互工具：把 `menu.txt` 原样打印给用户，明确说“回复序号（如 1,2,4）或‘全部’”，然后**停下等待回复**。
- 如果用户在当前请求里已经明确说了类别（如“只翻译地址对象和服务对象”），可以跳过提问，直接翻译并说明。

#### 1.4.1 标准菜单

```text
请勾选要翻译的类别（可多选）：
  [ ] 1. 地址对象/地址组    （N 个对象 / M 条）
  [ ] 2. 服务对象/服务组    （N 个对象 / M 条）
  [ ] 3. NAT 策略           （N 条）
  [ ] 4. 控制策略           （N 条）
  [ ] 5. 全部（1-4）

回复示例：1,2,4   或   全部
```

说明：

- 选 4（控制策略）会**自动带上** 1、2，因为策略引用了地址/服务对象；脚本默认这样做，可用 `--no-auto-deps` 关闭。
- 3（NAT）在源配置没有 NAT 时为 0 条，仍保留选项，避免用户误以为漏翻。
- “全部”只等于 1-4，不等于“翻译整个配置”。

### 1.5 翻译

```bash
python <skill_dir>/scripts/abt_translate.py translate <配置路径> \
    --categories 1,2,4 --out <输出目录>
```

`--categories` 接受 `1,2,4`、`地址对象,服务对象`、`全部` 等写法。

产物：

| 文件 | 内容 |
|---|---|
| `01-address-objects.txt` | 地址对象/地址组 |
| `02-service-objects.txt` | 服务对象/服务组 |
| `03-nat-policies.txt` | NAT 策略 |
| `04-control-policies.txt` | 控制策略 |
| `abt-full-config.txt` | 合并后的完整配置，可直接粘贴 |
| `policy-mapping.csv` | 源规则 → ABT 策略 ID 对照 |
| `validation.txt` | 引用校验（JSON） |
| `translation-report.md` | 翻译报告 |
| `intermediate.json` | 中间格式，便于二次修改 |

### 1.6 校验

脚本自动做引用闭包校验：策略/NAT 引用的地址、服务、NAT 池必须存在。`validation.txt` 里 `ok=false` 时：

1. 先检查是否漏选了地址/服务类别；
2. 仍缺失的，在报告“无法翻译”一节列出，不要伪造对象。

### 1.7 设备实测（用户给了测试设备就必须做）

前提：用户确认是可测试设备，SSH 可达，并**明确给出本次要连的 IP**。
命令里的 `<测试机IP>` 必须替换成用户本次给的地址；不得照抄示例、不得沿用历史会话的设备。

#### 1.7.1 抓基线

```bash
FW_HOST=<测试机IP> FW_USER=<用户> FW_PWD=<密码> \
python <skill_dir>/scripts/probe_abt.py --out <输出目录>/device-baseline
```

产出 `version.txt`、`address.txt`、`service.txt`、`policy.txt`、`running-config.txt`、`device-profile.json`。
这一步同时是**变更前备份**，回滚和“学习真实语法”都靠它。

#### 1.7.2 语法冒烟测试

```bash
FW_HOST=<测试机IP> FW_USER=<用户> FW_PWD=<密码> \
python <skill_dir>/scripts/verify_abt.py --out <输出目录>/device-baseline
```

它会在设备上创建 1 个临时地址对象、1 个临时服务对象、1 条临时策略（ID 65000 起找空闲），
用 `show` 核对后自动删除，输出 `device-verification.md`。

- `RESULT: PASS` → 生成器的语法假设成立，继续 1.7.3。
- `RESULT: FAIL` → 进入 1.8 学习回路，**不要**继续刷全量配置。

#### 1.7.3 刷入所选类别并核对

```bash
# 先 dry-run 看命令
FW_HOST=<测试机IP> FW_USER=<用户> FW_PWD=<密码> \
python <skill_dir>/scripts/push_abt.py --file <out>/01-address-objects.txt
# 确认后 --apply；对象 → NAT → 策略 顺序刷
FW_HOST=<测试机IP> FW_USER=<用户> FW_PWD=<密码> \
python <skill_dir>/scripts/push_abt.py --file <out>/01-address-objects.txt --apply
```

每类刷完用 `show address` / `show service` / `show policy config` 核对数量与抽样内容。
**`save config` 必须单独确认**：设备重启后配置是否保留由用户决定。

#### 1.7.4 写进报告

把 `device-verification.md` 的结果并入报告，至少写：

- 设备型号/版本、是否实测
- 冒烟测试 PASS/FAIL
- 刷入数量与 `show` 核对结果
- 是否 `save config`
- 未实测时明确写“未做设备实测，语法按通用 ABT 规则生成”

### 1.8 失败学习回路（实测报错时）

按顺序做，不要直接放弃，也不要用 `any` 兜底：

1. **读设备真实写法**：打开 `device-baseline/running-config.txt`，找同类对象/策略的真实语法（地址、服务、策略、NAT）。
2. **对比生成器**：对照 `scripts/emit_abt.py` 输出与 `references/abt-cli.md`，定位差异（字段顺序、必填参数、命令关键字、视图）。
3. **改生成器**：修改 `emit_abt.py`（必要时 parser），同步更新 `references/abt-cli.md` 的语法说明。
4. **重测**：`python scripts/selftest.py` + `verify_abt.py`，都通过再刷全量。
5. **设备为空/学不到**（出厂配置没有同类对象）：向用户索取**该型号+版本的命令行配置手册**（PDF/DOCX/网页均可），从手册学习命令语法与视图，更新 `references/abt-cli.md` 与生成器后重测。
6. **记录**：在报告里加“设备实测修正”一节，写清改了哪些语法、依据是什么。

> 判断标准：设备实际接受并 `show` 得出来 = 正确；手册与设备冲突时以设备为准，并在报告里注明。

### 1.9 交付报告

必须包含（脚本已生成 `translation-report.md`，agent 负责复核并摘要给用户）：

1. 源厂商、源文件、勾选类别
2. **翻译了多少**：每类“源数量 → 生成数量 → 未翻译数量”
3. **怎么翻译的**：每类映射规则 + 2-3 条生成示例
4. **哪些完全不能翻译**：逐条列对象/规则、原因、建议
5. 降级/近似项（多域拆分、应用控制、AV/IPS、time-range 等）
6. 校验结果
7. **设备实测结果**（做了就写，没做就写“未实测”）
8. 下发步骤与回滚
9. 假设与限制（安全域未绑定、策略起始 ID、密码不迁移等）

### 1.10 可选：下发到生产/正式设备

**默认只生成文件。** 只有用户明确说“下发/推到设备”时才执行，并先确认：

- 设备地址、账号（用环境变量 `FW_HOST` / `FW_USER` / `FW_PWD`，不要写进文件）
- 是否会覆盖现有策略（本 skill 从 ID 1 开始生成，目标已有策略时需先规划起始 ID）
- 是否需要 `save config`

```bash
FW_HOST=<测试机IP> FW_USER=admin FW_PWD=*** \
python <skill_dir>/scripts/push_abt.py --file out/01-address-objects.txt --apply
```

先 dry-run（默认）核对，再 `--apply`；全部成功且用户确认后再 `--save`。

## 2. 翻译规则（摘要）

完整规则见 `references/vendor-mapping.md`，ABT 语法见 `references/abt-cli.md`。

### 2.1 地址对象

| 源写法（示例） | ABT |
|---|---|
| `host 10.1.1.1`、`address 0 10.1.1.1 0` | `ip address 10.1.1.1` |
| `subnet 10.1.1.0 255.255.255.0`、`mask 24` | `ip subnet 10.1.1.0/24` |
| `range 10.1.1.1 10.1.1.9`、`start-ip/end-ip` | `ip range 10.1.1.1 10.1.1.9` |
| IPv6 前缀 128 | `ipv6 address ...` |
| IPv6 前缀 <128 | `ipv6 subnet .../N` |
| 地址组 | `address-group NAME` + `member ...` |
| 策略里直写 IP | 自动生成 `XLAT-<ip>_<前缀>` 辅助对象 |

### 2.2 服务对象

| 源写法 | ABT |
|---|---|
| TCP/UDP 单端口/范围 | `tcp\|udp dst-port 最小 最大 src-port 最小 最大` |
| 源端口缺省 | 补 `0 65535`（Any） |
| ICMP 无类型 | `protocol 1` |
| ICMP 有类型 | `icmp type X code Y Z` |
| 整协议 | `protocol 6/17/<协议号>` |
| 服务组 | `service-group NAME` + `member ...` |

### 2.3 NAT

| 源写法 | ABT |
|---|---|
| 源 NAT 出接口（easy-ip） | `ip nat source <出接口> <源> <目的> <服务> interface <ID>` |
| 源 NAT 地址池 | `ip nat pool` + `ip nat source ... pool <池名> <ID>` |
| 目的 NAT / 端口映射 | `ip nat destination <出接口> <源> <公网地址> <服务> pool <池名> <ID>` |
| 静态 1:1 | `ip nat static <出接口> <内部> <公网> <ID>` |

源配置只给安全域、无法确定出接口时，**列为不能翻译**，提示人工指定接口，不要猜。

### 2.4 控制策略

| 源写法 | ABT |
|---|---|
| 规则顺序 | 按顺序分配策略 ID（ABT 按 ID 升序匹配） |
| 无域 | `policy any any ...` |
| trust/untrust/dmz/inside/outside | 映射到 ABT `trust`/`untrust`/`DMZ` |
| 一条规则多个域 | 拆成多条（域对笛卡尔积） |
| `local` 域 | 不翻译（ABT 由接口 service-manage 管控） |
| 多地址/多服务 | 主行用第一个，其余 `source-address`/`dest-address`/`service` 追加 |
| 日志 | `log enable` |

## 3. 什么情况算“完全不能翻译”

必须是**语义无法等价**，不是“脚本没写”：

- 应用控制规则（`application TeamViewer` 等，ABT 应用名不同）
- AV/IPS/URL 等 profile 引用（ABT 模板体系不同）
- `local` 域规则（设备自身流量）
- 已过期/绝对时间段规则（ABT 无等价绝对时间对象时）
- 源配置只给安全域、无法确定出接口的 NAT
- 源配置引用但源文件里没有定义的对象
- 厂商私有特性（如 Cisco 的 security context、Fortinet 的 virtual patch）

这些一律进报告的“无法翻译”表，给原因和建议，不要用 `any` 静默兜底（除非用户明确同意）。

## 4. 跨 agent 兼容

本 skill 不依赖任何厂商专属 API：

- 脚本是纯 Python 3.8+（解析/生成/报告不需要第三方库；只有 `push_abt.py` 需要 `paramiko`）
- 输入输出都是文件；没有 DSH/Claude/WorkBuddy 专用调用
- 交互只有“类别多选”一步，按下面的降级顺序处理：
  1. 有 `ask_user_question` 多选 → 用它
  2. 有普通提问工具 → 分两轮问，或给编号让用户回复
  3. 没有任何交互 → 打印菜单并停下，等用户在下一条消息回复
- 没有 shell/代码执行的环境：按 `references/vendor-mapping.md` 人工翻译，仍然用 `templates/report-template.md` 出报告

各 agent 的安装与适配见 `agents/compatibility.md`，总览见 `README.md`。

## 5. 安全与变更

- 设备 IP 必须由用户在当前会话明确指定；禁止默认值、示例值或复用历史设备地址
- 不迁移密码、密钥、证书、SNMP community、预共享密钥
- 只对用户明确的**测试设备**做实测；生产设备只生成文件，不下发
- 实测前先 `probe_abt.py` 保存 running-config 基线；冒烟测试用临时对象并自动清理
- 不默认下发；下发前必须用户确认，且先 dry-run
- 生成的配置从策略 ID 1 开始；目标设备已有策略时，先确认起始 ID 或清理旧策略
- 下发后先 `show` 核对再 `save config`；回滚命令写在报告里
- 设备凭据只从环境变量读取，不落盘

## 6. 快速自检

```bash
python <skill_dir>/scripts/selftest.py
```

应输出四种厂商样例均 `valid=True`，最后 `SELFTEST PASS`。

有测试设备时再跑：

```bash
FW_HOST=<测试机IP> FW_USER=admin FW_PWD=<密码> \
python <skill_dir>/scripts/probe_abt.py --out device-baseline
FW_HOST=<测试机IP> FW_USER=admin FW_PWD=<密码> \
python <skill_dir>/scripts/verify_abt.py --out device-baseline
```

`RESULT: PASS` 表示当前生成器的 ABT 语法与设备一致。
