# <厂商> → ABT 防火墙配置翻译报告

| 项 | 值 |
|---|---|
| 源配置文件 | `<路径>` |
| 源厂商/语法 | `<华为 USG / Cisco ASA / FortiGate / Palo Alto>` |
| 生成时间 | `<YYYY-MM-DD HH:MM:SS>` |
| 勾选类别 | `<地址对象、服务对象、NAT、控制策略>` |
| 生成方式 | ABT 配置翻译 skill |

## 1. 翻译总量

| 类别 | 源配置 | ABT 生成 | 未翻译/降级 |
|---|---|---|---|
| 地址对象/地址组 | `<N 个 / M 条>` | `<N 个 / M 条>` | `<n>` |
| 服务对象/服务组 | `<N 个 / M 条>` | `<N 个 / M 条>` | `<n>` |
| NAT 策略 | `<N 条>` | `<N 条>` | `<n>` |
| 控制策略 | `<N 条>` | `<N 条>` | `<n>` |

> 若策略数增加，说明原因（多域拆分）。

## 2. 翻译方法

### 2.1 地址对象
- `<映射规则 1>`
- `<映射规则 2>`

```text
<生成示例 2-6 行>
```

### 2.2 服务对象
- ...

### 2.3 NAT 策略
- ...

### 2.4 控制策略
- ...

## 3. 无法翻译 / 降级项

| 类别 | 对象/规则 | 原因 | 建议 |
|---|---|---|---|
| `<category>` | `<item>` | `<reason>` | `<suggestion>` |

## 4. 校验结果

`<通过 / 缺失引用清单>`

## 5. 设备验证（有测试设备时）

| 项 | 值 |
|---|---|
| 设备 / 版本 | `<IP / 型号 / 版本>` |
| 是否实测 | `<是 / 否>` |
| 语法冒烟测试 | `<PASS / FAIL>` |
| 刷入与核对 | `<各类数量 + show 结果>` |
| 是否 save config | `<是 / 否>` |

> 未实测时写：未做设备实测，配置按通用 ABT 语法生成。

## 6. 产物文件

| 文件 | 内容 |
|---|---|
| `01-address-objects.txt` | 地址对象/地址组 |
| `02-service-objects.txt` | 服务对象/服务组 |
| `03-nat-policies.txt` | NAT 策略 |
| `04-control-policies.txt` | 控制策略 |
| `abt-full-config.txt` | 合并配置 |
| `policy-mapping.csv` | 源规则 → ABT 策略 ID |
| `translation-report.md` | 本报告 |

## 7. 下发与回滚

1. `ssh admin@<设备IP>` → `en` → `system-view`
2. 先对象、后 NAT/策略
3. `show address` / `show service` / `show policy config` 核对
4. `save config`

回滚：

```text
system-view
no policy <ID>
no ip nat source <ID> / no ip nat destination <ID> / no ip nat static <ID>
no address <名称> / no address-group <名称>
no service <名称> / no service-group <名称>
```

## 8. 假设与限制

- 策略 ID 从 1 开始，目标已有策略需先规划起始 ID
- 只覆盖勾选类别；接口、路由、域绑定、管理员、SNMP、VPN 未翻译
- 密码/密钥不迁移
- 域策略生效前需先把接口绑定到安全域
- 应用控制、AV/IPS/URL profile 等无法等价的内容列在第 3 节
