# 各厂商 → ABT 映射细则

本文件是 `scripts/parsers/` 的说明书：脚本识别不到的写法，按这里的规则人工翻译并写进报告。

---

## 1. 华为 USG / VRP（`huawei_usg`）

### 1.1 地址

| 华为 | ABT |
|---|---|
| `ip address-set NAME type object` + `address 0 10.1.1.1 0` | `address NAME` + `ip address 10.1.1.1` |
| `address 0 10.1.1.0 mask 255.255.255.0`（或 `mask 24`） | `ip subnet 10.1.1.0/24` |
| `address 0 range 10.1.1.1 10.1.1.9` | `ip range 10.1.1.1 10.1.1.9` |
| `address 0 2404:D6C0:: 32` | `ipv6 subnet 2404:d6c0::/32` |
| `address 0 2404:D6C0::2 128` | `ipv6 address 2404:D6C0::2` |
| `ip address-set G type group` + `address-set M` | `address-group G` + `member M` |
| 策略里 `source-address 10.1.1.1 mask 255.255.255.255` | 自动生成 `XLAT-10.1.1.1_32` |

注意：华为导出里偶尔出现 `ip address-set '名称 type object`（多一个前导单引号），翻译时去掉引号。

### 1.2 服务

| 华为 | ABT |
|---|---|
| `service 0 protocol tcp destination-port 80` | `tcp dst-port 80 80 src-port 0 65535` |
| `destination-port 161 to 162` | `dst-port 161 162` |
| `source-port 0 to 65535` | `src-port 0 65535` |
| `service 0 protocol icmp` | `protocol 1` |
| `service protocol tcp`（整条 TCP） | `protocol 6`（新建 `HW-TCP`） |
| `service icmp / snmp / syslog` | 引用 ABT 内置同名对象 |
| `service snmptrap`（华为预定义） | 新建 `snmptrap`（UDP 162） |

### 1.3 策略

| 华为 | ABT |
|---|---|
| `rule name X` | 一条 ABT 策略（ID 按顺序） |
| 无 `source-zone/destination-zone` | `policy any any` |
| `source-zone trust` / `destination-zone untrust` | `trust` / `untrust` |
| `destination-zone dmz` | `DMZ` |
| `destination-zone local`（或 source） | 跳过，报告说明 |
| 多域 | 域对笛卡尔积拆分 |
| `source-address address-set A` | 引用 A |
| `source-address 1.2.3.4 mask 255.255.255.255` | `XLAT-1.2.3.4_32` |
| 多个 source/destination/service | 主行第一个，其余子命令追加 |
| `action permit/deny` | 同动作 |
| `policy logging` / `session logging` | `log enable` |
| `application ...` | 无法等价，报告列出（仅按地址/服务匹配） |
| `profile av/ips ...` | 无法等价，报告列出 |
| `time-range ...` | 需人工确认；已过期的时间段建议跳过 |

### 1.4 NAT

| 华为 | ABT |
|---|---|
| `nat-policy` + `action source-nat easy-ip` | `ip nat source <出接口> <源> <目的> any interface <ID>` |
| `action source-nat address-group POOL` | 建 `ip nat pool` + `ip nat source ... pool` |
| `nat server protocol tcp global 1.2.3.4 80 inside 10.1.1.5 80` | `ip nat destination <出接口> any 1.2.3.4 <svc> pool POOL-10.1.1.5 <ID>` |

出接口需要按 ABT 实际接口（如 ge10）确定；华为只给安全域时列入“不能翻译”。

---

## 2. Cisco ASA（`cisco_asa`）

### 2.1 地址

| ASA | ABT |
|---|---|
| `object network X` + `host 10.1.1.1` | `address X` + `ip address` |
| `subnet 10.1.1.0 255.255.255.0` | `ip subnet 10.1.1.0/24` |
| `range 10.1.1.1 10.1.1.9` | `ip range` |
| `object-group network G` + `network-object ...` | `address-group G` + `member` |
| `network-object host 1.2.3.4` | 自动生成 `XLAT-1.2.3.4_32` |

### 2.2 服务

| ASA | ABT |
|---|---|
| `object service X` + `service tcp destination eq 80` | `service X` + `tcp dst-port 80 80 src-port 0 65535` |
| `service tcp destination range 1000 2000` | `tcp dst-port 1000 2000 ...` |
| `object-group service G tcp` + `port-object eq 443` | `service G` + TCP 443 |
| ACL 里的 `eq 80` / `range a b` | 自动生成辅助服务对象 |

### 2.3 策略

ASA 用 ACL + `access-group ... in interface`，没有五元组策略表：

- 每条 ACL 条目 → 一条 ABT 策略，顺序保持（ASA 也是先匹配先放行）。
- 源/目的 `object`/`object-group`/`host`/IP 掩码 → 对象；`any` → any。
- `permit`/`deny` 直接映射。
- 接口 → 域：`inside→trust`、`outside→untrust`、`dmz→DMZ`，其余记 `any` 并在报告说明“方向需人工确认”。
- ASA ACL 是“入接口方向”，ABT 策略是双向域对：默认生成 `<域> any`，报告中注明可能需要人工调整目的域。

### 2.4 NAT

| ASA | ABT |
|---|---|
| `nat (inside,outside) source dynamic SRC interface` | `ip nat source outside SRC any any interface <ID>` |
| `nat (inside,outside) source dynamic SRC POOL` | `ip nat pool POOL` + `ip nat source ... pool` |
| `nat (inside,outside) source static LOCAL GLOBAL` | `ip nat static outside LOCAL GLOBAL <ID>` |
| `object network X` + `nat (...) static GLOBAL` | `ip nat static outside X GLOBAL <ID>` |

`outside` 是 ASA 接口名，下发前必须换成 ABT 接口名。

---

## 3. FortiGate（`fortinet`）

### 3.1 地址/服务

| FortiOS | ABT |
|---|---|
| `config firewall address` + `set subnet 10.1.1.0 255.255.255.0` | `address` + `ip subnet 10.1.1.0/24` |
| `set type iprange` + `start-ip/end-ip` | `ip range` |
| `config firewall addrgrp` + `set member "A" "B"` | `address-group` + `member` |
| `config firewall service custom` + `set tcp-portrange 80 8080-8090` | `service` + `tcp dst-port` |
| `set protocol IP 47` | `protocol 47` |
| `fqdn` / `geography` / `wildcard` | 无法直接等价，报告列出 |

### 3.2 策略

- `config firewall policy` 每个 `edit <id>` → 一条 ABT 策略（按 id 升序）。
- `srcintf`/`dstintf` 是接口名：能映射到 trust/untrust/DMZ 就映射，否则 `any` 并注明。
- `srcaddr`/`dstaddr`/`service` 为 `all` 时 → any。
- `action accept/deny` → permit/deny；`logtraffic` → `log enable`。
- `nat enable`：源 NAT，需要单独按出接口翻译（脚本在报告里提示）。

### 3.3 VIP

`config firewall vip`：`extip` + `mappedip` + `extport`/`mappedport` → `ip nat destination <出接口> any <extip> <svc> pool POOL-<mappedip>`；出接口未知时列入不能翻译。

---

## 4. Palo Alto（`paloalto`）

| PAN-OS | ABT |
|---|---|
| `set address X ip-netmask 10.1.1.0/24` | `address X` + `ip subnet` |
| `ip-range 10.1.1.1-10.1.1.9` | `ip range` |
| `set address-group G static [ A B ]` | `address-group G` + `member` |
| `set service S protocol tcp port 80,443` | `service S` + TCP 80/443 |
| `set service-group SG members [ S ]` | `service-group SG` |
| `set rulebase security rules R from [ trust ] to [ untrust ] source [...] destination [...] service [...] action allow` | 一条 ABT 策略；多成员按多域/多对象展开 |
| `action allow/deny` | permit/deny |
| `set rulebase nat rules ... source-translation ...` | 需人工确认出接口与池，默认列入不能翻译 |
| `application` / `profile-setting` | 无法等价，报告列出 |

---

## 5. 通用判断

**能一对一翻译**：对象名、host/subnet/range、TCP/UDP 端口、服务组、五元组策略、动作、顺序、日志。

**降级翻译**（写进报告）：

- 多域规则 → 拆多条
- 策略直写 IP → XLAT 辅助对象
- 整协议 → `protocol N`
- 厂商预定义服务 → ABT 内置或自建同名对象
- ACL/接口方向 → 域对近似

**完全不能翻译**（写进报告，不要静默兜底）：

- 应用识别（application）
- AV/IPS/URL/沙箱等 profile
- local 域（设备自身流量）
- 绝对时间段（过期）或复杂时间表
- 只给域、不确定出接口的 NAT
- 厂商私有对象（security context、virtual patch、FQDN 对象等）
- 源文件引用但未定义的对象
