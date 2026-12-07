# ABT 防火墙 CLI 语法速查（本 skill 的目标格式）

> 基于实测设备整理：ABT S8910A V5.2（FW-V5.2-R6.3）与 ABT VSG-2 V6.0（FW-VSG-V6.0-R6.3）。
> 两版在对象/服务/策略语法上一致；V6.0 的地址对象上限实测为 4096。

## 1. 地址对象

```
system-view
address <名称>
 description <描述，可中文>
 ip address 10.1.1.1                 # 主机
 ip subnet 10.0.0.0/8                # 网段（必须是网络地址/前缀）
 ip range 10.1.1.1 10.1.1.10         # 范围
 ipv6 address 2404:D6C0::            # IPv6 主机（/128）
 ipv6 subnet 2404:D6C0:7016::/48     # IPv6 网段
 exit
```

地址组：

```
address-group <名称>
 member <地址对象名>
 exit
```

要点：

- `ip subnet` 只接受 `A.B.C.D/N`，且会**归一化到网络地址**（`10.1.1.5/24` → `10.1.1.0/24`）；源配置给的是主机地址时用 `ip address`。
- 名称支持中文、下划线、点号，实测 66 字符可用；不能含空格。
- 地址对象 + 地址组合计上限：VSG-2 实测 **4096**，满了报
  `Error: Address objects or address group objects number reach the max`。

## 2. 服务对象

```
service <名称>
 tcp dst-port 80 80 src-port 0 65535
 tcp dst-port 8080 8090 src-port 0 65535
 udp dst-port 53 53 src-port 0 65535
 icmp type 8 code 0 0
 protocol 6
 exit
```

服务组：

```
service-group <名称>
 member <服务对象名>
 exit
```

要点：

- `tcp/udp dst-port` 必须带 `src-port 最小 最大`（Any 写 `0 65535`），只写 dst-port 会报 `% Command incomplete.`。
- 整协议（TCP/UDP/协议号）用 `protocol N`。
- 内置服务可直接引用：`any`、`icmp`、`snmp`、`syslog`、`http`、`https`、`dns` 等；**没有内置 `snmptrap`**，需要自建（UDP 162）。

## 3. 控制策略

```
policy <入接口|域> <出接口|域> <源地址> <目的地址> <服务> <用户> <应用> <时间表> <终端> <permit|deny> <ID>
```

实例：

```
policy any any ADDR-1 any any /any/ any always any permit 10
 source-address ADDR-2
 dest-address ADDR-3
 service SVC-2
 description 允许业务
 log enable
 enable
 exit
```

要点：

- 用户固定 `/any/`；应用 `any`；时间表 `always`；终端 `any`。
- 一条策略可追加多个 `source-address` / `dest-address` / `service`。
- **匹配顺序按策略 ID 升序**；ID 范围 1-50000。
- 默认动作：`policy default-action permit|deny`（华为默认 deny，ABT 默认 permit，迁移时注意）。
- 安全域：`trust`、`untrust`、`DMZ`；**没有 local 域**，设备自身流量由接口 `service-manage` 控制。
- 域策略要生效，必须先把接口绑定到域（`zone` 配置）。

## 4. NAT

```
ip nat pool <池名>
 ip address 1.1.1.1 1.1.1.10
 exit

ip nat source ge10 any any any interface 100
ip nat source ge10 SRC DST any pool <池名> 101
ip nat destination ge10 any PUB SVC pool <池名> 102
ip nat static ge10 10.1.1.1 1.1.1.1 103
```

要点：

- 第一个参数是**出接口**；源配置只给安全域时要人工确定接口。
- `pool` 需先建；`ip nat destination` 的 pool 是内部地址池。

## 5. 校验与排错

```
show address [名称]
show address-group [名称]
show service [名称]
show policy config [ID]
show running-config
save config
```

常见报错：

| 报错 | 原因 |
|---|---|
| `% Command incomplete.` | 参数不全（如 tcp 缺 src-port） |
| `% Unknown command..[x]` | 语法/视图不对，或对象数达上限 |
| `Error: ... reach the max` | 地址对象到 4096 上限 |
| `Error: ... is being quoted by other modules` | 对象被策略/组引用，先删引用 |
