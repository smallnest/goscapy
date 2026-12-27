# goscapy

[![Go Reference](https://pkg.go.dev/badge/github.com/smallnest/goscapy.svg)](https://pkg.go.dev/github.com/smallnest/goscapy)
[![CI](https://github.com/smallnest/goscapy/actions/workflows/ci.yml/badge.svg)](https://github.com/smallnest/goscapy/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.26-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

纯 Go 实现的网络数据包构造、解析、发送、接收和嗅探库。goscapy 为常用任务提供轻量的根包 API，同时保留完整协议构建器和底层接口。

## 特性

- **统一根包 API** — 用 `goscapy.New` 组包、用 `Parse`/`ParseAs` 解析、用 `Field[T]` 按类型读取字段
- **完整构建器 API** — 链式调用、一行式快捷函数和 100+ 协议层定义
- **字段校验** — 用 `pkt.Validate()` 检查条件字段以及 MAC、IPv4、IPv6 地址编码
- **发送与接收** — 一次配置后调用 `FirstResponse` 或 `Responses`，支持 L2 和 L3 原始套接字
- **数据包嗅探** — 支持 Go 迭代器、回调、通道和 `Capture` 接口
- **离线嗅探** — 用同一套迭代和过滤流程读取 pcap/pcapng 文件
- **自动校验和** — IP、TCP、UDP、ICMP、ICMPv6、IGMP 和 SCTP（CRC32c）校验和在序列化时自动计算
- **层间绑定** — 相邻协议层字段自动推断（如 IP 层叠在 Ethernet 上时自动设置 EtherType=0x0800）
- **跨平台** — 支持 Darwin (macOS) 和 Linux，各自使用平台特定的原始套接字实现

## 支持的协议

| 层级 | 协议 |
|------|------|
| 链路层 | Ethernet、ARP、Dot1Q (VLAN)、MPLS、PPPoE/PPP、LLDP、Dot11、STP、EAPOL/EAP (802.1X) |
| 网络层 | IPv4、IPv6（含扩展头）、ICMP、ICMPv6/NDP、IGMP、ESP/AH (IPsec) |
| 传输层 | TCP、UDP、SCTP |
| 冗余协议 | VRRP、HSRP |
| 隧道 | GRE、VXLAN、ERSPAN、GTP-U |
| 应用层 | DNS、DHCP、HTTP、NTP、SNMP、TLS、QUIC、RADIUS、Kerberos、LDAP、BGP、OSPF、NetFlow/IPFIX、SIP/RTP、Zigbee、LoRaWAN、BT |
| 载荷层 | Raw |

大多数应用层协议通过 `contrib` 注册表按需加载。完整列表见 `pkg/layers` 和 `pkg/contrib`。

## 安装

```bash
go get github.com/smallnest/goscapy
```

## 快速开始

### 构建和解析数据包

导入根包，按从外到内的顺序传入协议层，地址和端口都先写源、再写目的。
`New` 返回包对象，调用 `Build` 才会得到字节。

```go
package main

import (
    "fmt"
    "log"

    "github.com/smallnest/goscapy"
)

func main() {
    pkt := goscapy.New(
        goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
        goscapy.IP("192.0.2.1", "192.0.2.2").TTL(42),
        goscapy.UDP(12345, 9000),
        goscapy.Raw([]byte("hello")),
    )
    raw, err := pkt.Build()
    if err != nil {
        log.Fatal(err)
    }
    decoded, err := goscapy.Parse(raw)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(decoded)
}
```

`Parse` 从以太网帧开始解析。没有以太网头时，用 `ParseAs(raw, "IP")`
或 `ParseAs(raw, "IPv6")`。调用 `sendrecv.Send` 或 `sendrecv.Sendp` 时传入 `pkt`，而非 `raw`。

`New` 也接受 `pkg/goscapy` 的构建器和 `pkg/layers` 的协议层。
它会直接绑定传入层的字段，不做复制。需要独立的数据包时，请分别创建协议层。
原有 `Over` 链式调用和快捷函数仍然可用。
IPv6 Echo 请求可组合 `goscapy.IPv6`、`goscapy.ICMPv6` 和 `goscapy.ICMPv6Echo`。

### 读取字段

```go
if port, ok := goscapy.Field[uint16](decoded, "UDP", "dport"); ok {
    fmt.Println(port)
}
```

`Field[T]` 读取第一个匹配的协议层，不做类型转换。包为 `nil`、协议层或字段不存在、
类型断言失败时，`ok` 为 `false`。端口号为零时仍能成功读取。嵌套协议可用 `GetNthLayer` 指定内层。

### 校验和收发

`pkt.Validate()` 可以在发送前检查 MAC、IPv4、IPv6 地址字段能否编码，以及已启用的条件字段是否有值。
序列化时仍需检查 `Build()` 的错误。

使用 `pkg/sendrecv` 时，在 `sendrecv.SendRecvConfig` 中设置 `Interface` 和正数 `Timeout`。
只取首个响应时调用 `cfg.FirstResponse(ctx, pkt)`，需要响应列表时调用 `cfg.Responses(ctx, pkt)`。
两种方法每次调用都会发包。超时未收到响应时返回 `nil, nil`。
`Responses` 遵循 `FirstOnly` 设置，出错时可能同时返回已收到的部分结果。
`Match` 为空时接受所有包；要沿用 `Sr` 的匹配规则，请设为 `sendrecv.DefaultMatch(pkt)`。
`DefaultMatch` 支持 IPv4 和 IPv6 响应、ICMP 和 ICMPv6 Echo，并在 TCP SYN 探测时接受 SYN-ACK 或 RST。
发送以太网帧时设置 `L2: true`。

### 嗅探数据包

导入 `github.com/smallnest/goscapy/pkg/sniff`，离线读取和实时抓包共用同一个循环。
下面用 `context.Context` 类型的 `ctx` 读取 pcap 或 pcapng 文件：

```go
cfg := sniff.OfflineConfig{Path: "capture.pcap", Count: 5}
for pkt, err := range cfg.Packets(ctx) {
    if err != nil {
        return err
    }
    fmt.Println(pkt.Summary())
}
```

实时抓包只需把配置换成 `cfg := sniff.SniffConfig{Iface: "eth0", Count: 5}`。
循环同步执行，`break` 会释放文件或接收器，无需手动停止。若未提前退出循环，
读取失败或上下文取消时，最后一次迭代返回 `(nil, err)`。
离线配置还支持 `cfg.PacketsFrom(ctx, reader)`，不会关闭传入的 `io.Reader`。
原有回调和通道接口仍然可用。

## 文档

完整文档请访问 [pkg.go.dev/github.com/smallnest/goscapy](https://pkg.go.dev/github.com/smallnest/goscapy)。

### 包结构

| 包 | 说明 |
|----|------|
| `goscapy`（根包） | `New`、常用协议层、`Parse`、`ParseAs`、`Field` |
| `pkg/goscapy` | 完整协议构建器和快捷函数 |
| `pkg/packet` | 核心数据包/协议层类型，构建、解析、字段绑定 |
| `pkg/layers` | 各协议层定义（Ethernet、ARP、IP、TCP、UDP、ICMP、Raw） |
| `pkg/sendrecv` | 原始套接字收发、配置式请求响应、匹配函数和批量 I/O |
| `pkg/sniff` | 实时/离线数据包迭代、回调、通道和 BPF 过滤 |
| `pkg/fields` | 字段类型系统（序列化、反序列化） |

### 快捷函数

| 函数 | 协议栈 |
|------|--------|
| `EtherIP` | Ethernet + IPv4 + Payload |
| `EtherIPICMP` | Ethernet + IPv4 + ICMP |
| `EtherIPTCP` | Ethernet + IPv4 + TCP |
| `EtherIPUDP` | Ethernet + IPv4 + UDP |
| `EtherARP` | Ethernet + ARP |
| `IPICMP` | IPv4 + ICMP（不含 Ethernet） |
| `IPTCP` | IPv4 + TCP（不含 Ethernet） |
| `IPUDP` | IPv4 + UDP（不含 Ethernet） |

### 构建器

| 构建器 | 主要方法 |
|--------|----------|
| `EthernetBuilder` | `SrcMAC`、`DstMAC`、`Type` |
| `IPBuilder` | `SrcIP`、`DstIP`、`TTL`、`Proto`、`ID`、`Frag` |
| `ICMPBuilder` | `Type`、`Code`、`ID`、`Seq` |
| `TCPBuilder` | `SrcPort`、`DstPort`、`Flags`、`Seq`、`Ack`、`Window`、`Options` |
| `UDPBuilder` | `SrcPort`、`DstPort` |
| `ARPBuilder` | `Op`、`SrcMAC`、`SrcIP`、`DstMAC`、`DstIP` |
| `IPv6Builder` | `SrcIP`、`DstIP`、`NH`、`HLim`、`TC`、`FL` |
| `ICMPv6Builder` | `Type`、`Code` |

## 平台支持

| 平台 | L2 收发 | L3 收发 | BPF 过滤 | 回环接口 |
|------|:-------:|:-------:|:--------:|:--------:|
| macOS (Darwin) | BPF | AF_INET | 内核 BPF | lo0 |
| Linux | AF_PACKET | AF_INET | SO_ATTACH_FILTER | lo |

## 环境要求

- Go 1.26+
- macOS 或 Linux
- 原始套接字操作需要 root/管理员权限
- `tcpdump`（可选，用于通过 `sniff.CompileFilter` 编译 BPF 过滤字符串）

## Makefile

```bash
make build         # 编译所有包
make test          # 运行所有测试
make test-race     # 竞态检测测试
make test-cover    # 生成覆盖率报告
make bench         # 运行基准测试
make bench100      # 每项基准运行 100 次，报告内存分配
make lint          # 运行 golangci-lint
make fmt           # 格式化代码
make vet           # 运行 go vet
make check         # 一键运行 fmt + vet + lint + test
```

只比较根包 API 时，可运行
`go test -run='^$' -bench=BenchmarkPacket -benchmem -benchtime=100x -count=5 .`。
基准使用 1500 字节的 Ethernet/IPv4/UDP 帧。`Build` 为结果分配新切片，
`BuildInto` 复用调用方的缓冲区。再次写入同一缓冲区前，请先处理或复制上一次的结果。

## 许可证

MIT License。详见 [LICENSE](LICENSE)。
