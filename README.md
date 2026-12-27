# goscapy

[![Go Reference](https://pkg.go.dev/badge/github.com/smallnest/goscapy.svg)](https://pkg.go.dev/github.com/smallnest/goscapy)
[![CI](https://github.com/smallnest/goscapy/actions/workflows/ci.yml/badge.svg)](https://github.com/smallnest/goscapy/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.26-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A pure Go library for crafting, dissecting, sending, receiving, and sniffing network packets. goscapy provides a small root-package API for common tasks, plus complete protocol builders and lower-level packages when you need them.

## Features

- **Unified Root API** — compose layers with `goscapy.New`, parse with `Parse`/`ParseAs`, and read typed fields with `Field[T]`
- **Full Builder API** — fluent method chaining, one-line shortcuts, and 100+ protocol layer definitions
- **Validation** — check required conditional fields and MAC/IPv4/IPv6 encoding with `pkt.Validate()`
- **Send & Receive** — configure one exchange and call `FirstResponse` or `Responses`; L2 and L3 raw sockets
- **Packet Sniffing** — iterate synchronously with range-over-func, or use callback, channel, and `Capture` APIs
- **Offline Sniffing** — replay pcap/pcapng files with the same iterator and filter pipeline
- **Fragmentation** — `Fragment`/`Fragment6` split large packets into IPv4/IPv6 fragments
- **Answering Machine** — sniff→match→reply framework for service emulation and honeypots
- **Debug & Introspection** — `Hexdump`, `Show2` (rebuild-and-display), `Ls`/`FieldNames`, JSON export, tcpdump/Wireshark bridge
- **Auto Checksums** — IP, TCP, UDP, ICMP, ICMPv6, IGMP, and SCTP (CRC32c) checksums computed automatically
- **Layer Binding** — automatic field inference between adjacent layers (e.g., IP over Ethernet → EtherType=0x0800)
- **Cross-Platform** — Darwin (macOS) and Linux with platform-specific raw socket implementations

## Supported Protocols

| Layer | Protocols |
|-------|-----------|
| Link | Ethernet, ARP, Dot1Q (VLAN), MPLS, PPPoE/PPP, LLDP, Dot11, STP, EAPOL/EAP (802.1X) |
| Network | IPv4, IPv6 (+ extension headers), ICMP, ICMPv6/NDP, IGMP, ESP/AH (IPsec) |
| Transport | TCP, UDP, SCTP |
| Redundancy | VRRP, HSRP |
| Tunnel | GRE, VXLAN, ERSPAN, GTP-U |
| Application | DNS, DHCP, HTTP, NTP, SNMP, TLS, QUIC, RADIUS, Kerberos, LDAP, BGP, OSPF, NetFlow/IPFIX, SIP/RTP, Zigbee, LoRaWAN, BT |
| Payload | Raw |

Most application-layer protocols load on demand via the `contrib` registry. See `pkg/layers` and `pkg/contrib` for the full list.

## Installation

```bash
go get github.com/smallnest/goscapy
```

## Quick Start

### Build and parse a packet

Import the module root. Pass layers from outermost to innermost, with source
before destination. `New` returns a packet; `Build` serializes it to bytes.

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

`Parse` expects an Ethernet frame. For bare IP packets use `ParseAs(raw, "IP")`
or `ParseAs(raw, "IPv6")`. Pass `pkt`, not `raw`, to `sendrecv.Send` or `sendrecv.Sendp`.

`New` also accepts builders from `pkg/goscapy` and layers from `pkg/layers`.
It binds fields on the supplied layers without copying them. Use fresh layers
for independent packets. Existing `Over` chains and shortcuts still work.
For IPv6 Echo exchanges, compose `goscapy.IPv6`, `goscapy.ICMPv6`, and
`goscapy.ICMPv6Echo`.

### Read a field

```go
if port, ok := goscapy.Field[uint16](decoded, "UDP", "dport"); ok {
    fmt.Println(port)
}
```

`Field[T]` reads the first matching layer without converting the value. A nil
packet, missing layer or field, or failed type assertion returns `ok == false`.
A zero port still returns `true`. Use `GetNthLayer` for inner headers.

### Validate and receive responses

`pkt.Validate()` checks MAC, IPv4 and IPv6 field encoding and required
conditional fields without sending anything. Always check `Build` errors too.

For `pkg/sendrecv`, configure the interface and a positive `Timeout` once.
Call `cfg.FirstResponse(ctx, pkt)` for one result or `cfg.Responses(ctx, pkt)`
for a slice. Each call sends the packet. A timeout without a response returns
`nil, nil`. `Responses` honors `FirstOnly` and can return partial results with an
error. A nil `Match` accepts every packet; `sendrecv.DefaultMatch(pkt)` uses
the same matching rules as `Sr`, including IPv4 and IPv6 replies, ICMP and
ICMPv6 Echo, and TCP SYN-ACK or RST for a SYN probe. Set `L2` for Ethernet frames.

### Sniff Packets

Use `github.com/smallnest/goscapy/pkg/sniff` for both files and live capture.
With a `context.Context` named `ctx`, iterate over a pcap or pcapng file:

```go
cfg := sniff.OfflineConfig{Path: "capture.pcap", Count: 5}
for pkt, err := range cfg.Packets(ctx) {
    if err != nil {
        return err
    }
    fmt.Println(pkt.Summary())
}
```

For live capture, change only `cfg` to `sniff.SniffConfig{Iface: "eth0", Count: 5}`.
Iteration is synchronous. `break` releases the file or receiver without a separate
stop call. Errors, including cancellation, yield a final `(nil, err)` unless you
already exited the loop. `cfg.PacketsFrom(ctx, reader)` reads an offline capture
from an `io.Reader` without closing it. Callback and channel APIs remain available.

## Documentation

Full documentation is available at [pkg.go.dev/github.com/smallnest/goscapy](https://pkg.go.dev/github.com/smallnest/goscapy).

### Packages

| Package | Description |
|---------|-------------|
| `goscapy` (module root) | `New`, common layers, `Parse`, `ParseAs`, `Field` |
| `pkg/goscapy` | Complete protocol builders and shortcut functions |
| `pkg/packet` | Core packet/layer types, build, dissect, field binding |
| `pkg/layers` | Protocol layer definitions (Ethernet, ARP, IP, TCP, UDP, ICMP, Raw) |
| `pkg/sendrecv` | Raw socket send/receive, config-driven exchanges, match functions, batch I/O |
| `pkg/sniff` | Live/offline packet iterators, callbacks, channels, and BPF filtering |
| `pkg/bpf` | Pure-Go classic BPF assembler and interpreter (no tcpdump dependency) |
| `pkg/packetlist` | Batch container for captured packets: filter, sessions, statistics, pcap I/O |
| `pkg/external` | Bridge packets to tcpdump/tshark/Wireshark for inspection |
| `pkg/answer` | AnsweringMachine framework for service emulation |
| `pkg/fields` | Field type system (serialization, deserialization) |

### Shortcut Functions

| Function | Protocol Stack |
|----------|---------------|
| `EtherIP` | Ethernet + IPv4 + Payload |
| `EtherIPICMP` | Ethernet + IPv4 + ICMP |
| `EtherIPTCP` | Ethernet + IPv4 + TCP |
| `EtherIPUDP` | Ethernet + IPv4 + UDP |
| `EtherARP` | Ethernet + ARP |
| `IPICMP` | IPv4 + ICMP (no Ethernet) |
| `IPTCP` | IPv4 + TCP (no Ethernet) |
| `IPUDP` | IPv4 + UDP (no Ethernet) |

### Builders

| Builder | Key Methods |
|---------|-------------|
| `EthernetBuilder` | `SrcMAC`, `DstMAC`, `Type` |
| `IPBuilder` | `SrcIP`, `DstIP`, `TTL`, `Proto`, `ID`, `Frag` |
| `ICMPBuilder` | `Type`, `Code`, `ID`, `Seq` |
| `TCPBuilder` | `SrcPort`, `DstPort`, `Flags`, `Seq`, `Ack`, `Window`, `Options` |
| `UDPBuilder` | `SrcPort`, `DstPort` |
| `ARPBuilder` | `Op`, `SrcMAC`, `SrcIP`, `DstMAC`, `DstIP` |
| `IPv6Builder` | `SrcIP`, `DstIP`, `NH`, `HLim`, `TC`, `FL` |
| `ICMPv6Builder` | `Type`, `Code` |

## Platform Support

| Platform | L2 Send/Recv | L3 Send/Recv | BPF Filter | Loopback |
|----------|:------------:|:------------:|:----------:|:--------:|
| macOS (Darwin) | BPF | AF_INET | kernel BPF | lo0 |
| Linux | AF_PACKET | AF_INET | SO_ATTACH_FILTER | lo |

## Requirements

- Go 1.26+
- macOS or Linux
- Root/administrator privileges for raw socket operations
- `tcpdump` (optional, for BPF filter string compilation via `sniff.CompileFilter`)

## Makefile

```bash
make build         # Build all packages
make test          # Run all tests
make test-race     # Run tests with race detector
make test-cover    # Run tests with coverage profile
make bench         # Run benchmarks
make bench100      # Run each benchmark for 100 iterations with allocation stats
make lint          # Run golangci-lint
make fmt           # Format code
make vet           # Run go vet
make check         # Run fmt + vet + lint + test
```

For a quick comparison of the root API, run
`go test -run='^$' -bench=BenchmarkPacket -benchmem -benchtime=100x -count=5 .`.
The benchmark uses a 1500-byte Ethernet/IPv4/UDP frame. `Build` allocates an
output slice. `BuildInto` reuses a buffer, so consume or copy the result before
writing the next frame into that buffer.

## License

MIT License. See [LICENSE](LICENSE) for details.
