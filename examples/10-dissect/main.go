// 示例 10: 数据包解析（Dissect）示例
//
// 本示例演示如何使用 goscapy 将原始字节解析为结构化的数据包。
// 你将学到:
//   - 如何使用 Parse() 解析原始字节
//   - 如何使用 Field[T] 访问各层字段（MAC、IP、端口等）
//   - 自动协议检测如何工作
//   - 解析引擎的自动协议推断机制
//
// 运行方式: go run main.go
// 注意: 本示例不需要 root 权限。

package main

import (
	"fmt"
	"log"
	"net"

	"github.com/smallnest/goscapy"
	builder "github.com/smallnest/goscapy/pkg/goscapy"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func main() {
	fmt.Println("=== goscapy 示例 10: 数据包解析（Dissect） ===")
	fmt.Println()

	// -----------------------------------------------------------------------
	// 解析简介
	// -----------------------------------------------------------------------
	// goscapy 可以将网络上的原始字节解析为结构化的 Packet 对象。
	// 解析引擎会自动识别协议类型，逐层解析。
	//
	// 例如，一个 Ethernet + IPv4 + TCP 包的原始字节会被解析为:
	//   Layer 0: Ethernet (包含 src/dst MAC)
	//   Layer 1: IPv4     (包含 src/dst IP, TTL, 协议号)
	//   Layer 2: TCP      (包含 src/dst 端口, 标志位)

	// -----------------------------------------------------------------------
	// 第一部分: 构建一个包，然后解析它
	// -----------------------------------------------------------------------
	fmt.Println("--- 第一部分: 构建 → 解析 TCP 包 ---")
	fmt.Println()

	// 先构建一个 Ethernet + IP + TCP 包
	tcpPkt := goscapy.New(
		goscapy.Ethernet("00:11:22:33:44:55", "00:aa:bb:cc:dd:ee"),
		goscapy.IP("192.168.1.100", "10.0.0.1").TTL(64).Proto(layers.IPProtoTCP),
		goscapy.TCP(54321, 80).Seq(1000).Ack(0).Flags(layers.TCPSyn).Window(65535),
	)

	rawBytes, err := tcpPkt.Build()
	if err != nil {
		log.Fatalf("构建包失败: %v", err)
	}

	fmt.Printf("原始字节 (%d 字节) 已生成\n", len(rawBytes))

	// 现在用 Parse 解析这些字节
	// Parse 从 Ethernet 层开始解析
	dissectedPkt, err := goscapy.Parse(rawBytes)
	if err != nil {
		log.Fatalf("解析包失败: %v", err)
	}

	// -----------------------------------------------------------------------
	// 第二部分: 逐层访问解析结果
	// -----------------------------------------------------------------------
	fmt.Println()
	fmt.Println("--- 第二部分: 逐层查看解析结果 ---")
	fmt.Println()

	for i, layer := range dissectedPkt.Layers() {
		fmt.Printf("Layer %d: %s\n", i, layer.Proto())
	}

	fmt.Println()

	// 访问 Ethernet 层
	dstMAC, _ := goscapy.Field[net.HardwareAddr](dissectedPkt, "Ethernet", "dst")
	srcMAC, _ := goscapy.Field[net.HardwareAddr](dissectedPkt, "Ethernet", "src")
	etherType, _ := goscapy.Field[uint16](dissectedPkt, "Ethernet", "type")
	fmt.Printf("  Ethernet:\n")
	fmt.Printf("    目标 MAC: %v\n", dstMAC)
	fmt.Printf("    源 MAC:   %v\n", srcMAC)
	fmt.Printf("    类型:     0x%04x\n", etherType)

	// 访问 IP 层 (IPv4)
	srcIP, _ := goscapy.Field[net.IP](dissectedPkt, "IP", "src")
	dstIP, _ := goscapy.Field[net.IP](dissectedPkt, "IP", "dst")
	ttl, _ := goscapy.Field[uint8](dissectedPkt, "IP", "ttl")
	proto, _ := goscapy.Field[uint8](dissectedPkt, "IP", "proto")
	fmt.Printf("  IP (IPv4):\n")
	fmt.Printf("    源 IP:  %v\n", srcIP)
	fmt.Printf("    目标 IP: %v\n", dstIP)
	fmt.Printf("    TTL:    %v\n", ttl)
	fmt.Printf("    协议:   %v\n", proto)

	// 访问 TCP 层
	srcPort, _ := goscapy.Field[uint16](dissectedPkt, "TCP", "sport")
	dstPort, _ := goscapy.Field[uint16](dissectedPkt, "TCP", "dport")
	flags, _ := goscapy.Field[uint8](dissectedPkt, "TCP", "flags")
	seq, _ := goscapy.Field[uint32](dissectedPkt, "TCP", "seq")
	fmt.Printf("  TCP:\n")
	fmt.Printf("    源端口:  %v\n", srcPort)
	fmt.Printf("    目标端口: %v\n", dstPort)
	fmt.Printf("    标志:    0x%02x\n", flags)
	fmt.Printf("    序列号:  %v\n", seq)

	// -----------------------------------------------------------------------
	// 第三部分: 解析 ICMP 包
	// -----------------------------------------------------------------------
	fmt.Println()
	fmt.Println("--- 第三部分: 解析 ICMP Echo Request ---")
	fmt.Println()

	icmpBytes, err := builder.EtherIPICMP(
		"00:aa:bb:cc:dd:ee",
		"8.8.8.8",
		8, 0,
	)
	if err != nil {
		log.Fatalf("构建 ICMP 包失败: %v", err)
	}

	icmpPkt, err := goscapy.Parse(icmpBytes)
	if err != nil {
		log.Fatalf("解析 ICMP 包失败: %v", err)
	}

	fmt.Println("解析 ICMP 包的协议层:")
	for i, layer := range icmpPkt.Layers() {
		fmt.Printf("  Layer %d: %s\n", i, layer.Proto())
	}

	icmpType, _ := goscapy.Field[uint8](icmpPkt, "ICMP", "type")
	icmpCode, _ := goscapy.Field[uint8](icmpPkt, "ICMP", "code")
	fmt.Printf("  ICMP:\n")
	fmt.Printf("    类型: %v (8=Echo Request)\n", icmpType)
	fmt.Printf("    代码: %v\n", icmpCode)

	// -----------------------------------------------------------------------
	// 第四部分: 解析 VXLAN 隧道包 — 外层 vs 内层 UDP
	// -----------------------------------------------------------------------
	fmt.Println()
	fmt.Println("--- 第四部分: 解析 VXLAN 隧道包 ---")
	fmt.Println()

	// VXLAN 包结构:
	//   外层: [Ethernet → IP → UDP(4789) → VXLAN]
	//   内层: [Ethernet → IP → UDP → Payload]
	//
	// 解析后层栈:
	//   [Ethernet, IP, UDP, VXLAN, Ethernet, IP, UDP]

	// 先构建内层包 (Ethernet + IP + UDP)，并序列化为字节
	innerPkt := goscapy.New(
		goscapy.Ethernet("00:11:22:33:44:55", "00:aa:bb:cc:dd:ee"),
		goscapy.IP("10.0.0.3", "10.0.0.4").Proto(layers.IPProtoUDP),
		goscapy.UDP(12345, 80),
	)

	innerBytes, err := innerPkt.Build()
	if err != nil {
		log.Fatalf("构建内层包失败: %v", err)
	}

	// 将内层包封装在 VXLAN 隧道中
	vxlanWireBytes, err := builder.EtherIPUDPVXLAN(
		"00:11:22:33:44:55", // 外层源 MAC
		"00:aa:bb:cc:dd:ee", // 外层目标 MAC
		"10.0.0.1",          // 外层源 IP
		"10.0.0.2",          // 外层目标 IP
		10001,               // VNI
		innerBytes,          // 内层 Ethernet 帧
	)
	if err != nil {
		log.Fatalf("构建 VXLAN 包失败: %v", err)
	}

	// 解析 VXLAN 包
	vxlanPkt, err := goscapy.Parse(vxlanWireBytes)
	if err != nil {
		log.Fatalf("解析 VXLAN 包失败: %v", err)
	}

	fmt.Println("VXLAN 包协议层栈:")
	for i, l := range vxlanPkt.Layers() {
		fmt.Printf("  Layer %d: %s\n", i, l.Proto())
	}

	fmt.Println()
	fmt.Println("关键: 包中有两个 UDP 层!")
	fmt.Println("  GetLayer(\"UDP\") 只能返回第一个匹配的层 = 外层 UDP")
	fmt.Println()

	// 方法一: 使用 GetLayers 获取所有同名层
	// Field[T] 只读取第一个匹配层，因此多同名层仍通过层对象访问
	udpLayers := vxlanPkt.GetLayers("UDP")
	fmt.Printf("  UDP 层总数: %d\n", len(udpLayers))

	if len(udpLayers) != 2 {
		log.Fatalf("期望 VXLAN 内外各一层 UDP，实际有 %d 层", len(udpLayers))
	}
	outerUDP := udpLayers[0]
	innerUDP := udpLayers[1]

	outerSport, _ := packet.Field[uint16](outerUDP, "sport")
	outerDport, _ := packet.Field[uint16](outerUDP, "dport")
	fmt.Printf("  外层 UDP: sport=%v, dport=%v (VXLAN 封装)\n", outerSport, outerDport)

	innerSport, _ := packet.Field[uint16](innerUDP, "sport")
	innerDport, _ := packet.Field[uint16](innerUDP, "dport")
	fmt.Printf("  内层 UDP: sport=%v, dport=%v (隧道内实际业务)\n", innerSport, innerDport)

	// 同样可以得到外层和内层 IP
	ipLayers := vxlanPkt.GetLayers("IP")
	if len(ipLayers) == 2 {
		outerSrcIP, _ := ipLayers[0].Get("src")
		outerDstIP, _ := ipLayers[0].Get("dst")
		innerSrcIP, _ := ipLayers[1].Get("src")
		innerDstIP, _ := ipLayers[1].Get("dst")
		fmt.Printf("  外层 IP: %v → %v\n", outerSrcIP, outerDstIP)
		fmt.Printf("  内层 IP: %v → %v (VXLAN 隧道内)\n", innerSrcIP, innerDstIP)
	}

	fmt.Println()
	fmt.Println("  方法二: 使用 GetNthLayer 按序号获取")
	fmt.Println("    GetNthLayer(\"IP\", 0)  → 外层 IP")
	fmt.Println("    GetNthLayer(\"IP\", 1)  → 内层 IP")
	fmt.Println("    GetNthLayer(\"UDP\", 0) → 外层 UDP")
	fmt.Println("    GetNthLayer(\"UDP\", 1) → 内层 UDP")

	if vni, ok := goscapy.Field[uint32](vxlanPkt, "VXLAN", "vni"); ok {
		fmt.Printf("\n  VNI (VXLAN 网络标识符): %v\n", vni)
	}

	// -----------------------------------------------------------------------
	// 第五部分: 检查协议层是否存在
	// -----------------------------------------------------------------------
	fmt.Println()
	fmt.Println("--- 第五部分: 检查协议层 ---")
	fmt.Println()

	fmt.Printf("  包含 Ethernet 层? %v\n", dissectedPkt.HasLayer("Ethernet"))
	fmt.Printf("  包含 IP 层?       %v\n", dissectedPkt.HasLayer("IP"))
	fmt.Printf("  包含 TCP 层?      %v\n", dissectedPkt.HasLayer("TCP"))
	fmt.Printf("  包含 UDP 层?      %v\n", dissectedPkt.HasLayer("UDP"))
	fmt.Printf("  总层数:           %d\n", dissectedPkt.Len())

	// -----------------------------------------------------------------------
	// 解析 API 参考
	// -----------------------------------------------------------------------
	fmt.Println()
	fmt.Println("--- 解析 API 参考 ---")
	fmt.Println()
	fmt.Println("  goscapy.Parse(raw)             - 从 Ethernet 开始解析")
	fmt.Println("  goscapy.ParseAs(raw, \"IP\")     - 从 IP (IPv4) 开始解析 (无 Ethernet)")
	fmt.Println("  goscapy.ParseAs(raw, \"IPv6\")   - 从 IPv6 开始解析")
	fmt.Println()
	fmt.Println("  pkt.GetLayer(\"TCP\")   - 获取指定协议层")
	fmt.Println("  pkt.HasLayer(\"UDP\")   - 检查协议层是否存在")
	fmt.Println("  pkt.Layers()           - 获取所有层")
	fmt.Println("  goscapy.Field[uint16](pkt, \"TCP\", \"sport\") - 获取类型化字段值")
	fmt.Println()
	fmt.Println("下一步: 运行 11-send 示例，学习如何发送数据包")
}
