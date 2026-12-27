// 示例 26: DHCP 客户端
//
// 本示例演示如何使用 goscapy 实现 DHCP DORA 交互流程，从 DHCP 服务器获取 IP。
// 你将学到:
//   - DHCP Discover/Offer/Request/ACK 四步交互
//   - 广播和单播 DHCP 消息的区别
//   - DHCP option 的解析
//
// 运行方式: sudo go run main.go [选项]
// 示例:     sudo go run main.go
//           sudo go run main.go -iface en0
//
// ⚠️  需要 root 权限 (sudo) 或 CAP_NET_RAW 能力。

package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"time"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/fields"
	builder "github.com/smallnest/goscapy/pkg/goscapy"
	"github.com/smallnest/goscapy/pkg/layers/dhcp"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

func main() {
	iface := flag.String("iface", "", "网络接口 (默认自动选择)")
	flag.Parse()

	ifaceVal := *iface
	if ifaceVal == "" {
		ifaceVal = defaultIface()
	}

	mac := getMAC(ifaceVal)
	if mac == nil {
		fmt.Fprintf(os.Stderr, "无法获取接口 %s 的 MAC 地址\n", ifaceVal)
		os.Exit(1)
	}

	xid := rand.Uint32()

	fmt.Printf("=== DHCP 客户端 ===\n")
	fmt.Printf("接口: %s, MAC: %s\n\n", ifaceVal, formatMAC(mac))

	// Step 1: DHCP Discover (广播)
	fmt.Println("[1/4] 发送 DHCP Discover (广播)...")
	discoverPkt := buildDHCPDiscover(xid, mac)
	offerPkt, err := sendrecv.SendRecvConfig{
		Interface: ifaceVal,
		Timeout:   3 * time.Second,
		L2:        true,
		Match:     matchDHCP(discoverPkt, dhcp.DHCPOFFER),
	}.FirstResponse(context.Background(), discoverPkt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Discover 失败: %v\n", err)
		os.Exit(1)
	}
	if offerPkt == nil {
		fmt.Println("  未收到 DHCP Offer (超时)")
		os.Exit(1)
	}

	yiaddr, ok := goscapy.Field[net.IP](offerPkt, "DHCP", "yiaddr")
	if !ok {
		fmt.Fprintln(os.Stderr, "DHCP Offer 缺少 yiaddr")
		os.Exit(1)
	}
	serverIP := getDHCPServerID(offerPkt)

	fmt.Printf("  收到 DHCP Offer!\n")
	fmt.Printf("  分配 IP: %s\n", yiaddr)
	fmt.Printf("  DHCP 服务器: %s\n\n", serverIP)

	// Step 2: DHCP Request (广播)
	fmt.Println("[2/4] 发送 DHCP Request (广播)...")
	requestPkt := buildDHCPRequest(xid, mac, yiaddr.String(), serverIP)
	ackPkt, err := sendrecv.SendRecvConfig{
		Interface: ifaceVal,
		Timeout:   5 * time.Second,
		L2:        true,
		Match:     matchDHCP(requestPkt, dhcp.DHCPACK),
	}.FirstResponse(context.Background(), requestPkt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Request 失败: %v\n", err)
		os.Exit(1)
	}
	if ackPkt == nil {
		fmt.Println("  未收到 DHCP ACK (超时)")
		os.Exit(1)
	}

	assignedIP, _ := goscapy.Field[net.IP](ackPkt, "DHCP", "yiaddr")

	fmt.Printf("  收到 DHCP ACK!\n")
	fmt.Printf("  分配 IP: %s\n", assignedIP)

	// 解析 DHCP Options
	parseDHCPOptions(ackPkt)

	fmt.Println("\n=== DHCP DORA 流程完成 ===")
}

func buildDHCPDiscover(xid uint32, chaddr []byte) *goscapy.Packet {
	return goscapy.New(
		goscapy.Ethernet(formatMAC(chaddr), "ff:ff:ff:ff:ff:ff"),
		goscapy.IP("0.0.0.0", "255.255.255.255").TTL(64),
		goscapy.UDP(68, 67),
		builder.NewDHCP().Op(dhcp.BOOTREQUEST).
			XID(xid).
			CHAddr(chaddr).
			MessageType(dhcp.DHCPDISCOVER),
	)
}

func buildDHCPRequest(xid uint32, chaddr []byte, requestedIP, serverID string) *goscapy.Packet {
	opts := []fields.TLVOption{
		dhcp.NewMessageTypeOption(dhcp.DHCPREQUEST),
		dhcp.NewRequestedIPOption(requestedIP),
		dhcp.NewServerIDOption(serverID),
	}
	return goscapy.New(
		goscapy.Ethernet(formatMAC(chaddr), "ff:ff:ff:ff:ff:ff"),
		goscapy.IP("0.0.0.0", "255.255.255.255").TTL(64),
		goscapy.UDP(68, 67),
		builder.NewDHCP().Op(dhcp.BOOTREQUEST).
			XID(xid).
			CHAddr(chaddr).
			Options(dhcp.BuildDHCPOptions(opts)),
	)
}

func matchDHCP(pkt *goscapy.Packet, expectedType uint8) sendrecv.MatchFunc {
	defaultMatch := sendrecv.DefaultMatch(pkt)
	return func(sent, received *goscapy.Packet) bool {
		if !defaultMatch(sent, received) {
			return false
		}
		options, ok := goscapy.Field[[]byte](received, "DHCP", "options")
		if !ok {
			return false
		}
		opts, err := dhcp.ParseDHCPOptions(options)
		return err == nil && dhcp.GetMessageType(opts) == expectedType
	}
}

func parseIPOption(opt *fields.TLVOption) string {
	if opt == nil || len(opt.Value) < 4 {
		return ""
	}
	return net.IP(opt.Value[:4]).String()
}

func parseIPsOption(opt *fields.TLVOption) []string {
	if opt == nil || len(opt.Value)%4 != 0 {
		return nil
	}
	var ips []string
	for i := 0; i < len(opt.Value); i += 4 {
		ips = append(ips, net.IP(opt.Value[i:i+4]).String())
	}
	return ips
}

func parseUint32Option(opt *fields.TLVOption) uint32 {
	if opt == nil || len(opt.Value) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(opt.Value[:4])
}

func getDHCPServerID(pkt *goscapy.Packet) string {
	// First check Option 54 (Server Identifier)
	if optBytes, ok := goscapy.Field[[]byte](pkt, "DHCP", "options"); ok {
		if opts, err := dhcp.ParseDHCPOptions(optBytes); err == nil {
			if serverIDOpt := dhcp.GetDHCPOption(opts, dhcp.OptServerID); serverIDOpt != nil {
				return parseIPOption(serverIDOpt)
			}
		}
	}
	// Fallback to siaddr field
	if siaddr, ok := goscapy.Field[net.IP](pkt, "DHCP", "siaddr"); ok {
		return siaddr.String()
	}
	return "0.0.0.0"
}

func parseDHCPOptions(pkt *goscapy.Packet) {
	fmt.Println("\n--- DHCP 配置信息 ---")

	optBytes, ok := goscapy.Field[[]byte](pkt, "DHCP", "options")
	if !ok {
		return
	}
	opts, err := dhcp.ParseDHCPOptions(optBytes)
	if err != nil {
		return
	}

	if subnetOpt := dhcp.GetDHCPOption(opts, dhcp.OptSubnetMask); subnetOpt != nil {
		fmt.Printf("  子网掩码: %s\n", parseIPOption(subnetOpt))
	}
	if routerOpt := dhcp.GetDHCPOption(opts, dhcp.OptRouter); routerOpt != nil {
		fmt.Printf("  网关: %s\n", parseIPOption(routerOpt))
	}
	if dnsOpt := dhcp.GetDHCPOption(opts, dhcp.OptDNS); dnsOpt != nil {
		fmt.Printf("  DNS: %v\n", parseIPsOption(dnsOpt))
	}
	if leaseTimeOpt := dhcp.GetDHCPOption(opts, dhcp.OptLeaseTime); leaseTimeOpt != nil {
		lt := parseUint32Option(leaseTimeOpt)
		fmt.Printf("  租约时间: %d 秒 (%d 小时)\n", lt, lt/3600)
	}
	if yiaddr, ok := goscapy.Field[net.IP](pkt, "DHCP", "yiaddr"); ok {
		fmt.Printf("  分配 IP: %s\n", yiaddr)
	}
}

func getMAC(iface string) []byte {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	return i.HardwareAddr
}

func formatMAC(b []byte) string {
	if len(b) < 6 {
		return "00:00:00:00:00:00"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func defaultIface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "en0"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		if len(addrs) > 0 {
			return iface.Name
		}
	}
	return "en0"
}
