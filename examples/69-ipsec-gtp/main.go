// 示例 69: IPsec 与 GTP — ESP / AH / GTP-U
//
// 本示例演示 goscapy 新增的三个协议:
//   - ESP（封装安全载荷，IP 协议号 50）— 把密文作为不透明数据承载
//   - AH（认证头，IP 协议号 51）— payload len 由 ICV 长度自动计算，nh 链接上层
//   - GTP-U（移动核心网用户面，UDP 2152）— G-PDU 承载内层 IP 包
//
// 运行方式: go run main.go

package main

import (
	"fmt"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/layers"
)

func main() {
	fmt.Println("=== goscapy 示例 69: IPsec 与 GTP ===")
	fmt.Println()

	// --- ESP ---
	fmt.Println("--- ESP（IP 协议号 50）---")
	esp := layers.NewESPWith(0xDEADBEEF, 1)
	_ = esp.Set("data", []byte{0xAA, 0xBB, 0xCC, 0xDD})
	epkt := goscapy.New(
		goscapy.IP("192.168.1.1", "10.0.0.1"),
		esp,
	)
	raw, _ := epkt.Build()
	fmt.Printf("  %s（%d 字节）\n", epkt.String(), len(raw))
	d, _ := goscapy.ParseAs(raw, "IP")
	fmt.Printf("  解析: %s\n\n", d.String())

	// --- AH ---
	fmt.Println("--- AH（IP 协议号 51，保护 TCP）---")
	ah := layers.NewAHWith(layers.IPProtoTCP, 0x11223344, 5)
	_ = ah.Set("icv", make([]byte, 12)) // 12 字节 ICV → len 字段自动算为 4
	apkt := goscapy.New(
		goscapy.IP("192.168.1.1", "10.0.0.1"),
		ah,
		goscapy.TCP(1234, 443),
	)
	raw2, _ := apkt.Build()
	fmt.Printf("  %s（%d 字节）\n", apkt.String(), len(raw2))
	d2, _ := goscapy.ParseAs(raw2, "IP")
	fmt.Printf("  解析: %s（AH.nh 链接到 TCP）\n\n", d2.String())

	// --- GTP-U ---
	fmt.Println("--- GTP-U（UDP 2152，G-PDU 承载内层 IP）---")
	gtp := layers.NewGTPWith(layers.GTPMsgGPDU, 0xCAFEBABE)
	gpkt := goscapy.New(
		goscapy.IP("10.0.0.1", "10.0.0.2"),
		goscapy.UDP(layers.GTPUPort, layers.GTPUPort),
		gtp,
		goscapy.IP("192.168.1.1", "8.8.8.8"),
		goscapy.ICMP(layers.ICMPEchoRequest, 0),
	)
	raw3, _ := gpkt.Build()
	fmt.Printf("  %s（%d 字节）\n", gpkt.String(), len(raw3))
	d3, _ := goscapy.ParseAs(raw3, "IP")
	fmt.Printf("  解析: %s（GTP 后还原内层 IP/ICMP）\n", d3.String())
}
