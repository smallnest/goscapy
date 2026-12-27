// 示例 01: Ethernet + IPv4 基础包构建
//
// 本示例演示如何使用 goscapy 的 Builder API 构建最基础的网络数据包。
// 你将学到:
//   - 如何创建 Ethernet 帧（设置源/目 MAC 地址）
//   - 如何创建 IPv4 头（设置源/目 IP 地址、TTL、协议号）
//   - Builder API 的链式调用风格
//   - New() 按从外到内的顺序组合协议层
//   - 如何将构建好的包序列化为原始字节
//
// 运行方式: go run main.go
// 注意: 本示例仅构建数据包，不需要 root 权限。

package main

import (
	"fmt"
	"log"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/layers"
)

func main() {
	fmt.Println("=== goscapy 示例 01: Ethernet + IPv4 基础包构建 ===")
	fmt.Println()

	pkt := goscapy.New(
		goscapy.Ethernet("00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff"),
		goscapy.IP("192.168.1.100", "192.168.1.1").TTL(64).Proto(layers.IPProtoTCP).ID(0x1234),
	)
	if err := pkt.Validate(); err != nil {
		log.Fatalf("地址校验失败: %v", err)
	}

	rawBytes, err := pkt.Build()
	if err != nil {
		log.Fatalf("构建数据包失败: %v", err)
	}

	fmt.Println("构建成功! Ethernet + IPv4 数据包:")
	fmt.Printf("  总长度: %d 字节\n", len(rawBytes))
	fmt.Printf("  Hex dump:\n%s\n", formatHexDump(rawBytes))

	// -----------------------------------------------------------------------
	// 解读输出
	// -----------------------------------------------------------------------
	// 输出的字节结构如下:
	//   [0-5]   目标 MAC: ff:ff:ff:ff:ff:ff (6 字节)
	//   [6-11]  源 MAC:   00:11:22:33:44:55 (6 字节)
	//   [12-13] EtherType: 08 00 (IPv4)
	//   [14]    Version + IHL: 45 (IPv4, 20 字节头)
	//   [15]    TOS: 00
	//   [16-17] Total Length: 00 14 (20 字节)
	//   [18-19] Identification: 12 34
	//   ... 后面是 IP 头的其他字段

	fmt.Println("提示: Ethernet 头 14 字节 + IPv4 头 20 字节 = 34 字节")
	fmt.Println("下一步: 运行 02-tcp-udp 示例，学习如何在 IP 上叠加传输层协议")
}

// formatHexDump 将字节格式化为易读的 hex dump 格式
func formatHexDump(data []byte) string {
	var result string
	for i := 0; i < len(data); i += 16 {
		// 偏移量
		result += fmt.Sprintf("  %04x  ", i)

		// Hex 部分
		for j := 0; j < 16; j++ {
			if i+j < len(data) {
				result += fmt.Sprintf("%02x ", data[i+j])
			} else {
				result += "   "
			}
			if j == 7 {
				result += " "
			}
		}

		// ASCII 部分
		result += " |"
		for j := 0; j < 16 && i+j < len(data); j++ {
			b := data[i+j]
			if b >= 32 && b <= 126 {
				result += string(b)
			} else {
				result += "."
			}
		}
		result += "|\n"
	}
	return result
}
