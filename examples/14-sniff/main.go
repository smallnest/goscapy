// 示例 14: 包嗅探（Sniff）示例
//
// ⚠️  需要 root 权限: sudo go run main.go
//
// 本示例演示如何使用 goscapy 捕获网络上的实时流量。
// 你将学到:
//   - SniffConfig.Packets() 迭代器方式的包捕获
//   - 提前 break 退出循环并自动关闭接收器
//   - BPF 过滤器的使用
//   - 如何控制捕获数量和超时
//
// 运行方式: sudo go run main.go [接口名]
// 示例:     sudo go run main.go en0       (macOS)
//           sudo go run main.go eth0      (Linux)
//
// 注意: 包嗅探需要 root 权限 (sudo) 或 CAP_NET_RAW 能力。

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/smallnest/goscapy/pkg/sniff"
)

func main() {
	fmt.Println("=== goscapy 示例 14: 包嗅探 ===")
	fmt.Println()

	iface := defaultIface()
	if len(os.Args) > 1 {
		iface = os.Args[1]
	}
	fmt.Printf("使用网络接口: %s\n", iface)
	fmt.Println()

	// -----------------------------------------------------------------------
	// 第一部分: 迭代器方式捕获 10 个包
	// -----------------------------------------------------------------------
	fmt.Println("--- 第一部分: 迭代器方式捕获 10 个包 ---")
	fmt.Println()

	// SniffConfig 配置嗅探参数
	cfg := sniff.SniffConfig{
		Iface:   iface,            // 网络接口
		Count:   10,               // 最多捕获 10 个包
		Timeout: 10 * time.Second, // 总超时 10 秒
	}

	count := 0
	var captureErr error
	fmt.Println("开始嗅探 (最多 10 个包, 超时 10s)...")
	for pkt, err := range cfg.Packets(context.Background()) {
		if err != nil {
			captureErr = err
			break
		}
		count++
		fmt.Printf("  包 %d: ", count)

		// 打印每个协议层
		for i, layer := range pkt.Layers() {
			if i > 0 {
				fmt.Print(" → ")
			}
			fmt.Print(layer.Proto())
		}
		fmt.Println()
	}
	if captureErr != nil {
		fmt.Printf("  嗅探失败 (需要 root 权限): %v\n", captureErr)
		fmt.Println("  请使用: sudo go run main.go")
	} else {
		fmt.Printf("  嗅探完成, 共捕获 %d 个包\n", count)
	}
	fmt.Println()

	// -----------------------------------------------------------------------
	// 第二部分: 带 BPF 过滤并在达标后提前 break
	// -----------------------------------------------------------------------
	fmt.Println("--- 第二部分: 过滤并提前退出 ---")
	fmt.Println()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	filterCfg := sniff.SniffConfig{
		Iface:   iface,
		Filter:  "tcp", // 只捕获 TCP
		Count:   5,
		Timeout: 5 * time.Second,
	}

	fmt.Println("开始嗅探 TCP, 捕获 3 个后提前退出...")
	filterCount := 0
	captureErr = nil
	for pkt, err := range filterCfg.Packets(ctx) {
		if err != nil {
			captureErr = err
			break
		}
		filterCount++
		fmt.Printf("  TCP 包 %d: ", filterCount)
		for i, layer := range pkt.Layers() {
			if i > 0 {
				fmt.Print(" → ")
			}
			fmt.Print(layer.Proto())
		}
		fmt.Println()
		if filterCount == 3 {
			break // 提前退出会关闭接收器，不需要 stop()
		}
	}
	if captureErr != nil {
		fmt.Printf("  过滤嗅探失败: %v\n", captureErr)
	} else {
		fmt.Printf("  过滤嗅探完成, 共捕获 %d 个 TCP 包\n", filterCount)
	}
	fmt.Println()

	// -----------------------------------------------------------------------
	// 常用 BPF 过滤表达式
	// -----------------------------------------------------------------------
	fmt.Println("--- 常用 BPF 过滤表达式 ---")
	fmt.Println()
	fmt.Println("  \"tcp\"               - 所有 TCP 流量")
	fmt.Println("  \"udp\"               - 所有 UDP 流量")
	fmt.Println("  \"icmp\"              - 所有 ICMP 流量")
	fmt.Println("  \"tcp port 80\"       - HTTP 流量")
	fmt.Println("  \"tcp port 443\"      - HTTPS 流量")
	fmt.Println("  \"host 8.8.8.8\"      - 与 8.8.8.8 的通信")
	fmt.Println("  \"src host 10.0.0.1\" - 来自 10.0.0.1 的包")
	fmt.Println("  \"dst port 53\"       - 目标端口 53 (DNS)")
	fmt.Println("  \"tcp and port 80\"   - 组合条件")
	fmt.Println("  \"not port 22\"       - 排除 SSH")
	fmt.Println()
	fmt.Println("下一步: 运行 15-bpf-filter 示例，学习 BPF 过滤器编译")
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
