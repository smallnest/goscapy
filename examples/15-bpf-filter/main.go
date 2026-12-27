// 示例 15: BPF 过滤器示例
//
// 本示例演示如何使用 BPF (Berkeley Packet Filter) 过滤器。
// 你将学到:
//   - BPF 过滤表达式语法
//   - 如何编译 BPF 过滤器
//   - 常用的过滤模式
//   - 过滤器与嗅探的配合使用
//
// 运行方式: sudo go run main.go [接口名]
// 注意: 常见过滤表达式由内置纯 Go 汇编器直接编译，无需 tcpdump 或 root。
//       内置汇编器不支持的表达式会回退到 tcpdump（可能需要安装 tcpdump，
//       macOS 上还可能要求 root 权限）。

package main

import (
	"fmt"
	"os"

	"github.com/smallnest/goscapy/pkg/sendrecv"
	"github.com/smallnest/goscapy/pkg/sniff"
)

func main() {
	fmt.Println("=== goscapy 示例 15: BPF 过滤器 ===")
	fmt.Println()

	// -----------------------------------------------------------------------
	// BPF 过滤器简介
	// -----------------------------------------------------------------------
	// BPF (Berkeley Packet Filter) 是内核级别的包过滤机制。
	// goscapy 使用 tcpdump 的过滤语法，通过 CompileFilter() 编译为
	// 原始的 BPF 指令，然后传给接收器在内核层面过滤。
	// CompileFilter() 会先尝试内置的纯 Go 汇编器，覆盖常见表达式；
	// 只有它不支持的表达式才回退到 tcpdump。
	//
	// 优点:
	//   - 内核层面过滤，性能极高
	//   - 不需要的包不会从内核拷贝到用户空间
	//   - 类 tcpdump 语法，易于使用

	// 可选指定接口：指定时通过 tcpdump -i <iface> 编译表达式；
	// 不指定时 CompileFilter 优先使用内置汇编器。
	iface := ""
	if len(os.Args) > 1 {
		iface = os.Args[1]
	}

	// -----------------------------------------------------------------------
	// 第一部分: 编译基本过滤器
	// -----------------------------------------------------------------------
	fmt.Println("--- 第一部分: 编译基本过滤器 ---")
	fmt.Println()

	filters := []string{
		"tcp",
		"udp",
		"icmp",
		"tcp port 80",
		"host 8.8.8.8",
		"src net 192.168.0.0/16",
	}

	compileOK := false
	for _, f := range filters {
		var insns []sendrecv.BPFInstruction
		var err error
		if iface != "" {
			insns, err = sniff.CompileFilterOnIface(f, iface)
		} else {
			insns, err = sniff.CompileFilter(f)
		}
		if err != nil {
			fmt.Printf("  过滤器 %q: 编译失败 (%v)\n", f, err)
			continue
		}
		compileOK = true
		fmt.Printf("  过滤器 %q: %d 条 BPF 指令\n", f, len(insns))
		for i, ins := range insns {
			fmt.Printf("    [%d] op=0x%04x jt=%d jf=%d k=0x%08x\n",
				i, ins.Op, ins.Jt, ins.Jf, ins.K)
		}
		fmt.Println()
	}

	if !compileOK {
		fmt.Println("  ⚠️  所有过滤器编译失败。可能原因:")
		fmt.Println("     - 指定了接口，但系统未安装 tcpdump 或没有执行权限")
		fmt.Println("     - 表达式超出内置汇编器支持范围，且回退 tcpdump 失败")
		fmt.Println("     - macOS 上回退 tcpdump 时需要 root 权限 (sudo)")
		fmt.Println()
	}

	// -----------------------------------------------------------------------
	// 第二部分: 使用预编译的 BPF 指令
	// -----------------------------------------------------------------------
	fmt.Println("--- 第二部分: 预编译 BPF 指令 ---")
	fmt.Println()
	fmt.Println("你可以预先编译过滤器，然后传给 SniffConfig.Instructions:")
	fmt.Println()

	// 编译 "tcp port 80" 过滤器
	var instructions []sendrecv.BPFInstruction
	if iface != "" {
		instructions, _ = sniff.CompileFilterOnIface("tcp port 80", iface)
	} else {
		instructions, _ = sniff.CompileFilter("tcp port 80")
	}

	if instructions != nil {
		// 使用预编译的指令创建 SniffConfig
		_ = sniff.SniffConfig{
			Iface:        sendrecv.LoopbackName(),
			Instructions: instructions, // 预编译的 BPF 指令
			Count:        10,
		}
		fmt.Println("  预编译 'tcp port 80' 成功，可传给 SniffConfig.Instructions")
	} else {
		fmt.Println("  预编译 'tcp port 80' 失败")
	}
	fmt.Println()

	// -----------------------------------------------------------------------
	// 第三部分: 使用 BPFInstruction 直接构造
	// -----------------------------------------------------------------------
	fmt.Println("--- 第三部分: 手动构造 BPF 指令 ---")
	fmt.Println()
	fmt.Println("你也可以直接构造 BPFInstruction，不需要 tcpdump:")
	fmt.Println()

	// 示例: 一个简单的 "accept all" 过滤器
	// BPF 指令: ret #65535 (接受所有包，最大抓取 65535 字节)
	manualInstructions := []sendrecv.BPFInstruction{
		{Op: 0x06, Jt: 0, Jf: 0, K: 0x0000FFFF}, // RET #65535
	}
	fmt.Printf("  手动构造的 'accept all' 过滤器: %d 条指令\n", len(manualInstructions))
	fmt.Println()

	// 也可以用于 OpenFilteredReceiver
	_, _ = sendrecv.OpenFilteredReceiver(sendrecv.LoopbackName(), manualInstructions)
	fmt.Println("  可传给 sendrecv.OpenFilteredReceiver 或 SniffConfig.Instructions")
	fmt.Println()

	// -----------------------------------------------------------------------
	// BPF 过滤语法参考
	// -----------------------------------------------------------------------
	fmt.Println("--- BPF 过滤语法参考 ---")
	fmt.Println()
	fmt.Println("协议限定:")
	fmt.Println("  tcp, udp, icmp, icmp6, ip, ip6, arp, rarp")
	fmt.Println()
	fmt.Println("地址过滤:")
	fmt.Println("  host 8.8.8.8              - 指定主机")
	fmt.Println("  src host 192.168.1.1      - 源主机")
	fmt.Println("  dst host 10.0.0.1         - 目标主机")
	fmt.Println("  net 192.168.0.0/16        - 网段")
	fmt.Println()
	fmt.Println("端口过滤:")
	fmt.Println("  port 80                   - 源或目标端口")
	fmt.Println("  src port 53               - 源端口")
	fmt.Println("  dst port 443              - 目标端口")
	fmt.Println("  portrange 80-90           - 端口范围")
	fmt.Println()
	fmt.Println("组合条件:")
	fmt.Println("  and / &&    - 与")
	fmt.Println("  or  / ||    - 或")
	fmt.Println("  not / !     - 非")
	fmt.Println()
	fmt.Println("示例:")
	fmt.Println("  \"tcp port 80 and host 10.0.0.1\"")
	fmt.Println("  \"not port 22 and not port 53\"")
	fmt.Println("  \"tcp[tcpflags] & tcp-syn != 0\"    - SYN 包")
	fmt.Println("  \"greater 1000\"                      - 大于 1000 字节")
	fmt.Println()
	fmt.Println("说明: 常见协议/地址/端口/布尔组合由内置汇编器直接支持；")
	fmt.Println("      更复杂的 tcpdump 表达式（如 net、tcp[tcpflags]）需要 tcpdump。")
	fmt.Println()
	fmt.Println("下一步: 运行 16-shortcuts 示例，学习所有 Shortcut 函数")
}
