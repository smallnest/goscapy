// 本示例先在内存中生成一个 pcap，再用离线嗅探读回，因此无需 root。
//
// 运行方式: go run main.go

package main

import (
	"bytes"
	"context"
	"fmt"
	"log"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/pcap"
	"github.com/smallnest/goscapy/pkg/sniff"
)

func main() {
	fmt.Println("=== goscapy 示例 63: 离线嗅探 ===")
	fmt.Println()

	ctx := context.Background()
	var buf bytes.Buffer
	writer, err := pcap.NewWriter(&buf, pcap.LinkTypeEthernet, 65535)
	if err != nil {
		log.Fatal(err)
	}
	for seq := range uint16(8) {
		pkt := goscapy.New(
			goscapy.Ethernet("11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff"),
			goscapy.IP("192.168.1.1", "10.0.0.1"),
			goscapy.ICMP(8, 0).Seq(seq),
		)
		if err := writer.WritePkt(pkt); err != nil {
			log.Fatal(err)
		}
	}

	fmt.Println("--- 读取全部包 ---")
	total := 0
	cfg := sniff.OfflineConfig{}
	for pkt, err := range cfg.PacketsFrom(ctx, bytes.NewReader(buf.Bytes())) {
		if err != nil {
			log.Fatal(err)
		}
		total++
		fmt.Printf("  包 %d: %s\n", total, pkt.Summary())
	}
	fmt.Printf("共处理 %d 个包\n\n", total)

	fmt.Println("--- Go 层过滤（seq 偶数）---")
	matched := 0
	cfg.Filter = func(pkt *goscapy.Packet) bool {
		seq, ok := goscapy.Field[uint16](pkt, "ICMP", "seq")
		return ok && seq%2 == 0
	}
	for pkt, err := range cfg.PacketsFrom(ctx, bytes.NewReader(buf.Bytes())) {
		if err != nil {
			log.Fatal(err)
		}
		matched++
		seq, _ := goscapy.Field[uint16](pkt, "ICMP", "seq")
		fmt.Printf("  匹配: seq=%d\n", seq)
	}
	fmt.Printf("过滤后匹配 %d 个包\n", matched)
}
