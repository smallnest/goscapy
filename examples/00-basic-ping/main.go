package main

import (
	"context"
	"fmt"
	"time"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

func main() {
	// 构建 + 发送 + 接收第一个回复
	dstIP := "8.8.8.8"
	pkt := goscapy.New(
		goscapy.IP("0.0.0.0", dstIP),
		goscapy.ICMP(8, 0),
	)

	resp, err := sendrecv.SendRecvConfig{
		Interface: "en0",
		Timeout:   3 * time.Second,
		Match:     sendrecv.DefaultMatch(pkt),
	}.FirstResponse(context.Background(), pkt)
	if err != nil {
		fmt.Printf("发送或接收失败: %v\n", err)
		return
	}
	if resp == nil {
		fmt.Println("未收到响应")
		return
	}
	fmt.Println(resp.Summary())
}
