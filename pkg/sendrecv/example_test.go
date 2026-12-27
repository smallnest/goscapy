package sendrecv_test

import (
	"context"
	"fmt"
	"time"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

func ExampleSendRecvConfig_FirstResponse() {
	pkt := goscapy.New(
		goscapy.IP("192.0.2.1", "192.0.2.2"),
		goscapy.ICMP(8, 0).ID(1).Seq(1),
	)
	cfg := sendrecv.SendRecvConfig{
		Interface: "eth0",
		Timeout:   3 * time.Second,
		Match:     sendrecv.DefaultMatch(pkt),
	}
	reply, err := cfg.FirstResponse(context.Background(), pkt)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(reply)
}
