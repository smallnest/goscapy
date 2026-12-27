package sniff_test

import (
	"bytes"
	"context"
	"fmt"

	"github.com/smallnest/goscapy"
	"github.com/smallnest/goscapy/pkg/pcap"
	"github.com/smallnest/goscapy/pkg/sniff"
)

func ExampleOfflineConfig_PacketsFrom() {
	var capture bytes.Buffer
	writer, err := pcap.NewWriter(&capture, pcap.LinkTypeEthernet, 65535)
	if err != nil {
		panic(err)
	}
	pkt := goscapy.New(
		goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
		goscapy.IP("192.0.2.1", "192.0.2.2"),
		goscapy.ICMP(8, 0).Seq(7),
	)
	if err := writer.WritePkt(pkt); err != nil {
		panic(err)
	}

	cfg := sniff.OfflineConfig{FilterExpr: "icmp"}
	for pkt, err := range cfg.PacketsFrom(context.Background(), bytes.NewReader(capture.Bytes())) {
		if err != nil {
			panic(err)
		}
		seq, _ := goscapy.Field[uint16](pkt, "ICMP", "seq")
		fmt.Printf("%s seq=%d\n", pkt, seq)
	}
	// Output:
	// Ethernet / IP / ICMP seq=7
}
