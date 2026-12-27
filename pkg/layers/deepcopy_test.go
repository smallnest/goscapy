package layers_test

import (
	"net"
	"testing"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestPacketDeepCopyIsolatesLayerValues(t *testing.T) {
	eth := layers.NewEthernetWith("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", layers.EtherTypeIPv4)
	_ = eth.Set("dst", net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP("192.0.2.1"))
	_ = ip.Set("dst", net.ParseIP("198.51.100.2"))
	tcp := layers.NewTCP()
	options := []layers.TCPOption{layers.TCPOptTimestampVal(1, 2)}
	_ = tcp.Set("options", options)
	rawData := []byte("original")
	raw := layers.NewRawWith(rawData)
	pkt := packet.NewFrom(eth, ip, tcp, raw)

	cp := pkt.DeepCopy()
	cpEth := cp.GetLayer("Ethernet")
	cpIP := cp.GetLayer("IP")
	cpTCP := cp.GetLayer("TCP")
	cpRaw := cp.GetLayer("Raw")

	dst, _ := cpEth.Get("dst")
	dst.(net.HardwareAddr)[0] = 0x99
	srcIP, _ := cpIP.Get("src")
	srcIP.(net.IP)[0] = 203
	cpOptions, _ := cpTCP.Get("options")
	cpOptions.([]layers.TCPOption)[0].Data[0] = 9
	cpPayload, _ := cpRaw.Get("load")
	cpPayload.([]byte)[0] = 'X'

	origDst, _ := eth.Get("dst")
	origIP, _ := ip.Get("src")
	origOptions, _ := tcp.Get("options")
	origPayload, _ := raw.Get("load")
	if origDst.(net.HardwareAddr)[0] != 0x11 {
		t.Fatal("copy MAC aliased original")
	}
	if !origIP.(net.IP).Equal(net.ParseIP("192.0.2.1")) {
		t.Fatal("copy IP aliased original")
	}
	if origOptions.([]layers.TCPOption)[0].Data[0] != 0 {
		t.Fatal("copy TCP options aliased original")
	}
	if string(origPayload.([]byte)) != "original" {
		t.Fatal("copy payload aliased original")
	}

	rawData[1] = 'Z'
	options[0].Data[3] = 7
	cpRawPayload, _ := cpRaw.Get("load")
	cpOptionsAfter, _ := cpTCP.Get("options")
	if string(cpRawPayload.([]byte)) != "Xriginal" {
		t.Fatalf("original payload mutation changed copy: %q", cpRawPayload)
	}
	if cpOptionsAfter.([]layers.TCPOption)[0].Data[3] != 1 {
		t.Fatal("original TCP option mutation changed copy")
	}
}
