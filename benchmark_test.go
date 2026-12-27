package goscapy_test

import (
	"bytes"
	"testing"

	"github.com/smallnest/goscapy"
)

func BenchmarkPacket(bench *testing.B) {
	payload := bytes.Repeat([]byte{42}, 1458)
	frame := func() *goscapy.Packet {
		return goscapy.New(
			goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
			goscapy.IP("192.0.2.1", "192.0.2.2"),
			goscapy.UDP(12345, 9000),
			goscapy.Raw(payload),
		)
	}
	pkt := frame()
	wire, err := pkt.Build()
	if err != nil || len(wire) != 1500 {
		bench.Fatal(len(wire), err)
	}
	decoded, err := goscapy.Parse(wire)
	if err != nil {
		bench.Fatal(err)
	}
	bench.Run("New", func(bench *testing.B) {
		for bench.Loop() {
			frame()
		}
	})
	bench.Run("Validate", func(bench *testing.B) {
		for bench.Loop() {
			if err := pkt.Validate(); err != nil {
				bench.Fatal(err)
			}
		}
	})
	bench.Run("Build", func(bench *testing.B) {
		for bench.Loop() {
			got, err := pkt.Build()
			if err != nil || !bytes.Equal(got, wire) {
				bench.Fatal("wire mismatch", err)
			}
		}
	})
	bench.Run("BuildInto", func(bench *testing.B) {
		buf := make([]byte, len(wire))
		for bench.Loop() {
			got, err := pkt.BuildInto(buf)
			if err != nil || !bytes.Equal(got, wire) {
				bench.Fatal("wire mismatch", err)
			}
		}
	})
	bench.Run("Parse", func(bench *testing.B) {
		for bench.Loop() {
			got, err := goscapy.Parse(wire)
			if err != nil || len(got.Layers()) != 4 {
				bench.Fatal("unexpected layer stack", err)
			}
		}
	})
	bench.Run("Field", func(bench *testing.B) {
		for bench.Loop() {
			if port, ok := goscapy.Field[uint16](decoded, "UDP", "dport"); !ok || port != 9000 {
				bench.Fatal(port, ok)
			}
		}
	})
}
