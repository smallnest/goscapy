package goscapy_test

import (
	"fmt"

	"github.com/smallnest/goscapy"
)

func ExampleNew() {
	pkt := goscapy.New(
		goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
		goscapy.IP("192.0.2.1", "192.0.2.2").TTL(42),
		goscapy.UDP(12345, 9000),
		goscapy.Raw([]byte("hello")),
	)
	raw, err := pkt.Build()
	if err != nil {
		panic(err)
	}
	decoded, err := goscapy.Parse(raw)
	if err != nil {
		panic(err)
	}
	fmt.Println(decoded)
	port, ok := goscapy.Field[uint16](decoded, "UDP", "dport")
	fmt.Println(port, ok)
	// Output:
	// Ethernet / IP / UDP / Raw
	// 9000 true
}

func ExampleParseAs() {
	pkt := goscapy.New(
		goscapy.IP("192.0.2.1", "192.0.2.2"),
		goscapy.TCP(12345, 443).Flags(0x02),
	)
	raw, err := pkt.Build()
	if err != nil {
		panic(err)
	}
	decoded, err := goscapy.ParseAs(raw, "IP")
	if err != nil {
		panic(err)
	}
	flags, _ := goscapy.Field[uint8](decoded, "TCP", "flags")
	fmt.Printf("%s flags=%#02x\n", decoded, flags)
	// Output:
	// IP / TCP flags=0x02
}
