package layers_test

import (
	"slices"
	"testing"

	"github.com/smallnest/goscapy/pkg/contrib"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestPackageImportLoadsAllProtocols(t *testing.T) {
	layers := packet.ListLayers()
	for _, proto := range []string{
		"Ethernet", "IP", "TCP", "UDP", "DHCP", "DNS", "Dot1Q", "GRE", "VXLAN",
		"HTTP", "TLS", "OSPF", "BGP", "QUIC", "NetflowV5", "Dot11", "LoRaWAN",
	} {
		if !slices.Contains(layers, proto) {
			t.Errorf("default registry missing %s: %v", proto, layers)
		}
	}
	for _, name := range contrib.List() {
		if !contrib.IsLoaded(name) {
			t.Errorf("contrib module %q not marked loaded", name)
		}
	}
}

func TestRegisterAllAndCoreAreRegistryScoped(t *testing.T) {
	core := packet.NewRegistry()
	if err := layers.RegisterCore(core); err != nil {
		t.Fatalf("RegisterCore: %v", err)
	}
	coreLayers := core.ListLayers()
	for _, proto := range []string{"Ethernet", "IP", "TCP", "UDP", "DHCP", "DNS", "GRE", "VXLAN"} {
		if !slices.Contains(coreLayers, proto) {
			t.Errorf("core registry missing %s", proto)
		}
	}
	for _, proto := range []string{"HTTP", "OSPF", "BGP"} {
		if slices.Contains(coreLayers, proto) {
			t.Errorf("core registry unexpectedly contains %s", proto)
		}
	}

	all := packet.NewRegistry()
	if err := layers.Register(all); err != nil {
		t.Fatalf("Register: %v", err)
	}
	allLayers := all.ListLayers()
	for _, proto := range []string{"Ethernet", "HTTP", "OSPF", "BGP", "TLS", "NetflowV5"} {
		if !slices.Contains(allLayers, proto) {
			t.Errorf("full registry missing %s", proto)
		}
	}
}
