package dhcp_test

import (
	"slices"
	"testing"

	"github.com/smallnest/goscapy/pkg/layers/dhcp"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestImportDoesNotRegisterDHCP(t *testing.T) {
	r := packet.NewRegistry()
	if slices.Contains(r.ListLayers(), "DHCP") {
		t.Fatal("new registry already contains DHCP")
	}
	if slices.Contains(packet.ListLayers(), "DHCP") {
		t.Fatal("importing layers/dhcp modified the default registry")
	}

	if err := dhcp.Register(r); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !slices.Contains(r.ListLayers(), "DHCP") {
		t.Fatal("Register did not install DHCP")
	}
	if slices.Contains(packet.ListLayers(), "DHCP") {
		t.Fatal("Register modified the default registry")
	}
}
