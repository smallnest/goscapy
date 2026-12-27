package http_test

import (
	"slices"
	"testing"

	"github.com/smallnest/goscapy/pkg/contrib"
	_ "github.com/smallnest/goscapy/pkg/contrib/http"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestHTTPModuleLoadsOnDemand(t *testing.T) {
	if slices.Contains(packet.ListLayers(), "HTTP") {
		t.Fatal("importing contrib/http registered HTTP before Load")
	}
	if contrib.IsLoaded("http") {
		t.Fatal("importing contrib/http marked HTTP loaded")
	}

	custom := packet.NewRegistry()
	if err := contrib.LoadInto(custom, "http"); err != nil {
		t.Fatalf("LoadInto: %v", err)
	}
	if got := custom.ListLayers(); !slices.Equal(got, []string{"HTTP"}) {
		t.Fatalf("custom layers = %v, want [HTTP]", got)
	}
	if !contrib.IsLoadedIn(custom, "http") {
		t.Fatal("HTTP not marked loaded in custom registry")
	}
	if contrib.IsLoaded("http") || slices.Contains(packet.ListLayers(), "HTTP") {
		t.Fatal("LoadInto modified the default registry")
	}

	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	pkt, err := custom.DissectByProto(req, "HTTP")
	if err != nil {
		t.Fatalf("DissectByProto: %v", err)
	}
	if !pkt.HasLayer("HTTP") {
		t.Fatalf("dissected layers = %v", pkt)
	}

	if err := contrib.LoadInto(custom, "http"); err != nil {
		t.Fatalf("second LoadInto: %v", err)
	}
	if got := custom.ListLayers(); !slices.Equal(got, []string{"HTTP"}) {
		t.Fatalf("layers after duplicate load = %v, want [HTTP]", got)
	}

	if err := contrib.Load("http"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !contrib.IsLoaded("http") || !slices.Contains(packet.ListLayers(), "HTTP") {
		t.Fatal("Load did not register HTTP in the default registry")
	}
}
