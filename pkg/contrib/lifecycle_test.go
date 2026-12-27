package contrib

import (
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/smallnest/goscapy/pkg/packet"
)

func TestLoadStateDoesNotRetainRegistry(t *testing.T) {
	resetModules(t)
	Register("weak-key", func(*packet.Registry) error { return nil })

	var ref weak.Pointer[packet.Registry]
	func() {
		registry := packet.NewRegistry()
		if err := LoadInto(registry, "weak-key"); err != nil {
			t.Fatal(err)
		}
		ref = weak.Make(registry)
	}()

	for range 20 {
		runtime.GC()
		if ref.Value() == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("module load tracking retained an unreachable registry")
}
