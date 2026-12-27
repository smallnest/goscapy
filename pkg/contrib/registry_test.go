package contrib

import (
	"errors"
	"sync"
	"testing"

	"github.com/smallnest/goscapy/pkg/packet"
)

func TestRegisterAndLoad(t *testing.T) {
	// Reset global state for test isolation.
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	var called bool
	Register("test-mod", func(*packet.Registry) error {
		called = true
		return nil
	})

	if err := Load("test-mod"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !called {
		t.Error("init function was not called")
	}
	if !IsLoaded("test-mod") {
		t.Error("module should be marked as loaded")
	}
}

func TestLoadIdempotent(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	var count int
	Register("idem", func(*packet.Registry) error {
		count++
		return nil
	})

	_ = Load("idem")
	_ = Load("idem")
	_ = Load("idem")

	if count != 1 {
		t.Errorf("init called %d times, want 1", count)
	}
}

func TestLoadUnknown(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	err := Load("nonexistent")
	if err == nil {
		t.Error("expected error for unknown module")
	}
}

func TestLoadAll(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	var a, b, c bool
	Register("charlie", func(*packet.Registry) error {
		c = true
		return nil
	})
	Register("alpha", func(*packet.Registry) error {
		a = true
		return nil
	})
	Register("bravo", func(*packet.Registry) error {
		b = true
		return nil
	})

	if err := LoadAll(); err != nil {
		t.Fatalf("LoadAll: %v", err)
	}

	if !a || !b || !c {
		t.Errorf("not all modules loaded: a=%v b=%v c=%v", a, b, c)
	}

	loaded := Loaded()
	if len(loaded) != 3 {
		t.Errorf("Loaded() = %v, want 3 entries", loaded)
	}
	// Should be sorted.
	if loaded[0] != "alpha" || loaded[1] != "bravo" || loaded[2] != "charlie" {
		t.Errorf("Loaded() not sorted: %v", loaded)
	}
}

func TestList(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	Register("zulu", func(*packet.Registry) error { return nil })
	Register("alpha", func(*packet.Registry) error { return nil })

	names := List()
	if len(names) != 2 {
		t.Errorf("List() = %v, want 2 entries", names)
	}
	if names[0] != "alpha" || names[1] != "zulu" {
		t.Errorf("List() not sorted: %v", names)
	}
}

func TestIsLoadedFalse(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	Register("notyet", func(*packet.Registry) error { return nil })

	if IsLoaded("notyet") {
		t.Error("module should not be loaded yet")
	}
	if IsLoaded("nonexistent") {
		t.Error("nonexistent module should not be loaded")
	}
}

func TestLoadedBeforeLoad(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	Register("a", func(*packet.Registry) error { return nil })
	Register("b", func(*packet.Registry) error { return nil })

	loaded := Loaded()
	if len(loaded) != 0 {
		t.Errorf("Loaded() = %v, want empty before Load()", loaded)
	}
}

func TestConcurrentLoad(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	var count int
	var mu2 sync.Mutex
	Register("concurrent", func(*packet.Registry) error {
		mu2.Lock()
		count++
		mu2.Unlock()
		return nil
	})

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Load("concurrent")
		}()
	}
	wg.Wait()

	if count != 1 {
		t.Errorf("init called %d times, want 1", count)
	}
}

func TestDoubleRegisterPanics(t *testing.T) {
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()

	Register("dup", func(*packet.Registry) error { return nil })
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic on double register")
		}
	}()
	Register("dup", func(*packet.Registry) error { return nil })
}

func TestLoadIntoIsScopedToRegistry(t *testing.T) {
	resetModules(t)

	defaultCalls, customCalls := 0, 0
	Register("scoped", func(r *packet.Registry) error {
		if r == packet.DefaultRegistry() {
			defaultCalls++
		} else {
			customCalls++
		}
		return nil
	})

	custom := packet.NewRegistry()
	if err := LoadInto(custom, "scoped"); err != nil {
		t.Fatalf("LoadInto: %v", err)
	}
	if !IsLoadedIn(custom, "scoped") {
		t.Fatal("module not marked loaded in custom registry")
	}
	if IsLoaded("scoped") {
		t.Fatal("LoadInto marked module loaded in default registry")
	}
	if customCalls != 1 || defaultCalls != 0 {
		t.Fatalf("calls after LoadInto = default:%d custom:%d", defaultCalls, customCalls)
	}

	if err := Load("scoped"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if defaultCalls != 1 || customCalls != 1 {
		t.Fatalf("calls after Load = default:%d custom:%d", defaultCalls, customCalls)
	}
}

func TestLoadErrors(t *testing.T) {
	resetModules(t)

	want := errors.New("registration failed")
	Register("broken", func(*packet.Registry) error { return want })

	if err := LoadInto(nil, "broken"); err == nil {
		t.Fatal("LoadInto(nil) succeeded")
	}
	if err := LoadInto(packet.NewRegistry(), "missing"); err == nil {
		t.Fatal("LoadInto(unknown) succeeded")
	}
	for range 2 {
		if err := Load("broken"); !errors.Is(err, want) {
			t.Fatalf("Load broken error = %v, want %v", err, want)
		}
	}
	if IsLoaded("broken") {
		t.Fatal("failed module marked loaded")
	}
	if err := LoadAll(); !errors.Is(err, want) {
		t.Fatalf("LoadAll error = %v, want %v", err, want)
	}
}

func resetModules(t *testing.T) {
	t.Helper()
	mu.Lock()
	modules = make(map[string]*module)
	mu.Unlock()
}
