// Package contrib provides an on-demand protocol loading system.
//
// Importing a contrib package only registers its loader. Protocol definitions
// are installed into a [packet.Registry] when Load, LoadInto, LoadAll or
// LoadAllInto runs. A package import by itself does not modify the default
// registry.
//
// Basic usage:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/ospf"
//	contrib.Load("ospf")
//
// Or load everything that's been imported:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/ospf"
//	import _ "github.com/smallnest/goscapy/pkg/contrib/bgp"
//	contrib.LoadAll()
//
// LoadInto installs a module into an isolated registry:
//
//	r := packet.NewRegistry()
//	contrib.LoadInto(r, "ospf")
//
// For backward compatibility, importing github.com/smallnest/goscapy/pkg/layers
// still loads all protocols. The contrib system is opt-in for lean builds.
package contrib

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"weak"

	"github.com/smallnest/goscapy/pkg/packet"
)

// ModuleInit is the initialization function for a contrib module.
// It is called at most once for each target registry and should install layers,
// bindings, build hooks and heuristic rules into that registry.
type ModuleInit func(*packet.Registry) error

type module struct {
	init  ModuleInit
	mu    sync.Mutex
	loads map[weak.Pointer[packet.Registry]]*registryLoad
}

type registryLoad struct {
	once sync.Once
	done bool
	err  error
}

var (
	mu      sync.RWMutex
	modules = make(map[string]*module)
)

// Register adds a contrib module by name. Register is typically called from a
// contrib package's init function and must not modify packet registries.
//
// It panics if the name is already registered or init is nil.
func Register(name string, init ModuleInit) {
	mu.Lock()
	defer mu.Unlock()
	if _, exists := modules[name]; exists {
		panic(fmt.Sprintf("contrib: module %q already registered", name))
	}
	if init == nil {
		panic(fmt.Sprintf("contrib: module %q has nil initializer", name))
	}
	modules[name] = &module{init: init}
}

// Load installs a contrib module into [packet.DefaultRegistry] at most once.
func Load(name string) error {
	return LoadInto(packet.DefaultRegistry(), name)
}

// LoadInto installs a contrib module into r at most once. Loading the same
// module into different registries is independent. r must still be mutable;
// loading into a frozen registry panics.
func LoadInto(r *packet.Registry, name string) error {
	if r == nil {
		return fmt.Errorf("contrib: load %q into nil registry", name)
	}
	mu.RLock()
	m, ok := modules[name]
	mu.RUnlock()
	if !ok {
		return fmt.Errorf("contrib: unknown module %q", name)
	}

	m.mu.Lock()
	key := weak.Make(r)
	m.pruneLoadsLocked()
	load := m.loads[key]
	if load == nil {
		if m.loads == nil {
			m.loads = make(map[weak.Pointer[packet.Registry]]*registryLoad)
		}
		load = &registryLoad{}
		m.loads[key] = load
	}
	m.mu.Unlock()

	load.once.Do(func() {
		err := m.init(r)
		m.mu.Lock()
		load.err = err
		load.done = true
		m.mu.Unlock()
	})
	return load.err
}

// LoadAll installs all registered contrib modules into
// [packet.DefaultRegistry] in alphabetical order.
func LoadAll() error {
	return LoadAllInto(packet.DefaultRegistry())
}

// LoadAllInto installs all registered contrib modules into r in alphabetical
// order. Registration errors are joined and returned. r must still be mutable;
// loading into a frozen registry panics.
func LoadAllInto(r *packet.Registry) error {
	if r == nil {
		return fmt.Errorf("contrib: load all modules into nil registry")
	}
	mu.RLock()
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	mu.RUnlock()
	sort.Strings(names)

	var errs []error
	for _, name := range names {
		if err := LoadInto(r, name); err != nil {
			errs = append(errs, fmt.Errorf("contrib: load %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// List returns the names of all registered contrib modules, sorted
// alphabetically.
func List() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// IsLoaded reports whether a contrib module has been loaded into
// [packet.DefaultRegistry].
func IsLoaded(name string) bool {
	return IsLoadedIn(packet.DefaultRegistry(), name)
}

// IsLoadedIn reports whether a contrib module has been loaded successfully
// into r.
func IsLoadedIn(r *packet.Registry, name string) bool {
	if r == nil {
		return false
	}
	mu.RLock()
	m, ok := modules[name]
	mu.RUnlock()
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	load := m.loads[weak.Make(r)]
	return load != nil && load.done && load.err == nil
}

// Loaded returns the names of all contrib modules loaded into
// [packet.DefaultRegistry], sorted alphabetically.
func Loaded() []string {
	return LoadedIn(packet.DefaultRegistry())
}

// LoadedIn returns the names of all contrib modules loaded successfully into
// r, sorted alphabetically.
func LoadedIn(r *packet.Registry) []string {
	if r == nil {
		return nil
	}
	mu.RLock()
	defer mu.RUnlock()
	var names []string
	key := weak.Make(r)
	for name, m := range modules {
		m.mu.Lock()
		m.pruneLoadsLocked()
		load := m.loads[key]
		loaded := load != nil && load.done && load.err == nil
		m.mu.Unlock()
		if loaded {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Dead entries are removed during later operations. Registry keys are weak so
// module load tracking does not extend the lifetime of custom registries.
func (m *module) pruneLoadsLocked() {
	for key := range m.loads {
		if key.Value() == nil {
			delete(m.loads, key)
		}
	}
}
