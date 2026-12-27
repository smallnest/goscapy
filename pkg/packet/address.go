package packet

import (
	"net"
	"sync/atomic"

	"github.com/smallnest/goscapy/pkg/fields"
)

// decodedAddress owns its wire bytes. Only callers reading the field pay for
// boxing a net.IP or net.HardwareAddr. Cache that slice for repeated reads.
type decodedAddress struct {
	value atomic.Value
	data  [net.IPv6len]byte
	size  int
}

type decodedBytes struct {
	data []byte
}

func objectValue(v any) any {
	switch value := v.(type) {
	case *decodedAddress:
		return value.load()
	case *decodedBytes:
		return value.data
	default:
		return v
	}
}

func (a *decodedAddress) load() any {
	if v := a.value.Load(); v != nil {
		return v
	}
	b := a.data[:a.size:a.size]
	var v any
	if a.size == 6 {
		v = net.HardwareAddr(b)
	} else {
		v = net.IP(b)
	}
	a.value.Store(v)
	return v
}

// Only built-in address fields have a known wire representation.
func addressSize(f fields.Field) int {
	switch f.(type) {
	case *fields.MACField:
		return 6
	case *fields.IPField:
		return net.IPv4len
	case *fields.IPv6Field:
		return net.IPv6len
	default:
		return 0
	}
}

func validateAddress(field fields.Field, value any) error {
	var buf [net.IPv6len]byte
	var err error
	switch addr := field.(type) {
	case *fields.MACField:
		_, err = addr.PackInto(buf[:], value)
	case *fields.IPField:
		_, err = addr.PackInto(buf[:], value)
	case *fields.IPv6Field:
		_, err = addr.PackInto(buf[:], value)
	}
	return err
}

// Ethernet and IP together contain four addresses. Keep their backing
// storage separate from the packet so a retained IP cannot pin the payload.
type addressBuffer []decodedAddress

func (buf *addressBuffer) take(data []byte) *decodedAddress {
	if len(*buf) == 0 {
		*buf = make(addressBuffer, 4)
	}
	a := &(*buf)[0]
	*buf = (*buf)[1:]
	a.size = len(data)
	copy(a.data[:], data)
	return a
}
