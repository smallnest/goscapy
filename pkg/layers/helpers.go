package layers

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/smallnest/goscapy/pkg/packet"
)

// ipAddr holds resolved IP addresses along with the version.
type ipAddr struct {
	src  [net.IPv6len]byte
	dst  [net.IPv6len]byte
	size int
	isV6 bool
}

// findIPAddressesAny searches downward from layerIdx to find the nearest IP or
// IPv6 layer (skipping IPv6 extension headers) and returns the resolved addresses.
// It supports both IPv4 and IPv6, which is needed for TCP/UDP checksum computation
// over IPv6 (with or without extension headers).
func findIPAddressesAny(pkt *packet.Packet, layerIdx int) (addr ipAddr, err error) {
	layers := pkt.Layers()
	for i := layerIdx - 1; i >= 0; i-- {
		proto := layers[i].Proto()
		if proto == "IP" {
			ipLayer := layers[i]
			src, _ := ipLayer.Get("src")
			dst, _ := ipLayer.Get("dst")
			if !readIPBytes(&addr.src, src, net.IPv4len) || !readIPBytes(&addr.dst, dst, net.IPv4len) {
				return addr, fmt.Errorf("layers: IP addresses not set for checksum computation")
			}
			addr.size = net.IPv4len
			addr.isV6 = false
			return addr, nil
		}
		if proto == "IPv6" {
			ipLayer := layers[i]
			src, _ := ipLayer.Get("src")
			dst, _ := ipLayer.Get("dst")
			if !readIPBytes(&addr.src, src, net.IPv6len) || !readIPBytes(&addr.dst, dst, net.IPv6len) {
				return addr, fmt.Errorf("layers: IPv6 addresses not set for checksum computation")
			}
			addr.size = net.IPv6len
			addr.isV6 = true
			return addr, nil
		}
		// Skip IPv6 extension headers when searching.
	}
	return addr, fmt.Errorf("layers: no IP/IPv6 layer found below layer %d for checksum computation", layerIdx)
}

// readIPBytes parses an IP field value into dst without allocating.
func readIPBytes(dst *[net.IPv6len]byte, v any, size int) bool {
	switch ip := v.(type) {
	case net.IP:
		if size == net.IPv4len {
			b := ip.To4()
			if b == nil {
				return false
			}
			copy(dst[:], b)
			return true
		}
		if len(ip) == net.IPv4len {
			clear(dst[:10])
			dst[10], dst[11] = 0xff, 0xff
			copy(dst[12:], ip)
			return true
		}
		b := ip.To16()
		if b == nil {
			return false
		}
		copy(dst[:], b)
		return true
	case string:
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return false
		}
		if size == net.IPv4len {
			if !addr.Is4() && !addr.Is4In6() {
				return false
			}
			b := addr.As4()
			copy(dst[:], b[:])
			return true
		}
		b := addr.As16()
		copy(dst[:], b[:])
		return true
	case []byte:
		if len(ip) != size {
			return false
		}
		copy(dst[:], ip)
		return true
	}
	return false
}

// ipToBytes converts an IP field value to a 4-byte IPv4 address.
func ipToBytes(v any) []byte {
	switch ip := v.(type) {
	case net.IP:
		return ip.To4()
	case string:
		addr, err := netip.ParseAddr(ip)
		if err == nil && addr.Zone() == "" && (addr.Is4() || addr.Is4In6()) {
			b := addr.As4()
			return b[:]
		}
	case []byte:
		if len(ip) == 4 {
			return ip
		}
	}
	return nil
}

func encodeChecksum(pkt *packet.Packet, i int, _ []byte, buf []byte) (int, error) {
	layer := pkt.Layers()[i]
	if err := layer.SetUint("chksum", 0); err != nil {
		return 0, err
	}
	return layer.SerializeInto(buf)
}
