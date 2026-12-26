package layers

import (
	"encoding/binary"
	"net"
)

// Checksum computes the 16-bit one's complement of the one's complement sum
// over the given bytes. Used by IP, ICMP, TCP, and UDP for header/data checksums.
// Returns the checksum in network byte order (big-endian).
func Checksum(b []byte) uint16 {
	return foldChecksum(checksumSum(b))
}

// Sum network-order 32-bit words into a 64-bit accumulator, then fold once.
// Packet-sized inputs cannot overflow the accumulator.
func checksumSum(b []byte) uint64 {
	var sum uint64
	for len(b) >= 8 {
		sum += uint64(binary.BigEndian.Uint32(b)) + uint64(binary.BigEndian.Uint32(b[4:]))
		b = b[8:]
	}
	if len(b) >= 4 {
		sum += uint64(binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	for len(b) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) != 0 {
		sum += uint64(b[0]) << 8
	}
	return sum
}

func foldChecksum(sum uint64) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// IPChecksum computes the IPv4 header checksum over the header bytes.
// The checksum field itself should be zeroed before calling this.
func IPChecksum(header []byte) uint16 {
	return Checksum(header)
}

// ICMPChecksum computes the ICMP checksum over the full message (header + payload).
func ICMPChecksum(msg []byte) uint16 {
	return Checksum(msg)
}

// TCPChecksum computes the TCP checksum over the TCP pseudo-header and segment.
// The pseudo-header is built from srcIP (4 bytes), dstIP (4 bytes), zero byte,
// protocol (1 byte, 6 for TCP), and TCP length (2 bytes).
// The segment's checksum field should be zeroed before calling this.
func TCPChecksum(srcIP, dstIP []byte, segment []byte) uint16 {
	return pseudoHeaderChecksum(srcIP, dstIP, 6, segment)
}

// UDPChecksum computes the UDP checksum over the UDP pseudo-header and datagram.
// The pseudo-header is built from srcIP (4 bytes), dstIP (4 bytes), zero byte,
// protocol (1 byte, 17 for UDP), and UDP length (2 bytes).
// The datagram's checksum field should be zeroed before calling this.
func UDPChecksum(srcIP, dstIP []byte, datagram []byte) uint16 {
	return pseudoHeaderChecksum(srcIP, dstIP, 17, datagram)
}

// Accept either four-byte IPv4 addresses or the mapped form from net.ParseIP.
func pseudoHeaderChecksum(src, dst []byte, proto uint8, data []byte) uint16 {
	return checksumIPv4Pseudo(net.IP(src).To4(), net.IP(dst).To4(), proto, data)
}

// Header regions before the payload must have even length.
func checksumIPv4Pseudo(src, dst []byte, proto uint8, regions ...[]byte) uint16 {
	return transportChecksum(src, dst, proto, false, regions)
}

func checksumIPv6Pseudo(src, dst []byte, proto uint8, regions ...[]byte) uint16 {
	return transportChecksum(src, dst, proto, true, regions)
}

func transportChecksum(src, dst []byte, proto uint8, ipv6 bool, regions [][]byte) uint16 {
	sum := checksumSum(src) + checksumSum(dst) + uint64(proto)
	var n uint32
	for _, r := range regions {
		n += uint32(len(r))
		sum += checksumSum(r)
	}
	if ipv6 {
		sum += uint64(n >> 16)
	}
	return foldChecksum(sum + uint64(uint16(n)))
}
