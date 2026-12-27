//go:build linux

package sendrecv

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RawConn represents a raw socket connection.
type RawConn struct {
	fd            int
	zeroCopy      bool
	zeroCopyMu    sync.Mutex
	nextSendSeq   uint32
	completed     map[uint32]bool
	lowestPending uint32
}

// Send transmits raw payload bytes to the target destination IP.
// Supports both IPv4 and IPv6 destinations.
//
// When zero-copy mode is enabled (SetZeroCopy), concurrent Send calls are
// serialized so kernel-side completion sequence numbers stay aligned with
// userspace tracking.
func (c *RawConn) Send(data []byte, dst string) error {
	ip := net.ParseIP(dst)
	if ip == nil {
		return fmt.Errorf("rawconn: invalid destination IP: %s", dst)
	}

	if ip4 := ip.To4(); ip4 != nil {
		var dstIP [4]byte
		copy(dstIP[:], ip4)
		addr := syscall.SockaddrInet4{
			Port: 0,
			Addr: dstIP,
		}

		if err := c.sendTo(data, &addr); err != nil {
			return fmt.Errorf("rawconn: sendto: %w", err)
		}
		return nil
	}

	// IPv6 path.
	ip6 := ip.To16()
	if ip6 == nil {
		return fmt.Errorf("rawconn: invalid destination IP: %s", dst)
	}
	var dstIP [16]byte
	copy(dstIP[:], ip6)
	addr := syscall.SockaddrInet6{
		Port: 0,
		Addr: dstIP,
	}

	if err := c.sendTo(data, &addr); err != nil {
		return fmt.Errorf("rawconn: sendto IPv6: %w", err)
	}
	return nil
}

func (c *RawConn) sendTo(data []byte, addr syscall.Sockaddr) error {
	if len(data) == 0 {
		return syscall.Sendto(c.fd, data, 0, addr)
	}

	c.zeroCopyMu.Lock()
	if !c.zeroCopy {
		c.zeroCopyMu.Unlock()
		return syscall.Sendto(c.fd, data, 0, addr)
	}
	err := syscall.Sendto(c.fd, data, msgZeroCopy, addr)
	if err == nil {
		c.nextSendSeq++
	}
	c.zeroCopyMu.Unlock()
	return err
}

// Recv reads one raw packet payload from the socket, returning the payload bytes,
// the source IP string, and any error. A non-positive timeout waits indefinitely.
// If a positive timeout is exceeded, it returns ErrTimeout.
func (c *RawConn) Recv(timeout time.Duration) ([]byte, string, error) {
	buf := make([]byte, 65536)
	n, src, err := c.RecvInto(buf, timeout)
	if err != nil {
		return nil, "", err
	}
	return buf[:n], src, nil
}

// RecvInto reads one raw packet payload into the caller-provided buffer.
// Returns the number of bytes read and the source IP string. A non-positive
// timeout waits indefinitely.
// The returned data is buf[:n] — valid until the next call or until buf is reused.
func (c *RawConn) RecvInto(buf []byte, timeout time.Duration) (int, string, error) {
	flags := 0
	if timeout > 0 {
		flags = syscall.MSG_DONTWAIT
		timeoutMs := int(timeout.Milliseconds())
		if timeoutMs <= 0 {
			timeoutMs = 1
		}
		fds := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, timeoutMs)
		if err != nil {
			if err == unix.EINTR {
				return 0, "", fmt.Errorf("%w after %v", ErrTimeout, timeout)
			}
			return 0, "", fmt.Errorf("rawconn: poll: %w", err)
		}
		if n == 0 {
			return 0, "", fmt.Errorf("%w after %v", ErrTimeout, timeout)
		}
	}

	n, from, err := syscall.Recvfrom(c.fd, buf, flags)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
			return 0, "", fmt.Errorf("%w after %v", ErrTimeout, timeout)
		}
		return 0, "", fmt.Errorf("rawconn: recvfrom: %w", err)
	}

	return n, sockaddrIP(from), nil
}

func sockaddrIP(addr syscall.Sockaddr) string {
	if addr, ok := addr.(*syscall.SockaddrInet4); ok {
		return net.IP(addr.Addr[:]).String()
	}
	if addr, ok := addr.(*syscall.SockaddrInet6); ok {
		return net.IP(addr.Addr[:]).String()
	}
	return ""
}

// Close releases the underlying raw socket descriptor.
func (c *RawConn) Close() error {
	if err := syscall.Close(c.fd); err != nil {
		return fmt.Errorf("rawconn: close: %w", err)
	}
	return nil
}

// DialRaw creates a new raw connection using the specified protocol.
// proto=1 is ICMP, 6 is TCP, 17 is UDP.
func DialRaw(proto int) (*RawConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, fmt.Errorf("rawconn: dial: %w", err)
	}
	return &RawConn{fd: fd}, nil
}

// DialRaw6 creates a new IPv6 raw connection using the specified protocol.
// proto=58 is ICMPv6, 6 is TCP, 17 is UDP.
// On Linux, IPV6_HDRINCL is set so the caller provides the full IPv6 header.
func DialRaw6(proto int) (*RawConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, fmt.Errorf("rawconn: dial6: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("rawconn: setsockopt IPV6_HDRINCL: %w", err)
	}
	return &RawConn{fd: fd}, nil
}

// AttachBPF attaches a classic BPF program to the RawConn socket.
func (c *RawConn) AttachBPF(instructions []BPFInstruction) error {
	return applyPacketFilter(c.fd, instructions)
}

// SendRaw dials a temporary raw socket connection, sends the data to the destination IP,
// and closes the connection.
func SendRaw(proto int, data []byte, dst string) error {
	conn, err := DialRaw(proto)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Send(data, dst)
}

// RecvRaw dials a temporary raw socket connection, receives one packet payload within the
// specified timeout, and closes the connection.
func RecvRaw(proto int, timeout time.Duration) ([]byte, string, error) {
	conn, err := DialRaw(proto)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	return conn.Recv(timeout)
}
