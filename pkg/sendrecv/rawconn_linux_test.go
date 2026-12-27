//go:build linux

package sendrecv

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func isICMPv6EchoReply(data []byte, id, seq uint16) bool {
	if len(data) >= 40 && data[0]>>4 == 6 {
		if data[6] != layers.IPv6NextHdrICMP {
			return false
		}
		data = data[40:]
	}
	if len(data) < 8 || data[0] != layers.ICMPv6EchoReply || data[1] != 0 {
		return false
	}
	gotID := uint16(data[4])<<8 | uint16(data[5])
	gotSeq := uint16(data[6])<<8 | uint16(data[7])
	return gotID == id && gotSeq == seq
}

func TestRawConnIPv6SourceAddress(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("skipping TestRawConnIPv6SourceAddress: requires root privileges")
	}

	conn, err := DialRaw6(58)
	if err != nil {
		t.Fatalf("DialRaw6: %v", err)
	}
	defer func() { _ = conn.Close() }()

	const (
		id  = 0x4242
		seq = 1
	)
	ipv6 := layers.NewIPv6()
	_ = ipv6.Set("src", "::1")
	_ = ipv6.Set("dst", "::1")
	icmp := layers.NewICMPv6()
	echo := layers.NewICMPv6Echo(id, seq)
	req, err := packet.NewFrom(ipv6, icmp, echo).Build()
	if err != nil {
		t.Fatalf("build ICMPv6 echo request: %v", err)
	}
	if err := conn.Send(req, "::1"); err != nil {
		t.Fatalf("Send IPv6: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, src, err := conn.Recv(time.Until(deadline))
		if err != nil {
			if errors.Is(err, ErrTimeout) {
				break
			}
			t.Fatalf("Recv IPv6: %v", err)
		}
		if isICMPv6EchoReply(data, id, seq) {
			if src != "::1" {
				t.Fatalf("IPv6 source = %q, want ::1", src)
			}
			return
		}
	}
	t.Fatal("did not receive ICMPv6 echo reply")
}

func TestZeroCopySendErrorDoesNotAdvanceSequence(t *testing.T) {
	conn := &RawConn{
		fd:        -1,
		zeroCopy:  true,
		completed: make(map[uint32]bool),
	}
	if err := conn.Send([]byte{1, 2, 3}, "127.0.0.1"); err == nil {
		t.Fatal("Send on invalid descriptor succeeded")
	}

	conn.zeroCopyMu.Lock()
	seq := conn.nextSendSeq
	conn.zeroCopyMu.Unlock()
	if seq != 0 {
		t.Fatalf("nextSendSeq = %d after failed send, want 0", seq)
	}
}

func TestZeroCopyCompletionRanges(t *testing.T) {
	conn := &RawConn{
		nextSendSeq:   5,
		lowestPending: 2,
		completed:     make(map[uint32]bool),
	}
	conn.recordZeroCopyCompletion(2, 4)
	if conn.lowestPending != 5 || len(conn.completed) != 0 {
		t.Fatalf("lowestPending = %d, completed = %v", conn.lowestPending, conn.completed)
	}

	conn = &RawConn{
		nextSendSeq: 5,
		completed:   make(map[uint32]bool),
	}
	conn.recordZeroCopyCompletion(3, 4)
	conn.recordZeroCopyCompletion(1, 2)
	if conn.lowestPending != 0 {
		t.Fatalf("lowestPending = %d with pending range 0, want 0", conn.lowestPending)
	}
	conn.recordZeroCopyCompletion(0, 0)
	if conn.lowestPending != 5 || len(conn.completed) != 0 {
		t.Fatalf("lowestPending = %d, completed = %v", conn.lowestPending, conn.completed)
	}
}

func TestWaitZeroCopyCompletionRejectsNilContext(t *testing.T) {
	conn := &RawConn{
		nextSendSeq:   1,
		lowestPending: 0,
		completed:     make(map[uint32]bool),
	}
	if err := conn.WaitZeroCopyCompletion(nil); err == nil {
		t.Fatal("WaitZeroCopyCompletion accepted nil context")
	}
}

func TestZeroCopyMultipleSendsComplete(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("skipping TestZeroCopyMultipleSendsComplete: requires root privileges")
	}

	conn, err := DialRaw(1)
	if err != nil {
		t.Fatalf("DialRaw: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetZeroCopy(true); err != nil {
		if errors.Is(err, ErrNotSupported) {
			t.Skipf("SO_ZEROCOPY unavailable: %v", err)
		}
		t.Fatal(err)
	}

	icmp := layers.NewICMPEcho(0x5151, 1)
	payload, err := packet.NewFrom(icmp).Build()
	if err != nil {
		t.Fatal(err)
	}
	for range 16 {
		if err := conn.Send(payload, "127.0.0.1"); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := conn.WaitZeroCopyCompletion(ctx); err != nil {
		t.Fatalf("WaitZeroCopyCompletion: %v", err)
	}
}

func TestRawConnNonPositiveTimeoutBlocks(t *testing.T) {
	tests := []struct {
		name string
		recv func(*RawConn) (int, error)
	}{
		{
			name: "RecvInto",
			recv: func(conn *RawConn) (int, error) {
				buf := make([]byte, 16)
				n, _, err := conn.RecvInto(buf, 0)
				return n, err
			},
		},
		{
			name: "RecvmsgOOBInto",
			recv: func(conn *RawConn) (int, error) {
				buf := make([]byte, 16)
				oob := make([]byte, 64)
				n, _, _, err := conn.RecvmsgOOBInto(buf, oob, 0)
				return n, err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = syscall.Close(fds[0])
				_ = syscall.Close(fds[1])
			}()

			conn := &RawConn{fd: fds[0]}
			type result struct {
				n   int
				err error
			}
			done := make(chan result, 1)
			go func() {
				n, err := tt.recv(conn)
				done <- result{n: n, err: err}
			}()

			select {
			case got := <-done:
				t.Fatalf("Recv returned before data arrived: n=%d err=%v", got.n, got.err)
			case <-time.After(30 * time.Millisecond):
			}

			if _, err := syscall.Write(fds[1], []byte{0x42}); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-done:
				if got.err != nil || got.n != 1 {
					t.Fatalf("Recv = (%d, %v), want (1, nil)", got.n, got.err)
				}
			case <-time.After(time.Second):
				t.Fatal("Recv did not unblock after data arrived")
			}
		})
	}
}
