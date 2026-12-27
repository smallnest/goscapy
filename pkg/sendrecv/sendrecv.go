package sendrecv

import (
	"context"
	"errors"
	"time"

	xbpf "golang.org/x/net/bpf"

	"github.com/smallnest/goscapy/pkg/packet"
)

// ErrTimeout is returned by Receiver.Recv when the read timeout is exceeded.
// Sniffing loops can use errors.Is(err, ErrTimeout) to distinguish timeouts
// from fatal errors.
var ErrTimeout = errors.New("sendrecv: recv timeout")

// BPFInstruction is a single classic BPF instruction. It is an alias for
// golang.org/x/net/bpf.RawInstruction, whose layout (Op, Jt, Jf, K) matches
// struct sock_filter (Linux) and struct bpf_insn (BSD/macOS) for direct kernel
// attachment via SO_ATTACH_FILTER / BIOCSETF.
type BPFInstruction = xbpf.RawInstruction

// Receiver reads raw packets from a network interface.
type Receiver interface {
	// Recv reads one raw packet, dissects it, and returns the parsed Packet.
	// Returns ErrTimeout if the timeout is exceeded.
	Recv(timeout time.Duration) (*packet.Packet, error)
	// RecvInto reads one raw packet into the caller-provided buffer, dissects it,
	// and returns the parsed Packet plus the number of bytes read.
	// The returned Packet's internal fields may reference buf directly — the Packet
	// is only valid until the next RecvInto call or until buf is reused.
	// If buf is too small for the received packet, the packet is truncated.
	RecvInto(buf []byte, timeout time.Duration) (*packet.Packet, int, error)
	// Close releases the receiver's resources.
	Close() error
}

// OpenReceiver opens a raw-packet receiver on the given interface.
// The caller must call Close when done.
func OpenReceiver(iface string) (Receiver, error) {
	return openReceiverWithRegistry(iface, nil)
}

// OpenReceiverWithRegistry opens a receiver that dissects captured frames with
// registry. A nil registry uses [packet.DefaultRegistry].
func OpenReceiverWithRegistry(iface string, registry *packet.Registry) (Receiver, error) {
	return openReceiverWithRegistry(iface, registry)
}

// OpenFilteredReceiver opens a raw-packet receiver on the given interface
// with the specified BPF filter applied at the kernel level.
// Pass nil or empty instructions to capture all packets.
func OpenFilteredReceiver(iface string, instructions []BPFInstruction) (Receiver, error) {
	return openFilteredReceiverWithRegistry(iface, instructions, nil)
}

// OpenFilteredReceiverWithRegistry is like [OpenFilteredReceiver] and
// dissects captured frames with registry. A nil registry uses
// [packet.DefaultRegistry].
func OpenFilteredReceiverWithRegistry(iface string, instructions []BPFInstruction, registry *packet.Registry) (Receiver, error) {
	return openFilteredReceiverWithRegistry(iface, instructions, registry)
}

// LoopbackName returns the name of the loopback interface on the current platform
// ("lo0" on macOS, "lo" on Linux).
func LoopbackName() string { return loopbackName() }

// Sender sends L3 packets via a persistent raw socket.
// Unlike Send, which opens and closes a socket per call, Sender reuses a single
// raw socket for all sends — suitable for high-rate probing loops.
type Sender interface {
	// Send transmits a packet at L3 (IP level). The OS handles L2 framing.
	// If the packet contains an Ethernet layer, it is skipped during build.
	Send(pkt *packet.Packet) error
	// Close releases the underlying raw socket.
	Close() error
}

// NewSender opens a persistent L3 raw socket for sending IPv4 packets.
// The caller must call Close when done.
func NewSender() (Sender, error) {
	return newSender()
}

// Send sends a packet at L3 (IP level) on the given interface.
// The OS handles L2 framing (Ethernet header).
// If the packet contains an Ethernet layer, it is skipped during build
// (BuildFrom(1) is used).
func Send(pkt *packet.Packet, iface string) error {
	if pkt == nil {
		return errors.New("sendrecv: nil packet")
	}
	return sendL3(pkt, iface)
}

// Sendp sends a packet at L2 (Ethernet frame) on the given interface.
// The packet must include an Ethernet layer. The entire frame is built
// and written to the wire.
func Sendp(pkt *packet.Packet, iface string) error {
	if pkt == nil {
		return errors.New("sendrecv: nil packet")
	}
	return sendL2(pkt, iface)
}

// Recv opens a receiver on the given interface, reads one packet, and closes.
// Returns the parsed packet or an error (including timeout).
func Recv(iface string, timeout time.Duration) (*packet.Packet, error) {
	rx, err := OpenReceiver(iface)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rx.Close() }()

	return rx.Recv(timeout)
}

// RecvContext receives one packet without taking ownership of rx. A positive
// timeout limits the whole operation. Cancellation is checked between bounded
// reads so Close never races with a read on the same file descriptor.
func RecvContext(ctx context.Context, rx Receiver, timeout time.Duration) (*packet.Packet, error) {
	if ctx == nil {
		return nil, errors.New("sendrecv: nil context")
	}
	if rx == nil {
		return nil, errors.New("sendrecv: nil receiver")
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	limit := time.Second
	if ctx.Done() != nil {
		limit = 100 * time.Millisecond
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		wait := limit
		last := false
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, ErrTimeout
			}
			if ctx.Done() == nil || remaining <= limit {
				wait = remaining
				last = true
			}
		}
		if end, ok := ctx.Deadline(); ok {
			wait = min(wait, max(time.Until(end), time.Microsecond))
		}
		p, err := rx.Recv(wait)
		if err != nil && !errors.Is(err, ErrTimeout) {
			return nil, err
		}
		if cause := ctx.Err(); cause != nil {
			return nil, cause
		}
		if err == nil || last {
			return p, err
		}
	}
}

func collectFirstResponse(ctx context.Context, rx Receiver, deadline time.Time, match MatchFunc, pkt *packet.Packet) (*packet.Packet, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil
		}
		resp, err := RecvContext(ctx, rx, remaining)
		if errors.Is(err, ErrTimeout) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if match == nil || match(pkt, resp) {
			return resp, nil
		}
	}
}

func collectResponses(ctx context.Context, rx Receiver, deadline time.Time, match MatchFunc, pkt *packet.Packet) ([]*packet.Packet, error) {
	var responses []*packet.Packet
	for {
		resp, err := collectFirstResponse(ctx, rx, deadline, match, pkt)
		if err != nil || resp == nil {
			return responses, err
		}
		responses = append(responses, resp)
	}
}

// SendRecvConfig configures [SendRecvWithConfig].
type SendRecvConfig struct {
	// Interface is the network interface used for sending and receiving.
	Interface string
	// Timeout bounds the response collection window after the packet is sent.
	Timeout time.Duration
	// Filter applies a kernel BPF filter before packets reach userspace.
	Filter []BPFInstruction
	// Match selects responses. Nil accepts every received packet.
	Match MatchFunc
	// L2 sends a complete Ethernet frame instead of an L3 IP packet.
	L2 bool
	// FirstOnly stops after the first matching response.
	FirstOnly bool
	// Registry dissects received packets. Nil uses packet.DefaultRegistry.
	Registry *packet.Registry
}

type exchangeDeps struct {
	open func(string, []BPFInstruction, *packet.Registry) (Receiver, error)
	send func(*packet.Packet, string, bool) error
}

func platformExchangeDeps() exchangeDeps {
	return exchangeDeps{
		open: openFilteredReceiverWithRegistry,
		send: func(pkt *packet.Packet, iface string, l2 bool) error {
			if l2 {
				return Sendp(pkt, iface)
			}
			return Send(pkt, iface)
		},
	}
}

// SendRecvWithConfig sends pkt and collects matching responses until Timeout,
// completion, or context cancellation. It is the shared implementation behind
// the SendRecv and Sr families.
func SendRecvWithConfig(ctx context.Context, pkt *packet.Packet, cfg SendRecvConfig) (*packet.Packet, []*packet.Packet, error) {
	return sendRecvWithConfig(ctx, pkt, cfg, platformExchangeDeps())
}

// Responses sends pkt and collects matching responses until Timeout expires or
// ctx is cancelled. It honors FirstOnly and may return partial responses with
// an error. The receiver is closed before Responses returns.
func (cfg SendRecvConfig) Responses(ctx context.Context, pkt *packet.Packet) ([]*packet.Packet, error) {
	_, responses, err := SendRecvWithConfig(ctx, pkt, cfg)
	return responses, err
}

// FirstResponse sends pkt and returns the first matching response. A timeout
// with no matching response returns nil, nil. The receiver is closed before
// FirstResponse returns. It does not modify cfg.
func (cfg SendRecvConfig) FirstResponse(ctx context.Context, pkt *packet.Packet) (*packet.Packet, error) {
	cfg.FirstOnly = true
	responses, err := cfg.Responses(ctx, pkt)
	return firstResponse(responses), err
}

func sendRecvWithConfig(ctx context.Context, pkt *packet.Packet, cfg SendRecvConfig, deps exchangeDeps) (*packet.Packet, []*packet.Packet, error) {
	if ctx == nil {
		return nil, nil, errors.New("sendrecv: nil context")
	}
	if pkt == nil {
		return nil, nil, errors.New("sendrecv: nil packet")
	}
	if cfg.Interface == "" {
		return nil, nil, errors.New("sendrecv: interface is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	rx, err := deps.open(cfg.Interface, cfg.Filter, cfg.Registry)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		_ = rx.Close()
	}()

	if err := deps.send(pkt, cfg.Interface, cfg.L2); err != nil {
		return nil, nil, err
	}

	deadline := time.Now().Add(cfg.Timeout)
	if cfg.FirstOnly {
		resp, err := collectFirstResponse(ctx, rx, deadline, cfg.Match, pkt)
		if resp == nil {
			return pkt, nil, err
		}
		return pkt, []*packet.Packet{resp}, err
	}
	responses, err := collectResponses(ctx, rx, deadline, cfg.Match, pkt)
	return pkt, responses, err
}

// ---- Public SendRecv variants ----

// SendRecv opens a receiver, sends a packet at L3, then collects response
// packets until timeout. The receiver is opened before sending to avoid
// missing fast responses (e.g. on loopback).
// Returns the sent packet and all received response packets.
func SendRecv(pkt *packet.Packet, iface string, timeout time.Duration) (*packet.Packet, []*packet.Packet, error) {
	return SendRecvFiltered(pkt, iface, timeout, nil)
}

// SendRecv1 sends a packet at L3 and returns the first response, or nil
// if no response is received within the timeout.
func SendRecv1(pkt *packet.Packet, iface string, timeout time.Duration) (*packet.Packet, *packet.Packet, error) {
	return SendRecvFiltered1(pkt, iface, timeout, nil)
}

// SendRecvFiltered is like SendRecv but applies a BPF filter to the receiver,
// so only packets matching the filter are captured.
func SendRecvFiltered(pkt *packet.Packet, iface string, timeout time.Duration, instructions []BPFInstruction) (*packet.Packet, []*packet.Packet, error) {
	cfg := SendRecvConfig{Interface: iface, Timeout: timeout, Filter: instructions}
	responses, err := cfg.Responses(context.Background(), pkt)
	return pkt, responses, err
}

// SendRecvFiltered1 is like SendRecv1 but applies a BPF filter.
func SendRecvFiltered1(pkt *packet.Packet, iface string, timeout time.Duration, instructions []BPFInstruction) (*packet.Packet, *packet.Packet, error) {
	cfg := SendRecvConfig{Interface: iface, Timeout: timeout, Filter: instructions}
	response, err := cfg.FirstResponse(context.Background(), pkt)
	return pkt, response, err
}

func srConfig(pkt *packet.Packet, iface string, timeout time.Duration, match MatchFunc, l2 bool) SendRecvConfig {
	if match == nil && pkt != nil {
		match = DefaultMatch(pkt)
	}
	return SendRecvConfig{Interface: iface, Timeout: timeout, Match: match, L2: l2}
}

// Sr sends a packet at L3 and collects matching response packets.
// It uses the provided MatchFunc (or DefaultMatch if nil) to match responses
// against the sent packet, mimicking Scapy's sr() function.
func Sr(pkt *packet.Packet, iface string, timeout time.Duration, match MatchFunc) (*packet.Packet, []*packet.Packet, error) {
	cfg := srConfig(pkt, iface, timeout, match, false)
	responses, err := cfg.Responses(context.Background(), pkt)
	return pkt, responses, err
}

// Sr1 sends a packet at L3 and returns the first matching response.
// It mimics Scapy's sr1() function. If match is nil, DefaultMatch is used.
func Sr1(pkt *packet.Packet, iface string, timeout time.Duration, match MatchFunc) (*packet.Packet, *packet.Packet, error) {
	cfg := srConfig(pkt, iface, timeout, match, false)
	response, err := cfg.FirstResponse(context.Background(), pkt)
	return pkt, response, err
}

// Srp sends a packet at L2 and collects matching response packets.
// It uses the provided MatchFunc (or DefaultMatch if nil) to match responses
// against the sent packet, mimicking Scapy's srp() function.
func Srp(pkt *packet.Packet, iface string, timeout time.Duration, match MatchFunc) (*packet.Packet, []*packet.Packet, error) {
	cfg := srConfig(pkt, iface, timeout, match, true)
	responses, err := cfg.Responses(context.Background(), pkt)
	return pkt, responses, err
}

// Srp1 sends a packet at L2 and returns the first matching response.
// It mimics Scapy's srp1() function. If match is nil, DefaultMatch is used.
func Srp1(pkt *packet.Packet, iface string, timeout time.Duration, match MatchFunc) (*packet.Packet, *packet.Packet, error) {
	cfg := srConfig(pkt, iface, timeout, match, true)
	response, err := cfg.FirstResponse(context.Background(), pkt)
	return pkt, response, err
}

func firstResponse(responses []*packet.Packet) *packet.Packet {
	if len(responses) == 0 {
		return nil
	}
	return responses[0]
}

// Platform-specific implementations are provided in:
//   - sendrecv_darwin.go (macOS: BPF + AF_INET)
//   - sendrecv_linux.go  (Linux: AF_PACKET + AF_INET)
//
// Each platform file must implement:
//
//	openReceiverWithRegistry(iface string, registry *packet.Registry) (Receiver, error)
//	openFilteredReceiverWithRegistry(iface string, instructions []BPFInstruction, registry *packet.Registry) (Receiver, error)
//	sendL3(pkt *packet.Packet, iface string) error
//	sendL2(pkt *packet.Packet, iface string) error
//	loopbackName() string
