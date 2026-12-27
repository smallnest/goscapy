// Package pcap provides pure-Go reading and writing of pcap and pcapng
// capture files without depending on libpcap.
package pcap

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"os"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

// Link-layer type constants (subset of tcpdump.org link types).
const (
	LinkTypeNull     uint32 = 0   // BSD loopback (4-byte AF header)
	LinkTypeEthernet uint32 = 1   // Ethernet (DLT_EN10MB)
	LinkTypeRaw      uint32 = 101 // Raw IP (no link-layer header)
	LinkTypeIPv4     uint32 = 228 // Raw IPv4
	LinkTypeIPv6     uint32 = 229 // Raw IPv6
)

// pcap file magic numbers.
const (
	magicMicroseconds    = 0xA1B2C3D4
	magicNanoseconds     = 0xA1B23C4D
	magicMicrosecondsBig = 0xD4C3B2A1
	magicNanosecondsBig  = 0x4D3CB2A1
)

// pcapng block types.
const (
	blockTypeSHB = 0x0A0D0D0A // Section Header Block
	blockTypeIDB = 0x00000001 // Interface Description Block
	blockTypeEPB = 0x00000006 // Enhanced Packet Block
	blockTypeSPB = 0x00000003 // Simple Packet Block
)

// PacketRecord represents a single captured packet with metadata.
type PacketRecord struct {
	Timestamp  time.Time
	CaptureLen uint32
	OrigLen    uint32
	Data       []byte
	LinkType   uint32
}

// Packet dissects the raw capture data with [packet.DefaultRegistry].
func (r *PacketRecord) Packet() (*packet.Packet, error) {
	return r.PacketWithRegistry(nil)
}

// PacketWithRegistry dissects the raw capture data with registry. A nil
// registry uses [packet.DefaultRegistry].
func (r *PacketRecord) PacketWithRegistry(registry *packet.Registry) (*packet.Packet, error) {
	startFn := linkTypeStartFn(r.LinkType)
	data := r.Data
	if r.LinkType == LinkTypeNull && len(data) >= 4 {
		data = data[4:]
	}
	if registry != nil {
		return registry.Dissect(data, startFn)
	}
	return packet.Dissect(data, startFn)
}

// Reader reads packets from a pcap or pcapng file.
type Reader struct {
	r          io.Reader
	header     [20]byte
	pending    *pcapngBlockHeader
	byteOrder  binary.ByteOrder
	linkType   uint32
	snapLen    uint32
	nanoPrecis bool
	isPcapng   bool

	// pcapng state
	interfaces []pcapngInterface
}

type pcapngInterface struct {
	linkType uint32
	snapLen  uint32
	tsResol  byte
}

const (
	readerBufferSize    = 64 << 10
	maxPreallocatedRead = 1 << 20
)

// NewReader creates a Reader from an io.Reader. It auto-detects pcap vs pcapng
// format from the magic number / block type.
func NewReader(r io.Reader) (*Reader, error) {
	if r == nil {
		return nil, fmt.Errorf("pcap: nil reader")
	}
	// Amortize filesystem reads without adding a second buffer for memory
	// readers or reading ahead on a stream owned by the caller.
	if _, ok := r.(*os.File); ok {
		r = bufio.NewReaderSize(r, readerBufferSize)
	}

	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("pcap: read magic: %w", err)
	}

	m := binary.LittleEndian.Uint32(magic[:])
	switch m {
	case magicMicroseconds:
		return newPcapReader(r, binary.LittleEndian, false)
	case magicNanoseconds:
		return newPcapReader(r, binary.LittleEndian, true)
	case magicMicrosecondsBig:
		return newPcapReader(r, binary.BigEndian, false)
	case magicNanosecondsBig:
		return newPcapReader(r, binary.BigEndian, true)
	case blockTypeSHB:
		return newPcapngReader(r)
	}

	return nil, fmt.Errorf("pcap: unrecognized file format (magic: %08x)", m)
}

// LinkType returns the primary link-layer type of the capture.
func (rd *Reader) LinkType() uint32 { return rd.linkType }

// ReadPacket reads the next packet record from the capture file.
// Returns io.EOF when no more packets are available.
func (rd *Reader) ReadPacket() (*PacketRecord, error) {
	var rec PacketRecord
	if err := rd.ReadPacketInto(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ReadPacketInto reads the next record, reusing dst.Data when it has enough
// capacity. The buffer may be overwritten even on error. Set dst.Data to nil
// before the next read to retain a record's bytes or a packet backed by them.
// Returns io.EOF when no more packets are available.
func (rd *Reader) ReadPacketInto(dst *PacketRecord) error {
	if dst == nil {
		return fmt.Errorf("pcap: nil packet destination")
	}
	if rd.isPcapng {
		return rd.readPcapngPacket(dst)
	}
	return rd.readPcapPacket(dst)
}

// Packets returns a channel that yields all packets from the capture.
// The channel is closed when EOF is reached or an error occurs.
// If errp is non-nil, the final error (other than io.EOF) is stored there.
func (rd *Reader) Packets(errp *error) <-chan *PacketRecord {
	return rd.PacketsContext(context.Background(), errp)
}

// PacketsContext is like [Reader.Packets] and stops when ctx is cancelled.
// Cancellation is checked between records and cannot interrupt a blocking
// Read. If errp is non-nil, a cancellation error is stored there.
func (rd *Reader) PacketsContext(ctx context.Context, errp *error) <-chan *PacketRecord {
	ch := make(chan *PacketRecord, 64)
	if ctx == nil {
		if errp != nil {
			*errp = fmt.Errorf("pcap: nil context")
		}
		close(ch)
		return ch
	}
	go func() {
		defer close(ch)
		for {
			if err := ctx.Err(); err != nil {
				if errp != nil {
					*errp = err
				}
				return
			}
			rec, err := rd.ReadPacket()
			if err != nil {
				if err != io.EOF && errp != nil {
					*errp = err
				}
				return
			}
			select {
			case ch <- rec:
			case <-ctx.Done():
				if errp != nil {
					*errp = ctx.Err()
				}
				return
			}
		}
	}()
	return ch
}

// --- pcap format ---

func newPcapReader(r io.Reader, order binary.ByteOrder, nano bool) (*Reader, error) {
	// Read remaining global header (24 bytes total, 4 already consumed for magic).
	var hdr [20]byte
	if err := readExact(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("pcap: read global header: %w", err)
	}

	// version_major(2) + version_minor(2) + thiszone(4) + sigfigs(4) + snaplen(4) + network(4)
	snapLen := order.Uint32(hdr[12:16])
	linkType := order.Uint32(hdr[16:20])

	return &Reader{
		r:          r,
		byteOrder:  order,
		linkType:   linkType,
		snapLen:    snapLen,
		nanoPrecis: nano,
	}, nil
}

func (rd *Reader) readPcapPacket(dst *PacketRecord) error {
	hdr := rd.header[:16]
	if _, err := io.ReadFull(rd.r, hdr[:]); err != nil {
		if err == io.EOF {
			return io.EOF
		}
		return fmt.Errorf("pcap: read packet header: %w", err)
	}

	tsSec := rd.byteOrder.Uint32(hdr[0:4])
	tsFrac := rd.byteOrder.Uint32(hdr[4:8])
	captureLen := rd.byteOrder.Uint32(hdr[8:12])
	origLen := rd.byteOrder.Uint32(hdr[12:16])

	if rd.snapLen != 0 && captureLen > rd.snapLen {
		return fmt.Errorf("pcap: capture length %d exceeds snap length %d", captureLen, rd.snapLen)
	}
	if origLen < captureLen {
		return fmt.Errorf("pcap: original length %d is less than capture length %d", origLen, captureLen)
	}

	data, err := readPacketData(rd.r, captureLen, dst.Data)
	if err != nil {
		return fmt.Errorf("pcap: read packet data: %w", err)
	}

	var ts time.Time
	if rd.nanoPrecis {
		ts = time.Unix(int64(tsSec), int64(tsFrac))
	} else {
		ts = time.Unix(int64(tsSec), int64(tsFrac)*1000)
	}

	*dst = PacketRecord{
		Timestamp:  ts,
		CaptureLen: captureLen,
		OrigLen:    origLen,
		Data:       data,
		LinkType:   rd.linkType,
	}
	return nil
}

func readPacketData(r io.Reader, n uint32, buf []byte) ([]byte, error) {
	if uint64(cap(buf)) >= uint64(n) && buf != nil {
		data := buf[:n]
		return data, readExact(r, data)
	}
	if n == 0 {
		return []byte{}, nil
	}
	if uint64(n) > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("packet length %d exceeds platform limit", n)
	}

	// Do not allocate a full packet based on an untrusted length alone.
	if n > maxPreallocatedRead {
		data, err := io.ReadAll(io.LimitReader(r, int64(n)))
		if err == nil && len(data) != int(n) {
			err = io.ErrUnexpectedEOF
		}
		return data, err
	}
	data := make([]byte, n)
	return data, readExact(r, data)
}

func discardExact(r io.Reader, n uint32) error {
	if n == 0 {
		return nil
	}
	if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

func readExact(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// --- pcapng format ---

func newPcapngReader(r io.Reader) (*Reader, error) {
	rd := &Reader{
		r:        r,
		isPcapng: true,
	}

	// The block type was consumed while detecting the file format.
	var rawLen [4]byte
	if _, err := io.ReadFull(r, rawLen[:]); err != nil {
		return nil, fmt.Errorf("pcap: read SHB header: %w", err)
	}
	if err := rd.finishPcapngSHB(rawLen); err != nil {
		return nil, err
	}

	// Read through metadata for LinkType, leaving the packet body unread.
	header, err := rd.nextPacketBlock()
	if err == nil {
		rd.pending = &header
	} else if err != io.EOF {
		return nil, err
	}
	return rd, nil
}

type pcapngBlockHeader struct {
	typ      uint32
	rawLen   [4]byte
	totalLen uint32
	isSHB    bool
}

func (rd *Reader) readPcapngBlockHeader() (pcapngBlockHeader, error) {
	raw := rd.header[:8]
	if _, err := io.ReadFull(rd.r, raw[:]); err != nil {
		if err == io.EOF {
			return pcapngBlockHeader{}, io.EOF
		}
		return pcapngBlockHeader{}, fmt.Errorf("pcap: read block header: %w", err)
	}
	var header pcapngBlockHeader
	if isSHB(raw[:4]) {
		header.isSHB = true
		copy(header.rawLen[:], raw[4:8])
		return header, nil
	}
	header.typ = rd.byteOrder.Uint32(raw[0:4])
	header.totalLen = rd.byteOrder.Uint32(raw[4:8])
	if err := validatePcapngBlockLen(header.totalLen, 12); err != nil {
		return pcapngBlockHeader{}, err
	}
	return header, nil
}

func validatePcapngBlockLen(n, min uint32) error {
	if n < min {
		return fmt.Errorf("pcap: invalid block length %d", n)
	}
	if n%4 != 0 {
		return fmt.Errorf("pcap: block length %d is not 4-byte aligned", n)
	}
	return nil
}

func isSHB(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x0a && b[1] == 0x0d && b[2] == 0x0d && b[3] == 0x0a
}

func (rd *Reader) finishPcapngSHB(rawLen [4]byte) error {
	var fixed [16]byte
	if err := readExact(rd.r, fixed[:]); err != nil {
		return fmt.Errorf("pcap: read SHB: %w", err)
	}

	var order binary.ByteOrder
	switch binary.LittleEndian.Uint32(fixed[0:4]) {
	case 0x1A2B3C4D:
		order = binary.LittleEndian
	case 0x4D3C2B1A:
		order = binary.BigEndian
	default:
		return fmt.Errorf("pcap: invalid pcapng byte order magic: %08x", binary.LittleEndian.Uint32(fixed[0:4]))
	}
	rd.byteOrder = order

	totalLen := order.Uint32(rawLen[:])
	if err := validatePcapngBlockLen(totalLen, 28); err != nil {
		return err
	}
	if major := order.Uint16(fixed[4:6]); major != 1 {
		return fmt.Errorf("pcap: unsupported pcapng version %d", major)
	}

	if err := discardExact(rd.r, totalLen-28); err != nil {
		return fmt.Errorf("pcap: skip SHB body: %w", err)
	}
	if err := rd.readPcapngTrailingLen(totalLen); err != nil {
		return err
	}
	rd.interfaces = nil
	rd.linkType = 0
	rd.snapLen = 0
	return nil
}

func (rd *Reader) readPcapngTrailingLen(totalLen uint32) error {
	b := rd.header[:4]
	if err := readExact(rd.r, b[:]); err != nil {
		return fmt.Errorf("pcap: read trailing length: %w", err)
	}
	if got := rd.byteOrder.Uint32(b[:]); got != totalLen {
		return fmt.Errorf("pcap: block lengths differ: leading %d, trailing %d", totalLen, got)
	}
	return nil
}

func (rd *Reader) nextPacketBlock() (pcapngBlockHeader, error) {
	for {
		h, err := rd.readPcapngBlockHeader()
		if err != nil {
			return h, err
		}
		switch {
		case h.isSHB:
			err = rd.finishPcapngSHB(h.rawLen)
		case h.typ == blockTypeIDB:
			err = rd.readPcapngIDB(h.totalLen)
		case h.typ == blockTypeEPB || h.typ == blockTypeSPB:
			return h, nil
		default:
			if err = discardExact(rd.r, h.totalLen-12); err == nil {
				err = rd.readPcapngTrailingLen(h.totalLen)
			}
		}
		if err != nil {
			return h, err
		}
	}
}

func (rd *Reader) readPcapngPacket(dst *PacketRecord) error {
	var h pcapngBlockHeader
	if rd.pending != nil {
		h = *rd.pending
		rd.pending = nil
	} else {
		var err error
		h, err = rd.nextPacketBlock()
		if err != nil {
			return err
		}
	}
	if h.typ == blockTypeEPB {
		return rd.readPcapngEPB(h.totalLen, dst)
	}
	return rd.readPcapngSPB(h.totalLen, dst)
}

func (rd *Reader) readPcapngIDB(totalLen uint32) error {
	bodyLen := totalLen - 12
	if bodyLen < 8 {
		return fmt.Errorf("pcap: IDB too short")
	}
	fixed := rd.header[:8]
	if err := readExact(rd.r, fixed[:]); err != nil {
		return fmt.Errorf("pcap: read IDB header: %w", err)
	}
	iface := pcapngInterface{
		linkType: uint32(rd.byteOrder.Uint16(fixed[0:2])),
		snapLen:  rd.byteOrder.Uint32(fixed[4:8]),
		tsResol:  6, // pcapng default: microseconds
	}
	if err := rd.readPcapngIDBOptions(bodyLen-8, &iface); err != nil {
		return err
	}
	if err := rd.readPcapngTrailingLen(totalLen); err != nil {
		return err
	}
	rd.interfaces = append(rd.interfaces, iface)
	if len(rd.interfaces) == 1 {
		rd.linkType = iface.linkType
		rd.snapLen = iface.snapLen
	}
	return nil
}

func (rd *Reader) readPcapngIDBOptions(remaining uint32, iface *pcapngInterface) error {
	for remaining > 0 {
		if remaining < 4 {
			return fmt.Errorf("pcap: truncated IDB option header")
		}
		raw := rd.header[:4]
		if err := readExact(rd.r, raw); err != nil {
			return fmt.Errorf("pcap: read IDB option header: %w", err)
		}
		remaining -= 4

		code := rd.byteOrder.Uint16(raw[0:2])
		length := uint32(rd.byteOrder.Uint16(raw[2:4]))
		if code == 0 {
			if length != 0 {
				return fmt.Errorf("pcap: invalid IDB end-of-options length %d", length)
			}
			if remaining > 0 {
				if err := discardExact(rd.r, remaining); err != nil {
					return fmt.Errorf("pcap: skip IDB option padding: %w", err)
				}
			}
			return nil
		}

		padded := (length + 3) &^ 3
		if padded > remaining {
			return fmt.Errorf("pcap: IDB option %d length %d exceeds block body", code, length)
		}
		if code == 9 { // if_tsresol
			if length != 1 {
				return fmt.Errorf("pcap: invalid if_tsresol length %d", length)
			}
			value := rd.header[:1]
			if err := readExact(rd.r, value); err != nil {
				return fmt.Errorf("pcap: read if_tsresol: %w", err)
			}
			iface.tsResol = value[0]
			if padded > 1 {
				if err := discardExact(rd.r, padded-1); err != nil {
					return fmt.Errorf("pcap: skip if_tsresol padding: %w", err)
				}
			}
		} else if err := discardExact(rd.r, padded); err != nil {
			return fmt.Errorf("pcap: skip IDB option %d: %w", code, err)
		}
		remaining -= padded
	}
	return nil
}

func (rd *Reader) readPcapngEPB(totalLen uint32, dst *PacketRecord) error {
	bodyLen := totalLen - 12
	if bodyLen < 20 {
		return fmt.Errorf("pcap: EPB too short")
	}
	fixed := rd.header[:20]
	if err := readExact(rd.r, fixed[:]); err != nil {
		return fmt.Errorf("pcap: read EPB header: %w", err)
	}
	ifaceID := rd.byteOrder.Uint32(fixed[0:4])
	tsHigh := rd.byteOrder.Uint32(fixed[4:8])
	tsLow := rd.byteOrder.Uint32(fixed[8:12])
	captureLen := rd.byteOrder.Uint32(fixed[12:16])
	origLen := rd.byteOrder.Uint32(fixed[16:20])
	if uint64(ifaceID) >= uint64(len(rd.interfaces)) {
		return fmt.Errorf("pcap: EPB references unknown interface %d", ifaceID)
	}
	if origLen < captureLen {
		return fmt.Errorf("pcap: EPB original length %d is less than capture length %d", origLen, captureLen)
	}
	iface := rd.interfaces[ifaceID]
	if iface.snapLen != 0 && captureLen > iface.snapLen {
		return fmt.Errorf("pcap: EPB capture length %d exceeds snap length %d", captureLen, iface.snapLen)
	}

	paddedLen := (uint64(captureLen) + 3) &^ 3
	if paddedLen > uint64(bodyLen-20) {
		return fmt.Errorf("pcap: EPB capture length %d exceeds body", captureLen)
	}
	data, err := readPacketData(rd.r, captureLen, dst.Data)
	if err != nil {
		return fmt.Errorf("pcap: read EPB packet data: %w", err)
	}
	if err := discardExact(rd.r, uint32(uint64(bodyLen-20)-uint64(captureLen))); err != nil {
		return fmt.Errorf("pcap: skip EPB padding and options: %w", err)
	}
	if err := rd.readPcapngTrailingLen(totalLen); err != nil {
		return err
	}

	ts64 := (uint64(tsHigh) << 32) | uint64(tsLow)
	ts, err := pcapngTimestamp(ts64, iface.tsResol)
	if err != nil {
		return err
	}
	*dst = PacketRecord{
		Timestamp:  ts,
		CaptureLen: captureLen,
		OrigLen:    origLen,
		Data:       data,
		LinkType:   iface.linkType,
	}
	return nil
}

var pcapngPow10 = [...]uint64{
	1,
	10,
	100,
	1_000,
	10_000,
	100_000,
	1_000_000,
	10_000_000,
	100_000_000,
	1_000_000_000,
	10_000_000_000,
	100_000_000_000,
	1_000_000_000_000,
	10_000_000_000_000,
	100_000_000_000_000,
	1_000_000_000_000_000,
	10_000_000_000_000_000,
	100_000_000_000_000_000,
	1_000_000_000_000_000_000,
	10_000_000_000_000_000_000,
}

func pcapngTimestamp(ticks uint64, resolution byte) (time.Time, error) {
	const maxInt64 = uint64(1<<63 - 1)

	var sec, nsec uint64
	exp := int(resolution & 0x7f)
	if resolution&0x80 == 0 {
		// Decimal resolution: 10^-exp seconds.
		var frac uint64
		if exp < len(pcapngPow10) {
			scale := pcapngPow10[exp]
			sec, frac = ticks/scale, ticks%scale
		} else {
			frac = ticks
		}
		switch {
		case exp <= 9:
			nsec = frac * pcapngPow10[9-exp]
		case exp <= 28:
			nsec = frac / pcapngPow10[exp-9]
		}
	} else {
		// Binary resolution: 2^-exp seconds.
		frac := ticks
		if exp < 64 {
			sec = ticks >> exp
			if exp > 0 {
				frac = ticks & ((uint64(1) << exp) - 1)
			} else {
				frac = 0
			}
		}
		if exp > 0 && exp < 128 {
			hi, lo := bits.Mul64(frac, 1_000_000_000)
			if exp < 64 {
				nsec = hi<<(64-exp) | lo>>exp
			} else {
				nsec = hi >> (exp - 64)
			}
		}
	}
	if sec > maxInt64 {
		return time.Time{}, fmt.Errorf("pcap: timestamp %d seconds exceeds time.Time range", sec)
	}
	return time.Unix(int64(sec), int64(nsec)), nil
}

func (rd *Reader) readPcapngSPB(totalLen uint32, dst *PacketRecord) error {
	bodyLen := totalLen - 12
	if bodyLen < 4 {
		return fmt.Errorf("pcap: SPB too short")
	}
	rawOrig := rd.header[:4]
	if err := readExact(rd.r, rawOrig[:]); err != nil {
		return fmt.Errorf("pcap: read SPB header: %w", err)
	}
	origLen := rd.byteOrder.Uint32(rawOrig[:])
	var iface pcapngInterface
	if len(rd.interfaces) > 0 {
		iface = rd.interfaces[0]
	} else {
		iface.linkType = rd.linkType
		iface.snapLen = rd.snapLen
	}
	captureLen := origLen
	if iface.snapLen != 0 && captureLen > iface.snapLen {
		captureLen = iface.snapLen
	}
	paddedLen := (uint64(captureLen) + 3) &^ 3
	if paddedLen != uint64(bodyLen-4) {
		return fmt.Errorf("pcap: SPB packet length does not match block body")
	}
	data, err := readPacketData(rd.r, captureLen, dst.Data)
	if err != nil {
		return fmt.Errorf("pcap: read SPB packet data: %w", err)
	}
	if err := discardExact(rd.r, uint32(paddedLen)-captureLen); err != nil {
		return fmt.Errorf("pcap: skip SPB padding: %w", err)
	}
	if err := rd.readPcapngTrailingLen(totalLen); err != nil {
		return err
	}
	*dst = PacketRecord{
		Timestamp:  time.Time{},
		CaptureLen: captureLen,
		OrigLen:    origLen,
		Data:       data,
		LinkType:   iface.linkType,
	}
	return nil
}

// --- Link type to startFn mapping ---

func linkTypeStartFn(lt uint32) func([]byte) (string, error) {
	switch lt {
	case LinkTypeEthernet:
		return func(_ []byte) (string, error) { return "Ethernet", nil }
	case LinkTypeNull, LinkTypeRaw, LinkTypeIPv4:
		return func(b []byte) (string, error) {
			if len(b) > 0 && (b[0]>>4) == 6 {
				return "IPv6", nil
			}
			return "IP", nil
		}
	case LinkTypeIPv6:
		return func(_ []byte) (string, error) { return "IPv6", nil }
	default:
		return func(_ []byte) (string, error) { return "Ethernet", nil }
	}
}
