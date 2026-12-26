package pcap

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

// Writer writes packets to a pcap file.
type Writer struct {
	w        io.Writer
	linkType uint32
	snapLen  uint32
	buf      []byte
}

const maxCoalescedWrite = 64 << 10

// NewWriter creates a pcap Writer with the given link type and snap length.
// If snapLen is 0, it defaults to 65535.
func NewWriter(w io.Writer, linkType uint32, snapLen uint32) (*Writer, error) {
	if w == nil {
		return nil, fmt.Errorf("pcap: nil writer")
	}
	if snapLen == 0 {
		snapLen = 65535
	}
	wr := &Writer{
		w:        w,
		linkType: linkType,
		snapLen:  snapLen,
	}
	if err := wr.writeGlobalHeader(); err != nil {
		return nil, err
	}
	return wr, nil
}

func (wr *Writer) writeGlobalHeader() error {
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], magicMicroseconds)
	binary.LittleEndian.PutUint16(hdr[4:6], 2) // version major
	binary.LittleEndian.PutUint16(hdr[6:8], 4) // version minor
	// thiszone(4) + sigfigs(4) = 0
	binary.LittleEndian.PutUint32(hdr[16:20], wr.snapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], wr.linkType)

	if err := writeFull(wr.w, hdr[:]); err != nil {
		return fmt.Errorf("pcap: write global header: %w", err)
	}
	return nil
}

// WritePacket writes a raw packet with the given timestamp.
func (wr *Writer) WritePacket(data []byte, ts time.Time) error {
	if uint64(len(data)) > math.MaxUint32 {
		return fmt.Errorf("pcap: packet length %d exceeds uint32", len(data))
	}
	return wr.writeRecord(data, ts, uint32(len(data)))
}

func (wr *Writer) writeRecord(data []byte, ts time.Time, original uint32) error {
	n := min(uint32(len(data)), wr.snapLen)
	if n > maxCoalescedWrite-16 {
		var hdr [16]byte
		putPacketHeader(hdr[:], n, original, ts)
		if err := writeFull(wr.w, hdr[:]); err != nil {
			return err
		}
		return writeFull(wr.w, data[:n])
	}
	size := 16 + int(n)
	if cap(wr.buf) < size {
		wr.buf = make([]byte, size)
	}
	buf := wr.buf[:size]
	putPacketHeader(buf, n, original, ts)
	copy(buf[16:], data[:n])
	return writeFull(wr.w, buf)
}

func putPacketHeader(hdr []byte, captureLen, origLen uint32, ts time.Time) {
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(hdr[8:12], captureLen)
	binary.LittleEndian.PutUint32(hdr[12:16], origLen)
}

func writeFull(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if n < 0 || n > len(p) {
		return io.ErrShortWrite
	}
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

// WriteRecord writes a PacketRecord to the file.
func (wr *Writer) WriteRecord(rec *PacketRecord) error {
	if rec == nil {
		return fmt.Errorf("pcap: nil packet record")
	}
	if rec.OrigLen == 0 {
		return wr.WritePacket(rec.Data, rec.Timestamp)
	}
	if uint64(len(rec.Data)) > uint64(rec.OrigLen) {
		return fmt.Errorf("pcap: original length smaller than packet data")
	}
	return wr.writeRecord(rec.Data, rec.Timestamp, rec.OrigLen)
}

// WritePkt builds and writes a structured packet with the current time.
func (wr *Writer) WritePkt(pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("pcap: nil packet")
	}
	data, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("pcap: build packet: %w", err)
	}
	return wr.WritePacket(data, time.Now())
}
