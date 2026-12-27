package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func TestCaptureRoundTripInMemory(t *testing.T) {
	sizes := []int{0, 1, 3, 4, 63, 64, 65, 65535}
	packets := make([][]byte, len(sizes))
	for i, size := range sizes {
		packets[i] = make([]byte, size)
		for j := range packets[i] {
			packets[i][j] = byte(i + j)
		}
	}

	var buf bytes.Buffer
	w, err := NewWriter(&buf, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	base := time.Unix(1700000000, 0).UTC()
	for i, packet := range packets {
		if err := w.WritePacket(packet, base.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("WritePacket(%d): %v", i, err)
		}
	}

	r, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if r.LinkType() != LinkTypeEthernet {
		t.Fatalf("LinkType = %d, want %d", r.LinkType(), LinkTypeEthernet)
	}
	for i, packet := range packets {
		rec, err := r.ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket(%d): %v", i, err)
		}
		if !bytes.Equal(rec.Data, packet) {
			t.Errorf("packet %d data mismatch", i)
		}
		if rec.CaptureLen != uint32(len(packet)) || rec.OrigLen != uint32(len(packet)) {
			t.Errorf("packet %d lengths = (%d, %d), want (%d, %d)", i, rec.CaptureLen, rec.OrigLen, len(packet), len(packet))
		}
		wantTime := base.Add(time.Duration(i) * time.Second)
		if !rec.Timestamp.Equal(wantTime) {
			t.Errorf("packet %d timestamp = %v, want %v", i, rec.Timestamp, wantTime)
		}
	}
	if _, err := r.ReadPacket(); err != io.EOF {
		t.Fatalf("final ReadPacket error = %v, want io.EOF", err)
	}
}

func TestPcapLengthAndShortReadBoundaries(t *testing.T) {
	t.Run("capture exceeds snap length", func(t *testing.T) {
		buf := validPcapWithRecord(t, 9, 10, 10, make([]byte, 10))
		_, err := readFirstPacket(buf)
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("original shorter than captured", func(t *testing.T) {
		buf := validPcapWithRecord(t, 100, 10, 9, make([]byte, 10))
		_, err := readFirstPacket(buf)
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("truncated packet data", func(t *testing.T) {
		buf := validPcapWithRecord(t, 100, 8, 8, make([]byte, 8))
		buf = buf[:len(buf)-1]
		r, err := NewReader(bytes.NewReader(buf))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		if _, err := r.ReadPacket(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadPacket error = %v, want unexpected EOF", err)
		}
	})
	t.Run("missing packet data", func(t *testing.T) {
		buf := validPcapWithRecord(t, 100, 8, 8, nil)
		r, err := NewReader(bytes.NewReader(buf))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		if _, err := r.ReadPacket(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadPacket error = %v, want unexpected EOF", err)
		}
	})
}

func TestWriterShortWrites(t *testing.T) {
	w := &shortWriter{remaining: 10}
	if _, err := NewWriter(w, LinkTypeEthernet, 65535); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("NewWriter error = %v, want short write", err)
	}

	w = &shortWriter{remaining: 30}
	wr, err := NewWriter(w, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	err = wr.WritePacket(make([]byte, 16), time.Unix(1700000000, 0))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WritePacket error = %v, want short write", err)
	}
}

func TestPcapngBigEndianSPBAndMalformedBlocks(t *testing.T) {
	t.Run("big endian SPB with padding", func(t *testing.T) {
		var buf bytes.Buffer
		order := binary.BigEndian
		writeSectionHeader(&buf, order)
		writeInterfaceDescription(&buf, order, LinkTypeEthernet, 10)

		packet := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
		body := make([]byte, 4+12)
		order.PutUint32(body[0:4], 20)
		copy(body[4:14], packet)
		appendPcapngBlock(&buf, order, blockTypeSPB, body)

		r, err := NewReader(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		if r.LinkType() != LinkTypeEthernet {
			t.Fatalf("LinkType = %d, want %d", r.LinkType(), LinkTypeEthernet)
		}
		rec, err := r.ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket: %v", err)
		}
		if rec.CaptureLen != 10 || rec.OrigLen != 20 || !bytes.Equal(rec.Data, packet) {
			t.Fatalf("record = %+v, want capture=10 original=20 data=%x", rec, packet)
		}
		if rec.LinkType != LinkTypeEthernet {
			t.Fatalf("record LinkType = %d, want %d", rec.LinkType, LinkTypeEthernet)
		}
	})

	t.Run("EPB capture length exceeds body", func(t *testing.T) {
		var buf bytes.Buffer
		writeSectionHeader(&buf, binary.LittleEndian)
		writeInterfaceDescription(&buf, binary.LittleEndian, LinkTypeEthernet, 65535)

		body := make([]byte, 20)
		binary.LittleEndian.PutUint32(body[12:16], ^uint32(0))
		binary.LittleEndian.PutUint32(body[16:20], ^uint32(0))
		appendPcapngBlock(&buf, binary.LittleEndian, blockTypeEPB, body)

		r, err := NewReader(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		if _, err := r.ReadPacket(); err == nil {
			t.Fatal("expected EPB length error")
		}
	})

	t.Run("leading and trailing lengths differ", func(t *testing.T) {
		var buf bytes.Buffer
		writeSectionHeader(&buf, binary.LittleEndian)
		writeInterfaceDescription(&buf, binary.LittleEndian, LinkTypeEthernet, 65535)
		data := buf.Bytes()
		data[len(data)-1] ^= 1
		if _, err := NewReader(bytes.NewReader(data)); err == nil {
			t.Fatal("expected block length mismatch error")
		}
	})
}

func TestPcapngTimestampResolution(t *testing.T) {
	tests := []struct {
		name       string
		resolution byte
		ticks      uint64
		want       time.Time
	}{
		{
			name:       "decimal nanoseconds",
			resolution: 9,
			ticks:      1_700_000_000_123_456_789,
			want:       time.Unix(1_700_000_000, 123_456_789),
		},
		{
			name:       "decimal tenths",
			resolution: 1,
			ticks:      17_000_000_005,
			want:       time.Unix(1_700_000_000, 500_000_000),
		},
		{
			name:       "binary microseconds",
			resolution: 0x80 | 20,
			ticks:      1_700_000_000<<20 | 1<<19,
			want:       time.Unix(1_700_000_000, 500_000_000),
		},
		{
			name:       "binary half seconds",
			resolution: 0x80 | 1,
			ticks:      1_700_000_000<<1 | 1,
			want:       time.Unix(1_700_000_000, 500_000_000),
		},
		{
			name:       "binary sub-nanosecond",
			resolution: 0x80 | 64,
			ticks:      1 << 63,
			want:       time.Unix(0, 500_000_000),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			order := binary.LittleEndian
			writeSectionHeader(&buf, order)

			idbBody := make([]byte, 20)
			order.PutUint16(idbBody[0:2], uint16(LinkTypeEthernet))
			order.PutUint32(idbBody[4:8], 65535)
			order.PutUint16(idbBody[8:10], 9) // if_tsresol
			order.PutUint16(idbBody[10:12], 1)
			idbBody[12] = tt.resolution
			appendPcapngBlock(&buf, order, blockTypeIDB, idbBody)

			packet := []byte{1, 2, 3, 4}
			epbBody := make([]byte, 20+len(packet))
			order.PutUint32(epbBody[4:8], uint32(tt.ticks>>32))
			order.PutUint32(epbBody[8:12], uint32(tt.ticks))
			order.PutUint32(epbBody[12:16], uint32(len(packet)))
			order.PutUint32(epbBody[16:20], uint32(len(packet)))
			copy(epbBody[20:], packet)
			appendPcapngBlock(&buf, order, blockTypeEPB, epbBody)

			rd, err := NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			rec, err := rd.ReadPacket()
			if err != nil {
				t.Fatalf("ReadPacket: %v", err)
			}
			if !rec.Timestamp.Equal(tt.want) {
				t.Fatalf("timestamp = %v, want %v", rec.Timestamp, tt.want)
			}
		})
	}
}

func BenchmarkCaptureRoundTrip(b *testing.B) {
	const packetCount = 32
	packets := make([][]byte, packetCount)
	for i := range packets {
		packets[i] = make([]byte, 64)
		for j := range packets[i] {
			packets[i][j] = byte(i + j)
		}
	}
	base := time.Unix(1700000000, 0)
	var buf bytes.Buffer
	buf.Grow(24 + packetCount*(16+64))

	b.ReportAllocs()
	for b.Loop() {
		buf.Reset()
		w, err := NewWriter(&buf, LinkTypeEthernet, 65535)
		if err != nil {
			b.Fatal(err)
		}
		for i := range packets {
			if err := w.WritePacket(packets[i], base.Add(time.Duration(i)*time.Microsecond)); err != nil {
				b.Fatal(err)
			}
		}

		r, err := NewReader(bytes.NewReader(buf.Bytes()))
		if err != nil {
			b.Fatal(err)
		}
		for i := range packets {
			rec, err := r.ReadPacket()
			if err != nil {
				b.Fatal(err)
			}
			if !bytes.Equal(rec.Data, packets[i]) || rec.CaptureLen != 64 || rec.OrigLen != 64 {
				b.Fatalf("packet %d failed round-trip validation", i)
			}
		}
		if _, err := r.ReadPacket(); err != io.EOF {
			b.Fatalf("final ReadPacket error = %v, want EOF", err)
		}
	}
}

func validPcapWithRecord(t *testing.T, snapLen, captureLen, origLen uint32, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var header [24]byte
	binary.LittleEndian.PutUint32(header[0:4], magicMicroseconds)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], snapLen)
	binary.LittleEndian.PutUint32(header[20:24], LinkTypeEthernet)
	buf.Write(header[:])

	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[8:12], captureLen)
	binary.LittleEndian.PutUint32(rec[12:16], origLen)
	buf.Write(rec[:])
	buf.Write(data)
	return buf.Bytes()
}

func readFirstPacket(data []byte) (*PacketRecord, error) {
	r, err := NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return r.ReadPacket()
}

type shortWriter struct {
	remaining int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > w.remaining {
		n = w.remaining
	}
	if n < 0 {
		n = 0
	}
	w.remaining -= n
	return n, nil
}

func writeSectionHeader(buf *bytes.Buffer, order binary.ByteOrder) {
	body := make([]byte, 16)
	order.PutUint32(body[0:4], 0x1A2B3C4D)
	order.PutUint16(body[4:6], 1)
	order.PutUint64(body[8:16], ^uint64(0))
	appendPcapngBlock(buf, order, blockTypeSHB, body)
}

func writeInterfaceDescription(buf *bytes.Buffer, order binary.ByteOrder, linkType, snapLen uint32) {
	body := make([]byte, 8)
	order.PutUint16(body[0:2], uint16(linkType))
	order.PutUint32(body[4:8], snapLen)
	appendPcapngBlock(buf, order, blockTypeIDB, body)
}

func appendPcapngBlock(buf *bytes.Buffer, order binary.ByteOrder, blockType uint32, body []byte) {
	var header [8]byte
	totalLen := uint32(12 + len(body))
	order.PutUint32(header[0:4], blockType)
	order.PutUint32(header[4:8], totalLen)
	buf.Write(header[:])
	buf.Write(body)
	var trailing [4]byte
	order.PutUint32(trailing[:], totalLen)
	buf.Write(trailing[:])
}

func TestWriteRecordPreservesOriginalLength(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, LinkTypeEthernet, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.WriteRecord(&PacketRecord{OrigLen: 100, Data: []byte("abcdef")}); err != nil {
		t.Fatal(err)
	}
	rec, err := readFirstPacket(buf.Bytes())
	if err != nil || rec.OrigLen != 100 || rec.CaptureLen != 4 || string(rec.Data) != "abcd" {
		t.Fatalf("got %+v, %v", rec, err)
	}
}
