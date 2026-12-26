package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func TestReadPacketIntoReusesAndGrowsBuffer(t *testing.T) {
	packets := [][]byte{
		bytes.Repeat([]byte{0x11}, 16),
		bytes.Repeat([]byte{0x22}, 6),
		bytes.Repeat([]byte{0x33}, 24),
	}
	var buf bytes.Buffer
	w, err := NewWriter(&buf, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0).UTC()
	for i, data := range packets {
		if err := w.WritePacket(data, base.Add(time.Duration(i)*time.Microsecond)); err != nil {
			t.Fatal(err)
		}
	}
	rd, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := rd.ReadPacketInto(nil); err == nil {
		t.Fatal("ReadPacketInto accepted a nil destination")
	}

	var rec PacketRecord
	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	firstPtr := &rec.Data[0]
	if !bytes.Equal(rec.Data, packets[0]) {
		t.Fatalf("first data = %x", rec.Data)
	}

	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	if &rec.Data[0] != firstPtr {
		t.Fatal("shorter record did not reuse the existing buffer")
	}
	if !bytes.Equal(rec.Data, packets[1]) || rec.CaptureLen != 6 {
		t.Fatalf("second record = %+v", rec)
	}

	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	if &rec.Data[0] == firstPtr {
		t.Fatal("longer record reused a buffer that was too small")
	}
	if !bytes.Equal(rec.Data, packets[2]) || rec.CaptureLen != 24 {
		t.Fatalf("third record = %+v", rec)
	}
	if err := rd.ReadPacketInto(&rec); err != io.EOF {
		t.Fatalf("final ReadPacketInto error = %v, want io.EOF", err)
	}
}

func TestReadPacketIntoRetainedData(t *testing.T) {
	firstData := []byte{1, 2, 3, 4}
	secondData := []byte{5, 6, 7, 8}
	var buf bytes.Buffer
	w, err := NewWriter(&buf, LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.WritePacket(firstData, time.Unix(1700000000, 0))
	_ = w.WritePacket(secondData, time.Unix(1700000001, 0))

	rd, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var rec PacketRecord
	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	retained := rec.Data
	rec.Data = nil
	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retained, firstData) {
		t.Fatalf("retained data changed to %x", retained)
	}
	if !bytes.Equal(rec.Data, secondData) {
		t.Fatalf("second data = %x", rec.Data)
	}
}

func TestReadPacketIntoTruncatedRecord(t *testing.T) {
	data := validPcapWithRecord(t, 65535, 8, 8, []byte{1, 2, 3})
	rd, err := NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	rec := PacketRecord{Data: make([]byte, 8)}
	if err := rd.ReadPacketInto(&rec); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadPacketInto error = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestReadPacketIntoPcapngReusesEPBBufferForSPB(t *testing.T) {
	order := binary.LittleEndian
	var buf bytes.Buffer
	writeSectionHeader(&buf, order)
	writeInterfaceDescription(&buf, order, LinkTypeEthernet, 65535)

	epbData := bytes.Repeat([]byte{0x44}, 12)
	ts := uint64(1_700_000_000_123_456)
	epbBody := make([]byte, 20+len(epbData))
	order.PutUint32(epbBody[0:4], 0)
	order.PutUint32(epbBody[4:8], uint32(ts>>32))
	order.PutUint32(epbBody[8:12], uint32(ts))
	order.PutUint32(epbBody[12:16], uint32(len(epbData)))
	order.PutUint32(epbBody[16:20], uint32(len(epbData)))
	copy(epbBody[20:], epbData)
	appendPcapngBlock(&buf, order, blockTypeEPB, epbBody)

	spbData := []byte{9, 10, 11, 12}
	spbBody := make([]byte, 4+len(spbData))
	order.PutUint32(spbBody[0:4], uint32(len(spbData)))
	copy(spbBody[4:], spbData)
	appendPcapngBlock(&buf, order, blockTypeSPB, spbBody)

	rd, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var rec PacketRecord
	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	epbPtr := &rec.Data[0]
	if !bytes.Equal(rec.Data, epbData) || rec.CaptureLen != 12 || rec.OrigLen != 12 {
		t.Fatalf("EPB record = %+v", rec)
	}
	if rec.Timestamp.UnixMicro() != int64(ts) {
		t.Fatalf("EPB timestamp = %v", rec.Timestamp)
	}

	if err := rd.ReadPacketInto(&rec); err != nil {
		t.Fatal(err)
	}
	if &rec.Data[0] != epbPtr {
		t.Fatal("SPB did not reuse the EPB buffer")
	}
	if !bytes.Equal(rec.Data, spbData) || rec.CaptureLen != 4 || rec.OrigLen != 4 {
		t.Fatalf("SPB record = %+v", rec)
	}
	if !rec.Timestamp.IsZero() {
		t.Fatalf("SPB timestamp = %v, want zero", rec.Timestamp)
	}
	if err := rd.ReadPacketInto(&rec); err != io.EOF {
		t.Fatalf("final ReadPacketInto error = %v, want io.EOF", err)
	}
}
