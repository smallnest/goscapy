//go:build linux

package sendrecv

import (
	"errors"
	"math"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func packetMMAPBlock(frame []byte) []byte {
	const (
		blockSize = 1024
		blockNum  = 2
	)
	ring := make([]byte, blockSize*blockNum)
	block := (*unix.TpacketBlockDesc)(unsafe.Pointer(&ring[0]))
	setBlockStatus(block, unix.TP_STATUS_USER)
	*(*uint32)(unsafe.Pointer(&block.Hdr[4])) = 1
	*(*uint32)(unsafe.Pointer(&block.Hdr[8])) = uint32(unsafe.Sizeof(unix.TpacketBlockDesc{}))

	pktOffset := int(unsafe.Sizeof(unix.TpacketBlockDesc{}))
	hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&ring[pktOffset]))
	macOffset := int(unsafe.Sizeof(unix.Tpacket3Hdr{}))
	hdr.Mac = uint16(macOffset)
	hdr.Snaplen = uint32(len(frame))
	hdr.Next_offset = uint32(macOffset + len(frame))
	copy(ring[pktOffset+macOffset:], frame)
	return ring
}

func ethernetUnknownFrame() []byte {
	return []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x88, 0xb5,
		0x01, 0x02, 0x03, 0x04,
	}
}

func TestPacketMMAPRecvBatchNonPositiveTimeoutUsesReadyPackets(t *testing.T) {
	m := &PacketMMAP{
		ringMmap:          packetMMAPBlock(ethernetUnknownFrame()),
		blockSize:         1024,
		blockNum:          2,
		currentBlockIndex: 0,
	}

	packets, err := m.RecvBatch(1, 0)
	if err != nil {
		t.Fatalf("RecvBatch: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("got %d packets, want 1", len(packets))
	}
}

func TestPacketMMAPRecvRejectsOutOfBoundsPacketOffset(t *testing.T) {
	ring := make([]byte, 2048)
	block := (*unix.TpacketBlockDesc)(unsafe.Pointer(&ring[0]))
	setBlockStatus(block, unix.TP_STATUS_USER)
	*(*uint32)(unsafe.Pointer(&block.Hdr[4])) = math.MaxUint32
	*(*uint32)(unsafe.Pointer(&block.Hdr[8])) = uint32(unsafe.Sizeof(unix.TpacketBlockDesc{}))

	pktOffset := int(unsafe.Sizeof(unix.TpacketBlockDesc{}))
	hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&ring[pktOffset]))
	hdr.Next_offset = 0

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()

	m := &PacketMMAP{
		fd:                int(r.Fd()),
		ringMmap:          ring,
		blockSize:         1024,
		blockNum:          2,
		currentBlockIndex: 0,
	}

	done := make(chan error, 1)
	go func() {
		_, err := m.Recv(10 * time.Millisecond)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("Recv error = %v, want ErrTimeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Recv did not reject zero next_offset")
	}
}
