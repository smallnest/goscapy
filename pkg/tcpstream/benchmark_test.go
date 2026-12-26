package tcpstream

import (
	"bytes"
	"testing"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func BenchmarkReassemble(b *testing.B) {
	for _, tc := range []struct {
		name               string
		count, size        int
		reverse, finalOnly bool
	}{
		{"Reverse", 16384, 32, true, false},
		{"Ordered", 1024, 1024, false, false},
		{"OrderedFinalOnly", 1024, 1024, false, true},
		{"Short", 8, 128, false, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			syn := makeTCPPacket("192.0.2.1", "192.0.2.2", 1234, 80, 0, layers.TCPSyn, nil)
			data := make([]byte, tc.count*tc.size)
			packets := make([]*packet.Packet, tc.count)
			for i := range packets {
				start := i * tc.size
				chunk := data[start : start+tc.size]
				for j := range chunk {
					chunk[j] = byte(i*31 + j)
				}
				index := i
				if tc.reverse {
					index = tc.count - 1 - i
				}
				packets[index] = makeTCPPacket("192.0.2.1", "192.0.2.2", 1234, 80, uint32(start+1), layers.TCPAck, chunk)
			}
			r := New()
			defer r.Close()
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				r.Submit(syn)
				var got *TCPStream
				if tc.finalOnly {
					for _, p := range packets {
						r.Add(p)
					}
					ids := r.StreamIDs()
					if len(ids) != 1 {
						b.Fatal("incorrect stream count")
					}
					got = r.ReadStream(ids[0])
				} else {
					for _, p := range packets {
						got = r.Submit(p)
					}
				}
				if got == nil || !bytes.Equal(got.ClientBytes, data) || len(got.ServerBytes) != 0 {
					b.Fatal("incorrect stream")
				}
				r.RemoveStream(got.ID)
			}
		})
	}
}
