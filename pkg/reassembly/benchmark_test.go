package reassembly

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/smallnest/goscapy/pkg/packet"
)

func BenchmarkSubmit(b *testing.B) {
	for _, size := range []int{1480, 48, 8} {
		for _, reverse := range []bool{true, false} {
			b.Run(fmt.Sprintf("size%d/reverse%t", size, reverse), func(b *testing.B) {
				data := make([]byte, 65512)
				for i := range data {
					data[i] = byte(i * 31)
				}
				var fragments []*packet.Packet
				for start := 0; start < len(data); start += size {
					end := min(start+size, len(data))
					fragments = append(fragments, buildFragment("192.0.2.1", "192.0.2.2", 42, 253, uint16(start/8), end < len(data), data[start:end]))
				}
				r := New()
				defer r.Close()
				b.ReportAllocs()
				b.SetBytes(int64(len(data)))
				for b.Loop() {
					var got *packet.Packet
					for i := range fragments {
						j := i
						if reverse {
							j = len(fragments) - 1 - i
						}
						got = r.Submit(fragments[j])
						if (got != nil) != (i == len(fragments)-1) {
							b.Fatal("unexpected completion", i)
						}
					}
					raw, err := got.BuildFrom(1)
					if err != nil || !bytes.Equal(raw, data) {
						b.Fatal("invalid payload", err)
					}
				}
			})
		}
	}
}
