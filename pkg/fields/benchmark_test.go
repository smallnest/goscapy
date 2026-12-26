package fields

import "testing"

func BenchmarkPack(b *testing.B) {
	for _, tc := range packIntoTestCases() {
		if tc.name == "conditional" {
			continue
		}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				packed, err := tc.field.Pack(tc.val)
				if err != nil || len(packed) == 0 {
					b.Fatalf("Pack failed: %v", err)
				}
			}
		})
	}
}

func BenchmarkPackInto(b *testing.B) {
	for _, tc := range packIntoTestCases() {
		if tc.name == "conditional" {
			continue
		}
		b.Run(tc.name, func(b *testing.B) {
			packed, err := tc.field.Pack(tc.val)
			if err != nil {
				b.Fatal(err)
			}
			buf := make([]byte, len(packed))
			b.ReportAllocs()
			for b.Loop() {
				n, err := tc.field.PackInto(buf, tc.val)
				if err != nil || n != len(buf) {
					b.Fatalf("PackInto wrote %d/%d bytes: %v", n, len(buf), err)
				}
			}
		})
	}
}

func BenchmarkBuildTLV(b *testing.B) {
	opts := make([]TLVOption, 16)
	for i := range opts {
		opts[i] = TLVOption{
			Type:   uint8(i + 1),
			Length: 8,
			Value:  []byte{1, 2, 3, 4, 5, 6, 7, 8},
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(BuildTLV(opts)) != 160 {
			b.Fatal("unexpected encoded size")
		}
	}
}
