package goscapy

import (
	"github.com/smallnest/goscapy/pkg/layers/dot1q"
)

// Dot1QBuilder builds 802.1Q VLAN tag layers.
type Dot1QBuilder struct{ stackBuilder }

// NewDot1Q creates a Dot1Q VLAN tag builder with default 802.1Q TPID.
func NewDot1Q() *Dot1QBuilder {
	return &Dot1QBuilder{stackBuilder{dot1q.NewDot1QLayer()}}
}

// VID sets the VLAN ID (12 bits, 0-4095).
func (b *Dot1QBuilder) VID(vid uint16) *Dot1QBuilder {
	tci, _ := b.layer.Get("tci")
	val := (tci.(uint16) & 0xF000) | (vid & 0x0FFF)
	_ = b.layer.Set("tci", val)
	return b
}

// PCP sets the Priority Code Point (3 bits, 0-7).
func (b *Dot1QBuilder) PCP(pcp uint8) *Dot1QBuilder {
	tci, _ := b.layer.Get("tci")
	val := (tci.(uint16) & 0x1FFF) | (uint16(pcp&0x7) << 13)
	_ = b.layer.Set("tci", val)
	return b
}

// DEI sets the Drop Eligible Indicator.
func (b *Dot1QBuilder) DEI(dei bool) *Dot1QBuilder {
	tci, _ := b.layer.Get("tci")
	val := tci.(uint16)
	if dei {
		val |= 0x1000
	} else {
		val &^= 0x1000
	}
	_ = b.layer.Set("tci", val)
	return b
}

// Type sets the inner EtherType.
func (b *Dot1QBuilder) Type(etype uint16) *Dot1QBuilder {
	_ = b.layer.Set("type", etype)
	return b
}

// TPID sets the Tag Protocol Identifier (default 0x8100, or 0x88A8 for QinQ).
func (b *Dot1QBuilder) TPID(tpid uint16) *Dot1QBuilder {
	_ = b.layer.Set("tpid", tpid)
	return b
}
