package goscapy

import (
	"github.com/smallnest/goscapy/pkg/layers/netflow"
	"github.com/smallnest/goscapy/pkg/layers/quic"
	"github.com/smallnest/goscapy/pkg/layers/voip"
)

// QUICBuilder builds QUIC packet layers.
type QUICBuilder struct{ stackBuilder }

// NewQUIC creates a QUIC Long Header builder with default values.
func NewQUIC() *QUICBuilder {
	return &QUICBuilder{stackBuilder{quic.NewQUICLongHeader()}}
}

// Version sets the QUIC version.
func (b *QUICBuilder) Version(v uint32) *QUICBuilder {
	_ = b.layer.Set("version", v)
	return b
}

// DCID sets the Destination Connection ID.
func (b *QUICBuilder) DCID(cid []byte) *QUICBuilder {
	_ = b.layer.Set("dcid", cid)
	return b
}

// SCID sets the Source Connection ID.
func (b *QUICBuilder) SCID(cid []byte) *QUICBuilder {
	_ = b.layer.Set("scid", cid)
	return b
}

// NetflowV5Builder builds Netflow V5 header layers.
type NetflowV5Builder struct{ stackBuilder }

// NewNetflowV5 creates a Netflow V5 layer builder.
func NewNetflowV5() *NetflowV5Builder {
	return &NetflowV5Builder{stackBuilder{netflow.NewNetflowV5()}}
}

func (b *NetflowV5Builder) Count(n uint16) *NetflowV5Builder {
	_ = b.layer.Set("count", n)
	return b
}

func (b *NetflowV5Builder) SysUptime(ms uint32) *NetflowV5Builder {
	_ = b.layer.Set("sys_uptime", ms)
	return b
}

func (b *NetflowV5Builder) UnixSecs(s uint32) *NetflowV5Builder {
	_ = b.layer.Set("unix_secs", s)
	return b
}

func (b *NetflowV5Builder) FlowSequence(seq uint32) *NetflowV5Builder {
	_ = b.layer.Set("flow_sequence", seq)
	return b
}

func (b *NetflowV5Builder) Engine(typ, id uint8) *NetflowV5Builder {
	_ = b.layer.Set("engine_type", typ)
	_ = b.layer.Set("engine_id", id)
	return b
}

func (b *NetflowV5Builder) Sampling(interval uint16) *NetflowV5Builder {
	_ = b.layer.Set("sampling_interval", interval)
	return b
}

// NetflowV9Builder builds Netflow V9 header layers.
type NetflowV9Builder struct{ stackBuilder }

// NewNetflowV9 creates a Netflow V9 layer builder.
func NewNetflowV9() *NetflowV9Builder {
	return &NetflowV9Builder{stackBuilder{netflow.NewNetflowV9()}}
}

func (b *NetflowV9Builder) Count(n uint16) *NetflowV9Builder {
	_ = b.layer.Set("count", n)
	return b
}

func (b *NetflowV9Builder) SysUptime(ms uint32) *NetflowV9Builder {
	_ = b.layer.Set("sys_uptime", ms)
	return b
}

func (b *NetflowV9Builder) UnixSecs(s uint32) *NetflowV9Builder {
	_ = b.layer.Set("unix_secs", s)
	return b
}

func (b *NetflowV9Builder) Sequence(seq uint32) *NetflowV9Builder {
	_ = b.layer.Set("sequence", seq)
	return b
}

func (b *NetflowV9Builder) SourceID(id uint32) *NetflowV9Builder {
	_ = b.layer.Set("source_id", id)
	return b
}

// IPFIXBuilder builds IPFIX message header layers.
type IPFIXBuilder struct{ stackBuilder }

// NewIPFIX creates an IPFIX layer builder.
func NewIPFIX() *IPFIXBuilder {
	return &IPFIXBuilder{stackBuilder{netflow.NewIPFIX()}}
}

func (b *IPFIXBuilder) Length(n uint16) *IPFIXBuilder {
	_ = b.layer.Set("length", n)
	return b
}

func (b *IPFIXBuilder) ExportTime(t uint32) *IPFIXBuilder {
	_ = b.layer.Set("export_time", t)
	return b
}

func (b *IPFIXBuilder) Sequence(seq uint32) *IPFIXBuilder {
	_ = b.layer.Set("sequence", seq)
	return b
}

func (b *IPFIXBuilder) ObservationDomainID(id uint32) *IPFIXBuilder {
	_ = b.layer.Set("observation_domain_id", id)
	return b
}

// --- RTP ---

// RTPBuilder constructs an RTP layer.
type RTPBuilder struct{ stackBuilder }

func NewRTP() *RTPBuilder {
	return &RTPBuilder{stackBuilder{voip.NewRTP()}}
}

func (b *RTPBuilder) Version(v uint8) *RTPBuilder {
	b0, _ := b.layer.Get("byte0")
	_ = b.layer.Set("byte0", (b0.(uint8)&0x3F)|(v<<6))
	return b
}

func (b *RTPBuilder) PayloadType(pt uint8) *RTPBuilder {
	b1, _ := b.layer.Get("byte1")
	_ = b.layer.Set("byte1", (b1.(uint8)&0x80)|(pt&0x7F))
	return b
}

func (b *RTPBuilder) Marker(m bool) *RTPBuilder {
	b1, _ := b.layer.Get("byte1")
	if m {
		_ = b.layer.Set("byte1", b1.(uint8)|0x80)
	} else {
		_ = b.layer.Set("byte1", b1.(uint8)&0x7F)
	}
	return b
}

func (b *RTPBuilder) Seq(n uint16) *RTPBuilder {
	_ = b.layer.Set("seq", n)
	return b
}

func (b *RTPBuilder) Timestamp(t uint32) *RTPBuilder {
	_ = b.layer.Set("timestamp", t)
	return b
}

func (b *RTPBuilder) SSRC(s uint32) *RTPBuilder {
	_ = b.layer.Set("ssrc", s)
	return b
}

// --- RTCP ---

// RTCPBuilder constructs an RTCP layer.
type RTCPBuilder struct{ stackBuilder }

func NewRTCP() *RTCPBuilder {
	return &RTCPBuilder{stackBuilder{voip.NewRTCP()}}
}

func (b *RTCPBuilder) Type(t uint8) *RTCPBuilder {
	_ = b.layer.Set("type", t)
	return b
}

// --- SIP ---

// SIPBuilder constructs a SIP layer.
type SIPBuilder struct{ stackBuilder }

func NewSIP() *SIPBuilder {
	return &SIPBuilder{stackBuilder{voip.NewSIP()}}
}

func (b *SIPBuilder) Raw(text string) *SIPBuilder {
	_ = b.layer.Set("raw", text)
	return b
}
