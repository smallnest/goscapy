package goscapy

import (
	"github.com/smallnest/goscapy/pkg/layers"
)

// ---- VRRP ----

// VRRPBuilder builds VRRPv2 advertisement layers.
type VRRPBuilder struct{ stackBuilder }

// NewVRRP creates a VRRPv2 advertisement builder. The checksum is computed
// automatically during Build.
func NewVRRP() *VRRPBuilder {
	return &VRRPBuilder{stackBuilder{layers.NewVRRP()}}
}

// VRID sets the virtual router identifier.
func (b *VRRPBuilder) VRID(vrid uint8) *VRRPBuilder {
	_ = b.layer.Set("vrid", vrid)
	return b
}

// Priority sets the advertising router's priority (255 = address owner).
func (b *VRRPBuilder) Priority(p uint8) *VRRPBuilder {
	_ = b.layer.Set("priority", p)
	return b
}

// VirtualIP sets a single virtual IP address and ipcount=1.
func (b *VRRPBuilder) VirtualIP(ip string) *VRRPBuilder {
	_ = b.layer.Set("ipcount", uint8(1))
	_ = b.layer.Set("addrs", layers.IPv4Bytes(ip))
	return b
}

// ---- HSRP ----

// HSRPBuilder builds HSRPv1 message layers.
type HSRPBuilder struct{ stackBuilder }

// NewHSRP creates an HSRP message builder (Hello by default, over UDP 1985).
func NewHSRP() *HSRPBuilder {
	return &HSRPBuilder{stackBuilder{layers.NewHSRP()}}
}

// Opcode sets the HSRP opcode (e.g. layers.HSRPOpHello).
func (b *HSRPBuilder) Opcode(op uint8) *HSRPBuilder {
	_ = b.layer.Set("opcode", op)
	return b
}

// State sets the HSRP state (e.g. layers.HSRPStateActive).
func (b *HSRPBuilder) State(s uint8) *HSRPBuilder {
	_ = b.layer.Set("state", s)
	return b
}

// Group sets the standby group number.
func (b *HSRPBuilder) Group(g uint8) *HSRPBuilder {
	_ = b.layer.Set("group", g)
	return b
}

// Priority sets the router priority.
func (b *HSRPBuilder) Priority(p uint8) *HSRPBuilder {
	_ = b.layer.Set("priority", p)
	return b
}

// VirtualIP sets the virtual IP address.
func (b *HSRPBuilder) VirtualIP(ip string) *HSRPBuilder {
	_ = b.layer.Set("virtualip", ip)
	return b
}

// ---- STP ----

// STPBuilder builds Spanning Tree Protocol BPDU layers.
type STPBuilder struct{ stackBuilder }

// NewSTP creates an STP Configuration BPDU builder.
func NewSTP() *STPBuilder {
	return &STPBuilder{stackBuilder{layers.NewSTP()}}
}

// BPDUType sets the BPDU type (e.g. layers.STPBPDUConfig).
func (b *STPBuilder) BPDUType(t uint8) *STPBuilder {
	_ = b.layer.Set("bpdutype", t)
	return b
}

// RootID sets the 8-byte root bridge identifier.
func (b *STPBuilder) RootID(id []byte) *STPBuilder {
	_ = b.layer.Set("rootid", id)
	return b
}

// BridgeID sets the 8-byte transmitting bridge identifier.
func (b *STPBuilder) BridgeID(id []byte) *STPBuilder {
	_ = b.layer.Set("bridgeid", id)
	return b
}

// ---- EAPOL / EAP ----

// EAPOLBuilder builds IEEE 802.1X EAPOL layers.
type EAPOLBuilder struct{ stackBuilder }

// NewEAPOL creates an EAPOL header builder (EAP-Packet by default). The body
// length is computed automatically during Build.
func NewEAPOL() *EAPOLBuilder {
	return &EAPOLBuilder{stackBuilder{layers.NewEAPOL()}}
}

// Type sets the EAPOL packet type (e.g. layers.EAPOLTypeStart).
func (b *EAPOLBuilder) Type(t uint8) *EAPOLBuilder {
	_ = b.layer.Set("type", t)
	return b
}

// EAPBuilder builds EAP packet layers (RFC 3748).
type EAPBuilder struct{ stackBuilder }

// NewEAP creates an EAP packet builder. The length is computed automatically
// during Build.
func NewEAP() *EAPBuilder {
	return &EAPBuilder{stackBuilder{layers.NewEAP()}}
}

// Code sets the EAP code (e.g. layers.EAPCodeRequest).
func (b *EAPBuilder) Code(c uint8) *EAPBuilder {
	_ = b.layer.Set("code", c)
	return b
}

// ID sets the EAP identifier used to match requests and responses.
func (b *EAPBuilder) ID(id uint8) *EAPBuilder {
	_ = b.layer.Set("id", id)
	return b
}

// Data sets the EAP body (type byte followed by type data).
func (b *EAPBuilder) Data(data []byte) *EAPBuilder {
	_ = b.layer.Set("data", data)
	return b
}
