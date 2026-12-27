package layers

import (
	"fmt"

	"github.com/smallnest/goscapy/pkg/contrib"
	"github.com/smallnest/goscapy/pkg/layers/dhcp"
	"github.com/smallnest/goscapy/pkg/layers/dns"
	"github.com/smallnest/goscapy/pkg/layers/dot1q"
	"github.com/smallnest/goscapy/pkg/layers/gre"
	"github.com/smallnest/goscapy/pkg/layers/vxlan"
	"github.com/smallnest/goscapy/pkg/packet"

	// Importing the layers package loads all protocols for backward
	// compatibility. Import a contrib package directly for opt-in loading.
	_ "github.com/smallnest/goscapy/pkg/contrib/bgp"
	_ "github.com/smallnest/goscapy/pkg/contrib/bt"
	_ "github.com/smallnest/goscapy/pkg/contrib/dot11"
	_ "github.com/smallnest/goscapy/pkg/contrib/erspan"
	_ "github.com/smallnest/goscapy/pkg/contrib/http"
	_ "github.com/smallnest/goscapy/pkg/contrib/kerberos"
	_ "github.com/smallnest/goscapy/pkg/contrib/ldap"
	_ "github.com/smallnest/goscapy/pkg/contrib/lldp"
	_ "github.com/smallnest/goscapy/pkg/contrib/lorawan"
	_ "github.com/smallnest/goscapy/pkg/contrib/netflow"
	_ "github.com/smallnest/goscapy/pkg/contrib/ntp"
	_ "github.com/smallnest/goscapy/pkg/contrib/ospf"
	_ "github.com/smallnest/goscapy/pkg/contrib/quic"
	_ "github.com/smallnest/goscapy/pkg/contrib/radius"
	_ "github.com/smallnest/goscapy/pkg/contrib/snmp"
	_ "github.com/smallnest/goscapy/pkg/contrib/tls"
	_ "github.com/smallnest/goscapy/pkg/contrib/voip"
	_ "github.com/smallnest/goscapy/pkg/contrib/zigbee"
)

func init() {
	if err := Register(packet.DefaultRegistry()); err != nil {
		panic(err)
	}
}

// Register installs the built-in core protocols and every imported contrib
// module into r. Importing this package already calls Register for the default
// registry. Use RegisterCore to build a registry with core protocols only.
func Register(r *packet.Registry) error {
	if err := RegisterCore(r); err != nil {
		return err
	}
	return contrib.LoadAllInto(r)
}

// RegisterCore installs the built-in core protocols into r without contrib
// modules. Core includes Ethernet, IP, transport protocols and the DHCP, DNS,
// Dot1Q, GRE and VXLAN packages.
func RegisterCore(r *packet.Registry) error {
	for _, register := range []func(*packet.Registry) error{
		dhcp.Register,
		dns.Register,
		dot1q.Register,
		gre.Register,
		vxlan.Register,
	} {
		if err := register(r); err != nil {
			return err
		}
	}

	// Layer binding rules.
	// IP over Ethernet → Ether.type = 0x0800
	r.RegisterBinding("IP", "Ethernet", "type", uint16(0x0800))
	// IPv6 over Ethernet → Ether.type = 0x86DD
	r.RegisterBinding("IPv6", "Ethernet", "type", uint16(0x86DD))
	// ARP over Ethernet → Ether.type = 0x0806
	r.RegisterBinding("ARP", "Ethernet", "type", uint16(0x0806))
	// RARP over Ethernet → Ether.type = 0x8035
	r.RegisterBinding("RARP", "Ethernet", "type", uint16(0x8035))
	// TCP over IP → IP.proto = 6
	r.RegisterBinding("TCP", "IP", "proto", uint8(6))
	// UDP over IP → IP.proto = 17
	r.RegisterBinding("UDP", "IP", "proto", uint8(17))
	// UDP over IPv6 → IPv6.nh = 17
	r.RegisterBinding("UDP", "IPv6", "nh", uint8(17))
	// TCP over IPv6 → IPv6.nh = 6
	r.RegisterBinding("TCP", "IPv6", "nh", uint8(6))
	// ICMP over IP → IP.proto = 1
	r.RegisterBinding("ICMP", "IP", "proto", uint8(1))
	// IGMP over IP → IP.proto = 2
	r.RegisterBinding("IGMP", "IP", "proto", IPProtoIGMP)
	// SCTP over IP → IP.proto = 132
	r.RegisterBinding("SCTP", "IP", "proto", IPProtoSCTP)
	// SCTP over IPv6 → IPv6.nh = 132
	r.RegisterBinding("SCTP", "IPv6", "nh", IPProtoSCTP)
	// ESP over IP/IPv6 → proto/nh = 50
	r.RegisterBinding("ESP", "IP", "proto", IPProtoESP)
	r.RegisterBinding("ESP", "IPv6", "nh", IPProtoESP)
	// AH over IP/IPv6 → proto/nh = 51
	r.RegisterBinding("AH", "IP", "proto", IPProtoAH)
	r.RegisterBinding("AH", "IPv6", "nh", IPProtoAH)
	// VRRP over IP → IP.proto = 112
	r.RegisterBinding("VRRP", "IP", "proto", IPProtoVRRP)
	// EAPOL over Ethernet → Ether.type = 0x888E
	r.RegisterBinding("EAPOL", "Ethernet", "type", EtherTypeEAPOL)
	// EAP over EAPOL: no key field (EAPOL type=EAP-Packet payload is always EAP).
	// MPLS over Ethernet → Ether.type = 0x8847 (unicast)
	r.RegisterBinding("MPLS", "Ethernet", "type", EtherTypeMPLSUnicast)
	// PPPoE session over Ethernet → Ether.type = 0x8864
	r.RegisterBinding("PPPoE", "Ethernet", "type", EtherTypePPPoESession)
	// PPP over PPPoE: no key field (PPPoE payload is always PPP in session stage).
	// ICMPv6 over IPv6 → IPv6.nh = 58
	r.RegisterBinding("ICMPv6", "IPv6", "nh", uint8(58))
	// IPv6 extension headers over IPv6
	r.RegisterBinding("IPv6 Hop-by-Hop", "IPv6", "nh", uint8(0))
	r.RegisterBinding("IPv6 Routing", "IPv6", "nh", uint8(43))
	r.RegisterBinding("IPv6 Fragment", "IPv6", "nh", uint8(44))
	r.RegisterBinding("IPv6 DestOpts", "IPv6", "nh", uint8(60))

	// Build hooks for derived field auto-computation.
	r.RegisterBuildHooks("IP", packet.BuildHooks{Prepare: prepareIP, Encode: ipBuildHook, Finalize: finalizeIP})
	r.RegisterBuildHooks("IPv6", packet.BuildHooks{Prepare: prepareIPv6, Encode: ipv6BuildHook})
	r.RegisterBuildHooks("ICMPv6", packet.BuildHooks{Encode: encodeChecksum, Finalize: finalizeICMPv6})
	r.RegisterBuildHooks("ICMP", packet.BuildHooks{Encode: encodeChecksum, Finalize: finalizeICMP})
	r.RegisterBuildHooks("TCP", packet.BuildHooks{Encode: tcpBuildHook, Finalize: finalizeTCP})
	r.RegisterBuildHooks("UDP", packet.BuildHooks{Encode: udpBuildHook, Finalize: finalizeUDP})
	r.RegisterBuildHooks("SCTP", packet.BuildHooks{Encode: encodeChecksum, Finalize: finalizeSCTP})
	r.RegisterBuildHooks("IGMP", packet.BuildHooks{Prepare: prepareIGMP, Encode: encodeChecksum, Finalize: finalizeIGMP})
	r.RegisterBuildHook("PPPoE", pppoeBuildHook)
	r.RegisterBuildHook("AH", ahBuildHook)
	r.RegisterBuildHook("GTP", gtpBuildHook)
	r.RegisterBuildHooks("VRRP", packet.BuildHooks{Encode: encodeChecksum, Finalize: finalizeVRRP})
	r.RegisterBuildHook("EAPOL", eapolBuildHook)
	r.RegisterBuildHook("EAP", eapBuildHook)

	// Post-parse hooks for variable-length header fields.
	r.RegisterPostParseHook("TCP", tcpPostParseHook)
	r.RegisterPostParseHook("AH", ahPostParse)
	r.RegisterPostParseHook("IPv6 Hop-by-Hop", extHdrPostParseHook)
	r.RegisterPostParseHook("IPv6 Routing", extHdrPostParseHook)
	r.RegisterPostParseHook("IPv6 DestOpts", extHdrPostParseHook)

	// ---- Dissect (parsing) registrations ----

	// Register layer factories.
	r.RegisterLayer("Ethernet", NewEthernet)
	r.RegisterLayer("ARP", NewARP)
	r.RegisterLayer("IP", NewIP)
	r.RegisterLayer("IPv6", NewIPv6)
	r.RegisterLayer("IPv6 Hop-by-Hop", NewIPv6HopByHop)
	r.RegisterLayer("IPv6 Routing", NewIPv6Routing)
	r.RegisterLayer("IPv6 Fragment", NewIPv6Fragment)
	r.RegisterLayer("IPv6 DestOpts", NewIPv6DestOpts)
	r.RegisterLayer("ICMP", NewICMP)
	r.RegisterLayer("TCP", NewTCP)
	r.RegisterLayer("UDP", NewUDP)
	r.RegisterLayer("ICMPv6", NewICMPv6)
	r.RegisterLayer("ICMPv6 Echo", newICMPv6EchoLayer)
	r.RegisterLayer("ICMPv6 Echo Reply", newICMPv6EchoReplyLayer)
	r.RegisterLayer("NDP Router Solicitation", NewNDPRouterSolicitation)
	r.RegisterLayer("NDP Router Advertisement", NewNDPRouterAdvertisement)
	r.RegisterLayer("NDP Neighbor Solicitation", NewNDPNeighborSolicitation)
	r.RegisterLayer("NDP Neighbor Advertisement", NewNDPNeighborAdvertisement)
	r.RegisterLayer("NDP Redirect", NewNDPRedirect)
	r.RegisterLayer("Raw", NewRaw)
	r.RegisterLayer("SCTP", NewSCTP)
	r.RegisterLayer("SCTPChunk", NewSCTPChunk)
	r.RegisterLayer("IGMP", NewIGMP)
	r.RegisterLayer("MPLS", NewMPLS)
	r.RegisterLayer("PPPoE", NewPPPoE)
	r.RegisterLayer("PPP", NewPPP)
	r.RegisterLayer("ESP", NewESP)
	r.RegisterLayer("AH", NewAH)
	r.RegisterLayer("GTP", NewGTP)
	r.RegisterLayer("VRRP", NewVRRP)
	r.RegisterLayer("HSRP", NewHSRP)
	r.RegisterLayer("STP", NewSTP)
	r.RegisterLayer("EAPOL", NewEAPOL)
	r.RegisterLayer("EAP", NewEAP)

	// Register key fields for next-layer resolution.
	// Ethernet uses "type" field to identify the upper layer.
	r.RegisterKeyField("Ethernet", "type")
	// IP uses "proto" field to identify the upper layer.
	r.RegisterKeyField("IP", "proto")
	// Transport headers and checksums can span fragments. Keep their bytes
	// intact until the whole IPv4 payload has been reassembled.
	r.RegisterNextLayerFunc("IP", func(ip *packet.Layer, _ []byte) string {
		v, _ := ip.Get("frag")
		frag, _ := v.(uint16)
		if frag&0x3fff != 0 { // MF or nonzero offset
			return "Raw"
		}
		return ""
	})

	// Register next-layer mappings: Ethernet.type → upper protocol.
	r.RegisterNextLayer("Ethernet", 0x0800, "IP")
	r.RegisterNextLayer("Ethernet", 0x0806, "ARP")
	r.RegisterNextLayer("Ethernet", 0x8035, "RARP")
	r.RegisterNextLayer("Ethernet", 0x86DD, "IPv6")

	// Register next-layer mappings: IP.proto → upper protocol.
	r.RegisterNextLayer("IP", 1, "ICMP")   // ICMP
	r.RegisterNextLayer("IP", 2, "IGMP")   // IGMP
	r.RegisterNextLayer("IP", 6, "TCP")    // TCP
	r.RegisterNextLayer("IP", 17, "UDP")   // UDP
	r.RegisterNextLayer("IP", 132, "SCTP") // SCTP
	r.RegisterNextLayer("IP", 50, "ESP")   // IPsec ESP
	r.RegisterNextLayer("IP", 51, "AH")    // IPsec AH
	r.RegisterNextLayer("IP", 112, "VRRP") // VRRP

	// SCTP over IPv6 (IPv6 key field "nh" is registered below).
	r.RegisterNextLayer("IPv6", 132, "SCTP")
	r.RegisterNextLayer("IPv6", 50, "ESP")
	r.RegisterNextLayer("IPv6", 51, "AH")

	// AH protects an upper-layer protocol named by its "nh" field; chain to it.
	r.RegisterKeyField("AH", "nh")
	r.RegisterNextLayer("AH", 6, "TCP")
	r.RegisterNextLayer("AH", 17, "UDP")
	r.RegisterNextLayer("AH", 4, "IP")    // IP-in-IP (tunnel mode)
	r.RegisterNextLayer("AH", 41, "IPv6") // IPv6-in-IP

	// GTP-U user plane over UDP port 2152; payload G-PDU is an inner IP packet.
	r.RegisterHeuristic("UDP", "dport", GTPUPort, "GTP")
	r.RegisterHeuristic("UDP", "sport", GTPUPort, "GTP")
	r.RegisterNextLayerFunc("GTP", gtpNextLayer)

	// HSRP over UDP port 1985 (Cisco).
	r.RegisterHeuristic("UDP", "dport", HSRPPort, "HSRP")
	r.RegisterHeuristic("UDP", "sport", HSRPPort, "HSRP")

	// MPLS next-layer resolution and PPPoE/PPP chaining.
	r.RegisterNextLayer("Ethernet", uint64(EtherTypeMPLSUnicast), "MPLS")
	r.RegisterNextLayer("Ethernet", uint64(EtherTypeMPLSMulticast), "MPLS")
	r.RegisterNextLayer("Ethernet", uint64(EtherTypePPPoESession), "PPPoE")
	// PPPoE always carries a PPP frame in the session stage.
	r.RegisterTunnelPayload("PPPoE", "PPP")
	// EAPOL over Ethernet; an EAP-Packet body is carried as the EAP layer.
	r.RegisterNextLayer("Ethernet", uint64(EtherTypeEAPOL), "EAPOL")
	r.RegisterTunnelPayload("EAPOL", "EAP")
	// PPP "proto" selects the encapsulated network protocol.
	r.RegisterKeyField("PPP", "proto")
	r.RegisterNextLayer("PPP", uint64(PPPProtoIPv4), "IP")
	r.RegisterNextLayer("PPP", uint64(PPPProtoIPv6), "IPv6")

	// Register key fields for IPv6 and extension headers.
	r.RegisterKeyField("IPv6", "nh")
	r.RegisterKeyField("IPv6 Hop-by-Hop", "nh")
	r.RegisterKeyField("IPv6 Routing", "nh")
	r.RegisterKeyField("IPv6 Fragment", "nh")
	r.RegisterNextLayerFunc("IPv6 Fragment", func(h *packet.Layer, _ []byte) string {
		v, _ := h.Get("frag")
		frag, _ := v.(uint16)
		if IPv6FragmentOffset(frag) != 0 || IPv6FragmentMore(frag) {
			return "Raw"
		}
		return ""
	})
	r.RegisterKeyField("IPv6 DestOpts", "nh")

	// ICMPv6 uses "type" for sub-type resolution (Echo, NDP, etc.).
	r.RegisterKeyField("ICMPv6", "type")

	// Register next-layer mappings: IPv6 nh → extension header or upper protocol.
	r.RegisterNextLayer("IPv6", 0, "IPv6 Hop-by-Hop")
	r.RegisterNextLayer("IPv6", 43, "IPv6 Routing")
	r.RegisterNextLayer("IPv6", 44, "IPv6 Fragment")
	r.RegisterNextLayer("IPv6", 60, "IPv6 DestOpts")
	r.RegisterNextLayer("IPv6", 58, "ICMPv6")
	r.RegisterNextLayer("IPv6", 6, "TCP")
	r.RegisterNextLayer("IPv6", 17, "UDP")

	// ICMPv6 type → sub-layer (Echo, NDP).
	r.RegisterNextLayer("ICMPv6", 128, "ICMPv6 Echo")
	r.RegisterNextLayer("ICMPv6", 129, "ICMPv6 Echo Reply")
	r.RegisterNextLayer("ICMPv6", 133, "NDP Router Solicitation")
	r.RegisterNextLayer("ICMPv6", 134, "NDP Router Advertisement")
	r.RegisterNextLayer("ICMPv6", 135, "NDP Neighbor Solicitation")
	r.RegisterNextLayer("ICMPv6", 136, "NDP Neighbor Advertisement")
	r.RegisterNextLayer("ICMPv6", 137, "NDP Redirect")

	// Extension headers can chain to each other or to upper protocols.
	r.RegisterNextLayer("IPv6 Hop-by-Hop", 44, "IPv6 Fragment")
	r.RegisterNextLayer("IPv6 Hop-by-Hop", 58, "ICMPv6")
	r.RegisterNextLayer("IPv6 Hop-by-Hop", 6, "TCP")
	r.RegisterNextLayer("IPv6 Hop-by-Hop", 17, "UDP")
	r.RegisterNextLayer("IPv6 Fragment", 58, "ICMPv6")
	r.RegisterNextLayer("IPv6 Fragment", 6, "TCP")
	r.RegisterNextLayer("IPv6 Fragment", 17, "UDP")
	r.RegisterNextLayer("IPv6 DestOpts", 58, "ICMPv6")
	r.RegisterNextLayer("IPv6 DestOpts", 6, "TCP")
	r.RegisterNextLayer("IPv6 DestOpts", 17, "UDP")

	// IPv6 and Dot1Q EtherType hints.
	r.RegisterHeuristic("Ethernet", "type", uint16(0x86DD), "IPv6")

	// ---- Dissector registrations for DissectByProto ----

	// Ethernet dissector: requires at least 14 bytes.
	r.RegisterDissector("Ethernet", func(data []byte) (string, int, error) {
		if len(data) < 14 {
			return "", 0, fmt.Errorf("layers: Ethernet needs at least 14 bytes, got %d", len(data))
		}
		return "Ethernet", 0, nil
	})

	// Register variable header size functions.
	// IP: IHL (lower nibble of verihl) * 4 bytes.
	r.RegisterHeaderSizeFunc("IP", func(layer *packet.Layer) int {
		verihl, _ := layer.Get("verihl")
		return int(verihl.(uint8)&0x0F) * 4
	})

	// TCP: dataofs (upper nibble) * 4 bytes.
	r.RegisterHeaderSizeFunc("TCP", func(layer *packet.Layer) int {
		dataofs, _ := layer.Get("dataofs")
		return int(dataofs.(uint8)>>4) * 4
	})

	// IPv6 extension headers: (Hdr Ext Len + 1) * 8 bytes.
	r.RegisterHeaderSizeFunc("IPv6 Hop-by-Hop", extHdrSizeFn)
	r.RegisterHeaderSizeFunc("IPv6 Routing", extHdrSizeFn)
	r.RegisterHeaderSizeFunc("IPv6 DestOpts", extHdrSizeFn)

	// AH: (len + 2) * 4 bytes total header (RFC 4302).
	r.RegisterHeaderSizeFunc("AH", ahHeaderSize)

	// MPLS: each label stack entry is 4 bytes. After the bottom-of-stack
	// entry, the inner protocol is inferred from the first nibble of the
	// payload (IPv4 → 0x4, IPv6 → 0x6).
	r.RegisterNextLayerFunc("MPLS", func(layer *packet.Layer, remaining []byte) string {
		lseVal, _ := layer.Get("lse")
		lse, _ := lseVal.(uint32)
		if !MPLSBottom(lse) {
			return "MPLS" // more label entries follow
		}
		if len(remaining) == 0 {
			return ""
		}
		switch remaining[0] >> 4 {
		case 4:
			return "IP"
		case 6:
			return "IPv6"
		}
		return ""
	})

	return nil
}
