package snmp

import "github.com/smallnest/goscapy/pkg/packet"

// Register installs SNMP port heuristics into r. The SNMP package currently
// exposes BER message helpers rather than a packet layer factory.
func Register(r *packet.Registry) error {
	r.RegisterHeuristic("UDP", "dport", uint16(161), "SNMP")
	r.RegisterHeuristic("UDP", "sport", uint16(161), "SNMP")
	r.RegisterHeuristic("UDP", "dport", uint16(162), "SNMP")
	r.RegisterHeuristic("UDP", "sport", uint16(162), "SNMP")
	return nil
}
