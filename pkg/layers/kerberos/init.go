package kerberos

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("Kerberos", NewKerberos)
	r.RegisterHeuristic("TCP", "dport", uint16(88), "Kerberos")
	r.RegisterHeuristic("TCP", "sport", uint16(88), "Kerberos")
	r.RegisterHeuristic("UDP", "dport", uint16(88), "Kerberos")
	r.RegisterHeuristic("UDP", "sport", uint16(88), "Kerberos")
	return nil
}
