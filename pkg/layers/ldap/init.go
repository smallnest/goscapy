package ldap

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("LDAP", NewLDAP)
	r.RegisterHeuristic("TCP", "dport", uint16(389), "LDAP")
	r.RegisterHeuristic("TCP", "sport", uint16(389), "LDAP")
	return nil
}
