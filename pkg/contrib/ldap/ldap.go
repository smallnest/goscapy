// Package ldap provides on-demand loading of the LDAP protocol module.
//
// Import this package to register the LDAP contrib module, then call
// contrib.Load("ldap") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/ldap"
//	contrib.Load("ldap")
package ldap

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layersldap "github.com/smallnest/goscapy/pkg/layers/ldap"
)

func init() {
	contrib.Register("ldap", layersldap.Register)
}
