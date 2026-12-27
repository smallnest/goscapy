// Package lldp provides on-demand loading of the LLDP protocol module.
//
// Import this package to register the LLDP contrib module, then call
// contrib.Load("lldp") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/lldp"
//	contrib.Load("lldp")
package lldp

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layerslldp "github.com/smallnest/goscapy/pkg/layers/lldp"
)

func init() {
	contrib.Register("lldp", layerslldp.Register)
}
