// Package netflow provides on-demand loading of the Netflow protocol module.
//
// Import this package to register the Netflow contrib module, then call
// contrib.Load("netflow") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/netflow"
//	contrib.Load("netflow")
package netflow

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layersnetflow "github.com/smallnest/goscapy/pkg/layers/netflow"
)

func init() {
	contrib.Register("netflow", layersnetflow.Register)
}
