// Package bt provides on-demand loading of the BT protocol module.
//
// Import this package to register the BT contrib module, then call
// contrib.Load("bt") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/bt"
//	contrib.Load("bt")
package bt

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layersbt "github.com/smallnest/goscapy/pkg/layers/bt"
)

func init() {
	contrib.Register("bt", layersbt.Register)
}
