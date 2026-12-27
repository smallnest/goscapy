// Package zigbee provides on-demand loading of the Zigbee protocol module.
//
// Import this package to register the Zigbee contrib module, then call
// contrib.Load("zigbee") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/zigbee"
//	contrib.Load("zigbee")
package zigbee

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layerszigbee "github.com/smallnest/goscapy/pkg/layers/zigbee"
)

func init() {
	contrib.Register("zigbee", layerszigbee.Register)
}
