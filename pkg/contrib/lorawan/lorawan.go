// Package lorawan provides on-demand loading of the LoRaWAN protocol module.
//
// Import this package to register the LoRaWAN contrib module, then call
// contrib.Load("lorawan") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/lorawan"
//	contrib.Load("lorawan")
package lorawan

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layerslorawan "github.com/smallnest/goscapy/pkg/layers/lorawan"
)

func init() {
	contrib.Register("lorawan", layerslorawan.Register)
}
