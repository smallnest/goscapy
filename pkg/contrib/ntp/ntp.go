// Package ntp provides on-demand loading of the NTP protocol module.
//
// Import this package to register the NTP contrib module, then call
// contrib.Load("ntp") to activate it:
//
//	import _ "github.com/smallnest/goscapy/pkg/contrib/ntp"
//	contrib.Load("ntp")
package ntp

import (
	"github.com/smallnest/goscapy/pkg/contrib"
	layersntp "github.com/smallnest/goscapy/pkg/layers/ntp"
)

func init() {
	contrib.Register("ntp", layersntp.Register)
}
