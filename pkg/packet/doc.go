// Package packet provides the layered packet model used throughout goscapy.
//
// A [Packet] is an ordered stack of [Layer] values from outermost to innermost.
// [NewFrom] joins layers, [Packet.Sync] applies registered bindings between
// adjacent layers, [Packet.Build] serializes to wire bytes, and
// [Packet.Validate] checks required conditional fields and MAC/IP address
// encoding.
//
// [DissectByProto] and [Dissect] parse wire bytes into layers. Each layer
// stores named fields; use [Layer.Get] and [Layer.Set] for dynamic access, or
// iterate [Layer.Fields] for definitions. Use [Packet.GetLayer] for the first
// matching protocol and [Packet.GetNthLayer] for an inner header.
//
// Builders and common protocol constructors are available from the module root
// package and pkg/goscapy. Protocol definitions live in pkg/layers.
package packet
