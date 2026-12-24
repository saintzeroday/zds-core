package main

// dynamicPortFloor is the start of the IANA dynamic/ephemeral port range
// (49152–65535). Ports at or above this are transient client sockets and RPC
// dynamic endpoints — not durable services. Reporting them as "open ports"
// produces rotating noise: UDP has no listening state, so netstat lists every
// ephemeral socket, and each collection cycle sees different high ports, creating
// a brand-new finding every time. The port collectors skip this range so only
// real, stable services are reported.
const dynamicPortFloor = 49152

// isDynamicPort reports whether a port is in the dynamic/ephemeral range and
// should be excluded from open-port findings.
func isDynamicPort(port int) bool { return port >= dynamicPortFloor }
