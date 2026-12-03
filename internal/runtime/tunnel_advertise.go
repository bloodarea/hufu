// The tunnel listener address and the address a client should dial are not
// always the same string: a deployment may bind a wildcard port while clients
// must reach a concrete host. Only the advertised value enters the access code.
package runtime

import (
	"net"
	"os"
	"strings"
)

// advertisedTunnelAddr returns the host:port the access code should carry.
// HUFU_TUNNEL_ADVERTISE_ADDR wins when it parses as a concrete address; a
// wildcard bind otherwise falls back to the loopback address, which is correct
// only for a client on the same machine and is at least never misleading.
func (r *Runtime) advertisedTunnelAddr() string {
	if value := strings.TrimSpace(os.Getenv("HUFU_TUNNEL_ADVERTISE_ADDR")); value != "" {
		if _, err := parseAdvertisedAddr(value); err == nil {
			return value
		}
	}
	return concreteTunnelAddr(r.tunnelAddr)
}

func concreteTunnelAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	switch strings.ToLower(host) {
	case "", "0.0.0.0", "::", "[::]", "*":
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listen
}

// parseAdvertisedAddr rejects a scheme or path so the value can only be a
// host:port the connect code is willing to encode.
func parseAdvertisedAddr(value string) (net.Addr, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return nil, err
	}
	if host == "" || port == "" {
		return nil, net.InvalidAddrError("runtime: advertised address needs host and port")
	}
	if strings.ContainsAny(host, "/?#@") || strings.Contains(host, "://") {
		return nil, net.InvalidAddrError("runtime: advertised address must be host:port")
	}
	return net.ResolveTCPAddr("tcp", value)
}
