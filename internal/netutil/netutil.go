// Package netutil contains small low-level network helpers used by the
// probe: address formatting, source-port socket creation, default-interface
// discovery.
package netutil

import (
	"errors"
	"fmt"
	"net"
)

// FormatAddr renders a net.Addr (UDPAddr/TCPAddr) as "ip:port", or returns
// the empty string if addr is nil. IPv6 addresses are bracketed.
func FormatAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return JoinHostPort(a.IP.String(), a.Port)
	case *net.TCPAddr:
		return JoinHostPort(a.IP.String(), a.Port)
	default:
		return addr.String()
	}
}

// JoinHostPort joins host and port; brackets IPv6 hosts.
func JoinHostPort(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// ListenUDP opens a UDP socket bound to the given local port (0 = ephemeral).
// Returns the *net.UDPConn together with its actual local address.
func ListenUDP(localPort int) (*net.UDPConn, *net.UDPAddr, error) {
	laddr := &net.UDPAddr{IP: net.IPv4zero, Port: localPort}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen udp4 :%d: %w", localPort, err)
	}
	actual, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		return nil, nil, errors.New("local addr is not *net.UDPAddr")
	}
	return conn, actual, nil
}

// PrimaryOutboundIP returns the IP used to reach the public internet, by
// asking the kernel via a connected UDP socket. Returns "" on failure.
func PrimaryOutboundIP() string {
	c, err := net.Dial("udp4", "1.1.1.1:80")
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

// PrimaryInterfaceName returns the interface name carrying the primary
// outbound IP, or "" if it cannot be determined.
func PrimaryInterfaceName() string {
	ip := PrimaryOutboundIP()
	if ip == "" {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.String() == ip {
				return iface.Name
			}
		}
	}
	return ""
}
