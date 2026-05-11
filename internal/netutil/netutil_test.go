package netutil

import (
	"net"
	"strings"
	"testing"
)

func TestFormatAddrNil(t *testing.T) {
	if got := FormatAddr(nil); got != "" {
		t.Errorf("FormatAddr(nil)=%q want empty", got)
	}
}

func TestFormatAddrIPv4UDP(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 9999}
	if got := FormatAddr(a); got != "192.0.2.7:9999" {
		t.Errorf("FormatAddr=%q", got)
	}
}

func TestFormatAddrIPv6Bracketed(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}
	got := FormatAddr(a)
	if !strings.HasPrefix(got, "[") || !strings.HasSuffix(got, "]:53") {
		t.Errorf("IPv6 not bracketed: %q", got)
	}
}

func TestListenUDPEphemeral(t *testing.T) {
	conn, addr, err := ListenUDP(0)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()
	if addr.Port == 0 {
		t.Errorf("expected ephemeral port to be assigned")
	}
}

func TestPrimaryOutboundIPProducesString(t *testing.T) {
	// May return "" in restricted environments; just assert no panic and
	// that a non-empty result is parseable.
	got := PrimaryOutboundIP()
	if got != "" && net.ParseIP(got) == nil {
		t.Errorf("PrimaryOutboundIP returned unparsable %q", got)
	}
}
