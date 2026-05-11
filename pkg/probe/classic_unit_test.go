package probe

import (
	"net"
	"testing"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

func TestSameAddr(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 10}
	b := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 10}
	c := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 11}
	d := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 5), Port: 10}

	if !sameAddr(a, b) {
		t.Errorf("a==b should be equal")
	}
	if sameAddr(a, c) {
		t.Errorf("port mismatch should not be equal")
	}
	if sameAddr(a, d) {
		t.Errorf("ip mismatch should not be equal")
	}
	if sameAddr(nil, a) || sameAddr(a, nil) {
		t.Errorf("nil-vs-nonnil should be unequal")
	}
	if !sameAddr(nil, nil) {
		t.Errorf("nil==nil should be equal")
	}
}

func TestClassifyMappingMatrix(t *testing.T) {
	mk := func(ip string, port int) *net.UDPAddr {
		return &net.UDPAddr{IP: net.ParseIP(ip).To4(), Port: port}
	}
	A := mk("100.64.0.1", 40001)
	B := mk("100.64.0.2", 40002)
	C := mk("100.64.0.3", 40003)

	// Test matrix follows the M1/M2/M3 semantics documented on
	// classifyMapping: M1 vs M2 differ in dst IP only; M3 differs from M2 in
	// dst port (with the same dst IP as M2).
	cases := []struct {
		name       string
		m1, m2, m3 *net.UDPAddr
		want       result.MappingBehavior
	}{
		// EIM: destination has no influence on mapping.
		{"all-equal-EIM", A, A, A, result.MappingEIM},
		// ADM: mapping changes when dst IP changes (M1 != M2) but is
		// stable across dst port changes (M2 == M3).
		{"m1!=m2,m2==m3-ADM", A, B, B, result.MappingADM},
		// APDM: mapping changes even when only dst port changes
		// (M1 == M2 but M2 != M3).
		{"m1==m2,m2!=m3-APDM", A, A, C, result.MappingAPDM},
		// APDM: mapping changes for both IP and port.
		{"all-different-APDM", A, B, C, result.MappingAPDM},
		// Two-data-point fallbacks.
		{"two-points-equal-EIM", A, A, nil, result.MappingEIM},
		{"two-points-differ-ADM-fallback", A, B, nil, result.MappingADM},
		// Insufficient data.
		{"missing-m1-Unknown", nil, B, C, result.MappingUnknown},
		{"missing-m2-Unknown", A, nil, C, result.MappingUnknown},
		{"all-nil-Unknown", nil, nil, nil, result.MappingUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyMapping(tc.m1, tc.m2, tc.m3); got != tc.want {
				t.Errorf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestAppendEventIDs(t *testing.T) {
	ev := []result.Event{{ID: "x"}, {ID: "y"}}
	out := appendEventIDs([]string{"prev"}, ev)
	if len(out) != 3 || out[0] != "prev" || out[1] != "x" || out[2] != "y" {
		t.Errorf("out=%v", out)
	}
}

func TestPortStrategy(t *testing.T) {
	if portStrategy(0) != "ephemeral" {
		t.Errorf("0 -> %q", portStrategy(0))
	}
	if portStrategy(12345) != "fixed" {
		t.Errorf("12345 -> %q", portStrategy(12345))
	}
}
