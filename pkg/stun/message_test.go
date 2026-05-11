package stun

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// TestBuildHeaderShape asserts the wire-format invariants of NewBuilder.
func TestBuildHeaderShape(t *testing.T) {
	b := NewBuilder(MsgBindingRequest).AddSoftware("unit-test")
	raw := b.Build()
	if len(raw) < headerSize {
		t.Fatalf("message smaller than header: %d", len(raw))
	}
	if got := binary.BigEndian.Uint16(raw[0:2]); got != MsgBindingRequest {
		t.Errorf("type=0x%04x want 0x%04x", got, MsgBindingRequest)
	}
	if got := binary.BigEndian.Uint32(raw[4:8]); got != MagicCookie {
		t.Errorf("magic cookie mismatch: 0x%08x", got)
	}
	tx := b.TxID()
	if !bytes.Equal(raw[8:20], tx[:]) {
		t.Errorf("txid not copied into header")
	}
	bodyLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if bodyLen != len(raw)-headerSize {
		t.Errorf("body length field=%d actual=%d", bodyLen, len(raw)-headerSize)
	}
}

// TestRoundTripBindingRequest verifies Build->Parse preserves attributes.
func TestRoundTripBindingRequest(t *testing.T) {
	b := NewBuilder(MsgBindingRequest).
		AddSoftware("rt-test").
		AddChangeRequest(true, true)
	raw := b.Build()

	m, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if m.Type != MsgBindingRequest {
		t.Errorf("Parse type=0x%04x", m.Type)
	}
	if m.TxID != b.TxID() {
		t.Errorf("Parse txid mismatch")
	}
	v, ok := m.Get(AttrSoftware)
	if !ok || string(v) != "rt-test" {
		t.Errorf("software=%q ok=%v", v, ok)
	}
	cr, ok := m.Get(AttrChangeRequest)
	if !ok {
		t.Fatalf("CHANGE-REQUEST missing")
	}
	cip, cport, err := DecodeChangeRequest(cr)
	if err != nil || !cip || !cport {
		t.Errorf("DecodeChangeRequest=%v %v err=%v", cip, cport, err)
	}
}

func TestParseRejectsShortAndBadCookie(t *testing.T) {
	if _, err := Parse([]byte{0x00, 0x01}); err == nil {
		t.Errorf("expected short-message error")
	}

	bad := make([]byte, headerSize)
	binary.BigEndian.PutUint16(bad[0:2], MsgBindingRequest)
	binary.BigEndian.PutUint32(bad[4:8], MagicCookie+1)
	if _, err := Parse(bad); err == nil || !strings.Contains(err.Error(), "magic") {
		t.Errorf("expected magic-cookie error, got %v", err)
	}
}

func TestParseRejectsTruncatedAttribute(t *testing.T) {
	// Header says body=8 bytes but we provide only 4 of them.
	buf := make([]byte, headerSize+4)
	binary.BigEndian.PutUint16(buf[0:2], MsgBindingRequest)
	binary.BigEndian.PutUint16(buf[2:4], 8) // body length
	binary.BigEndian.PutUint32(buf[4:8], MagicCookie)
	if _, err := Parse(buf); err == nil {
		t.Errorf("expected truncated-message error")
	}
}

func TestXorMappedAddressDecode(t *testing.T) {
	// Encode a known address using the same XOR rules and ensure round-trip.
	want := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 54321}

	// Build XOR-MAPPED-ADDRESS attribute manually.
	attr := make([]byte, 8)
	attr[1] = 0x01 // IPv4 family
	port := uint16(want.Port) ^ uint16(MagicCookie>>16)
	binary.BigEndian.PutUint16(attr[2:4], port)

	ip4 := want.IP.To4()
	cb := []byte{
		byte((MagicCookie >> 24) & 0xff),
		byte((MagicCookie >> 16) & 0xff),
		byte((MagicCookie >> 8) & 0xff),
		byte(MagicCookie & 0xff),
	}
	for i := 0; i < 4; i++ {
		attr[4+i] = ip4[i] ^ cb[i]
	}

	var txid TxID
	got, err := DecodeAddress(attr, true, txid)
	if err != nil {
		t.Fatalf("DecodeAddress: %v", err)
	}
	if !got.IP.Equal(want.IP) || got.Port != want.Port {
		t.Errorf("decoded=%v want=%v", got, want)
	}
}

func TestPlainMappedAddressDecode(t *testing.T) {
	want := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 1234}
	attr := make([]byte, 8)
	attr[1] = 0x01
	binary.BigEndian.PutUint16(attr[2:4], uint16(want.Port))
	copy(attr[4:8], want.IP.To4())
	var txid TxID
	got, err := DecodeAddress(attr, false, txid)
	if err != nil {
		t.Fatalf("DecodeAddress: %v", err)
	}
	if !got.IP.Equal(want.IP) || got.Port != want.Port {
		t.Errorf("decoded=%v want=%v", got, want)
	}
}

func TestDecodeAddressRejectsIPv6(t *testing.T) {
	val := make([]byte, 20)
	val[1] = 0x02 // IPv6 family
	if _, err := DecodeAddress(val, false, TxID{}); err == nil {
		t.Errorf("expected IPv6 rejection")
	}
}

func TestNewTxIDIsRandomAndStringIsHex(t *testing.T) {
	a, b := NewTxID(), NewTxID()
	if a == b {
		t.Errorf("two TxIDs collided: %v", a)
	}
	s := a.String()
	if len(s) != txIDSize*2 {
		t.Errorf("hex length=%d want %d", len(s), txIDSize*2)
	}
	for _, c := range s {
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			t.Errorf("non-hex char %q in %s", c, s)
		}
	}
}

func TestMsgTypeName(t *testing.T) {
	cases := map[uint16]string{
		MsgBindingRequest:     "BindingRequest",
		MsgBindingSuccessResp: "BindingSuccess",
		MsgBindingErrorResp:   "BindingError",
		0xabcd:                "Unknown(0xabcd)",
	}
	for k, want := range cases {
		if got := MsgTypeName(k); got != want {
			t.Errorf("MsgTypeName(0x%04x)=%q want %q", k, got, want)
		}
	}
}

func TestChangeRequestFlagsEncoding(t *testing.T) {
	cases := []struct {
		ip, port bool
	}{
		{false, false}, {true, false}, {false, true}, {true, true},
	}
	for _, tc := range cases {
		b := NewBuilder(MsgBindingRequest).AddChangeRequest(tc.ip, tc.port)
		raw := b.Build()
		m, _ := Parse(raw)
		v, _ := m.Get(AttrChangeRequest)
		gip, gport, _ := DecodeChangeRequest(v)
		if gip != tc.ip || gport != tc.port {
			t.Errorf("ChangeRequest(ip=%v,port=%v) round-trip got (ip=%v,port=%v)",
				tc.ip, tc.port, gip, gport)
		}
	}
}
