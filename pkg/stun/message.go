// Package stun is a minimal, self-contained STUN (RFC 5389 / 5780)
// implementation tailored to the needs of NAT_Tester. It only supports the
// message types and attributes required for NAT behavior probing:
//
//   - Binding Request / Binding Success Response / Binding Error Response
//   - MAPPED-ADDRESS, XOR-MAPPED-ADDRESS
//   - SOURCE-ADDRESS, CHANGED-ADDRESS                  (RFC 3489 legacy)
//   - RESPONSE-ORIGIN, OTHER-ADDRESS                   (RFC 5780)
//   - CHANGE-REQUEST                                   (RFC 5780 / 3489)
//   - SOFTWARE, FINGERPRINT
//
// IPv4 only. The implementation is deliberately small and free of any
// external dependencies so that it is friendly to gomobile bind.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// MagicCookie is the RFC 5389 magic cookie value.
const MagicCookie uint32 = 0x2112A442

// Message types we use.
const (
	MsgBindingRequest        uint16 = 0x0001
	MsgBindingSuccessResp    uint16 = 0x0101
	MsgBindingErrorResp      uint16 = 0x0111
)

// Attribute types.
const (
	AttrMappedAddress    uint16 = 0x0001
	AttrSourceAddress    uint16 = 0x0004 // RFC 3489
	AttrChangedAddress   uint16 = 0x0005 // RFC 3489
	AttrChangeRequest    uint16 = 0x0003
	AttrXorMappedAddress uint16 = 0x0020
	AttrSoftware         uint16 = 0x8022
	AttrFingerprint      uint16 = 0x8028
	AttrResponseOrigin   uint16 = 0x802b // RFC 5780
	AttrOtherAddress     uint16 = 0x802c // RFC 5780
)

// Address families inside (XOR-)MAPPED-ADDRESS.
const (
	familyIPv4 uint8 = 0x01
	familyIPv6 uint8 = 0x02
)

// CHANGE-REQUEST flags.
const (
	changeIPFlag   uint32 = 0x4
	changePortFlag uint32 = 0x2
)

// Header sizes.
const (
	headerSize    = 20
	txIDSize      = 12
	attrHeaderLen = 4
)

// TxID is a 96-bit STUN transaction ID.
type TxID [txIDSize]byte

// String returns the lowercase hex form (24 chars).
func (t TxID) String() string {
	const hex = "0123456789abcdef"
	out := make([]byte, txIDSize*2)
	for i, b := range t {
		out[i*2] = hex[b>>4]
		out[i*2+1] = hex[b&0x0f]
	}
	return string(out)
}

// NewTxID returns a cryptographically random transaction ID.
func NewTxID() TxID {
	var t TxID
	_, _ = rand.Read(t[:])
	return t
}

// Attribute is a parsed STUN attribute.
type Attribute struct {
	Type  uint16
	Value []byte
}

// Message is a parsed STUN message.
type Message struct {
	Type   uint16
	TxID   TxID
	Attrs  []Attribute
	Raw    []byte
}

// Get returns the first attribute of the given type and true, or false.
func (m *Message) Get(t uint16) ([]byte, bool) {
	for _, a := range m.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// Builder builds a STUN message.
type Builder struct {
	typ   uint16
	txid  TxID
	attrs []Attribute
}

// NewBuilder constructs a builder with a fresh TxID.
func NewBuilder(typ uint16) *Builder {
	return &Builder{typ: typ, txid: NewTxID()}
}

// TxID returns the in-progress message's transaction ID.
func (b *Builder) TxID() TxID { return b.txid }

// AddChangeRequest adds a CHANGE-REQUEST attribute.
func (b *Builder) AddChangeRequest(changeIP, changePort bool) *Builder {
	v := make([]byte, 4)
	var flags uint32
	if changeIP {
		flags |= changeIPFlag
	}
	if changePort {
		flags |= changePortFlag
	}
	binary.BigEndian.PutUint32(v, flags)
	b.attrs = append(b.attrs, Attribute{Type: AttrChangeRequest, Value: v})
	return b
}

// AddSoftware adds a SOFTWARE attribute.
func (b *Builder) AddSoftware(s string) *Builder {
	b.attrs = append(b.attrs, Attribute{Type: AttrSoftware, Value: []byte(s)})
	return b
}

// Build serializes the message. FINGERPRINT is intentionally omitted
// (optional per RFC 5389) to keep parity with broadest-compat STUN servers.
func (b *Builder) Build() []byte {
	body := make([]byte, 0, 32)
	for _, a := range b.attrs {
		body = appendAttr(body, a.Type, a.Value)
	}
	out := make([]byte, headerSize+len(body))
	binary.BigEndian.PutUint16(out[0:2], b.typ)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(out[4:8], MagicCookie)
	copy(out[8:20], b.txid[:])
	copy(out[20:], body)
	return out
}

func appendAttr(dst []byte, typ uint16, val []byte) []byte {
	hdr := make([]byte, attrHeaderLen)
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	dst = append(dst, hdr...)
	dst = append(dst, val...)
	// Pad to 4-byte boundary.
	if pad := (4 - len(val)%4) % 4; pad > 0 {
		dst = append(dst, make([]byte, pad)...)
	}
	return dst
}

// Parse parses a raw STUN message buffer.
func Parse(buf []byte) (*Message, error) {
	if len(buf) < headerSize {
		return nil, fmt.Errorf("stun: short message: %d bytes", len(buf))
	}
	typ := binary.BigEndian.Uint16(buf[0:2])
	length := binary.BigEndian.Uint16(buf[2:4])
	cookie := binary.BigEndian.Uint32(buf[4:8])
	if cookie != MagicCookie {
		return nil, errors.New("stun: bad magic cookie")
	}
	if int(length)+headerSize > len(buf) {
		return nil, fmt.Errorf("stun: truncated message (need %d, have %d)",
			int(length)+headerSize, len(buf))
	}
	var txid TxID
	copy(txid[:], buf[8:20])

	m := &Message{Type: typ, TxID: txid, Raw: buf[:headerSize+int(length)]}
	body := buf[headerSize : headerSize+int(length)]
	for len(body) >= attrHeaderLen {
		at := binary.BigEndian.Uint16(body[0:2])
		al := int(binary.BigEndian.Uint16(body[2:4]))
		if attrHeaderLen+al > len(body) {
			return nil, errors.New("stun: attribute length overflow")
		}
		val := body[attrHeaderLen : attrHeaderLen+al]
		m.Attrs = append(m.Attrs, Attribute{Type: at, Value: val})
		// Advance past padded length. RFC 5389 §15 requires every attribute
		// be padded to a 4-byte boundary, but the padding bytes need not be
		// present in the wire-format length field. If the padding would run
		// past the end of the body, accept the message as terminated rather
		// than panicking on slice out-of-range.
		pad := (4 - al%4) % 4
		advance := attrHeaderLen + al + pad
		if advance > len(body) {
			break
		}
		body = body[advance:]
	}
	return m, nil
}

// DecodeAddress parses a (XOR-)MAPPED-ADDRESS-style attribute. If xor is
// true, the value is decoded against the magic cookie/transaction ID.
//
// Returns the IPv4 address as *net.UDPAddr (port + IP). IPv6 returns an
// error since this tool is IPv4-only by design.
func DecodeAddress(val []byte, xor bool, txid TxID) (*net.UDPAddr, error) {
	if len(val) < 4 {
		return nil, errors.New("stun: addr attr too short")
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	switch family {
	case familyIPv4:
		if len(val) < 8 {
			return nil, errors.New("stun: IPv4 addr too short")
		}
		ip := make(net.IP, 4)
		copy(ip, val[4:8])
		if xor {
			port ^= uint16(MagicCookie >> 16)
			var cookieBytes [4]byte
			cookieBytes[0] = byte((MagicCookie >> 24) & 0xff)
			cookieBytes[1] = byte((MagicCookie >> 16) & 0xff)
			cookieBytes[2] = byte((MagicCookie >> 8) & 0xff)
			cookieBytes[3] = byte(MagicCookie & 0xff)
			for i := 0; i < 4; i++ {
				ip[i] ^= cookieBytes[i]
			}
			_ = txid // not needed for IPv4 portion of address
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}, nil
	case familyIPv6:
		return nil, errors.New("stun: IPv6 not supported")
	default:
		return nil, fmt.Errorf("stun: unknown address family 0x%02x", family)
	}
}

// DecodeChangeRequest decodes the 4-byte CHANGE-REQUEST attribute.
func DecodeChangeRequest(val []byte) (changeIP, changePort bool, err error) {
	if len(val) < 4 {
		return false, false, errors.New("stun: CHANGE-REQUEST too short")
	}
	flags := binary.BigEndian.Uint32(val)
	return flags&changeIPFlag != 0, flags&changePortFlag != 0, nil
}

// MsgTypeName returns a friendly name for a STUN message type.
func MsgTypeName(t uint16) string {
	switch t {
	case MsgBindingRequest:
		return "BindingRequest"
	case MsgBindingSuccessResp:
		return "BindingSuccess"
	case MsgBindingErrorResp:
		return "BindingError"
	default:
		return fmt.Sprintf("Unknown(0x%04x)", t)
	}
}
