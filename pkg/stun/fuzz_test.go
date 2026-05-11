package stun

import (
	"encoding/binary"
	"testing"
)

// FuzzParse ensures Parse never panics on arbitrary byte input. Seeded with:
//   - the empty buffer
//   - a minimum-valid header
//   - a known well-formed Binding Request
//   - a few mutated/malformed shapes (bad magic, oversize body, weird attrs)
//
// Run with:  go test -fuzz=FuzzParse -fuzztime=10s ./pkg/stun
func FuzzParse(f *testing.F) {
	// Seed: empty.
	f.Add([]byte{})

	// Seed: minimal valid header with no body.
	min := make([]byte, headerSize)
	binary.BigEndian.PutUint16(min[0:2], MsgBindingRequest)
	binary.BigEndian.PutUint32(min[4:8], MagicCookie)
	f.Add(min)

	// Seed: a real round-trip Binding Request with SOFTWARE+CHANGE-REQUEST.
	good := NewBuilder(MsgBindingRequest).
		AddSoftware("fuzz").
		AddChangeRequest(true, true).
		Build()
	f.Add(good)

	// Seed: bad magic cookie.
	badMagic := append([]byte(nil), good...)
	binary.BigEndian.PutUint32(badMagic[4:8], 0xdeadbeef)
	f.Add(badMagic)

	// Seed: header claims body=65535 but provides none.
	overflow := make([]byte, headerSize)
	binary.BigEndian.PutUint16(overflow[0:2], MsgBindingRequest)
	binary.BigEndian.PutUint16(overflow[2:4], 0xffff)
	binary.BigEndian.PutUint32(overflow[4:8], MagicCookie)
	f.Add(overflow)

	// Seed: non-multiple-of-4 attribute length to test padding handling.
	weird := make([]byte, headerSize+8)
	binary.BigEndian.PutUint16(weird[0:2], MsgBindingRequest)
	binary.BigEndian.PutUint16(weird[2:4], 8)
	binary.BigEndian.PutUint32(weird[4:8], MagicCookie)
	binary.BigEndian.PutUint16(weird[20:22], AttrSoftware)
	binary.BigEndian.PutUint16(weird[22:24], 1) // length 1, value 'X'
	weird[24] = 'X'
	// 3 bytes of padding follow (zeros) — already zero-initialized.
	f.Add(weird)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Goal: never panic. Errors are fine and expected for most inputs.
		m, err := Parse(data)
		if err != nil {
			return
		}
		// If parsing succeeded, the message must have a sane shape.
		if int(binary.BigEndian.Uint16(data[2:4]))+headerSize > len(data) {
			t.Fatalf("Parse accepted truncated message")
		}
		// Iterate attributes and decode any addresses to exercise
		// DecodeAddress / DecodeChangeRequest paths too.
		for _, a := range m.Attrs {
			switch a.Type {
			case AttrXorMappedAddress:
				_, _ = DecodeAddress(a.Value, true, m.TxID)
			case AttrMappedAddress, AttrSourceAddress, AttrChangedAddress,
				AttrResponseOrigin, AttrOtherAddress:
				_, _ = DecodeAddress(a.Value, false, m.TxID)
			case AttrChangeRequest:
				_, _, _ = DecodeChangeRequest(a.Value)
			}
		}
	})
}

// FuzzDecodeAddress fuzzes the (XOR-)MAPPED-ADDRESS decoder directly.
//
// Run with:  go test -fuzz=FuzzDecodeAddress -fuzztime=10s ./pkg/stun
func FuzzDecodeAddress(f *testing.F) {
	// Seed: empty / too-short / minimal v4 / minimal v6 / unknown family.
	f.Add([]byte{}, false)
	f.Add([]byte{0, 0x01, 0, 0}, false)
	f.Add([]byte{0, 0x01, 0, 0x50, 192, 0, 2, 1}, false)
	f.Add([]byte{0, 0x02, 0, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, false)
	f.Add([]byte{0, 0xff, 0, 0x50, 0, 0, 0, 0}, true)

	f.Fuzz(func(t *testing.T, data []byte, xor bool) {
		var tx TxID
		_, _ = DecodeAddress(data, xor, tx) // must not panic
	})
}
