//go:build smoke

package stun

import "testing"

func TestSmoke_BuildAndParseEmptyBindingRequest(t *testing.T) {
	raw := NewBuilder(MsgBindingRequest).Build()
	m, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if m.Type != MsgBindingRequest {
		t.Fatalf("type=%v", m.Type)
	}
}
