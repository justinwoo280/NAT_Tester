//go:build smoke

package ai

import "testing"

func TestSmoke_SchemaIsNonEmpty(t *testing.T) {
	if SchemaJSON() == "" {
		t.Errorf("SchemaJSON returned empty string")
	}
}

func TestSmoke_NewWithMissingFields(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Errorf("expected validation error from empty Config")
	}
}
