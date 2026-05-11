package ai

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzExtractFirstJSONObject verifies the JSON-finding state machine never
// panics on arbitrary text and, when it returns a non-empty result, that
// result is itself well-balanced (depth 0 at end, no trailing braces).
//
// Run with:  go test -fuzz=FuzzExtractFirstJSONObject -fuzztime=10s ./pkg/ai
func FuzzExtractFirstJSONObject(f *testing.F) {
	seeds := []string{
		"",
		"{}",
		`{"a":1}`,
		"prefix {\"a\":1} suffix",
		"```json\n{\"a\":1}\n```",
		`{"k":"value with } brace"}`,
		`{"k":"escaped \"quote } here\""}`,
		`}}}}}`,
		`{{{{{`,
		`{"a":{"b":{"c":1}}}`,
		`text without any json`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		got := extractFirstJSONObject(in)
		if got == "" {
			return
		}
		// Invariant 1: must start with '{' and end with '}'.
		if !strings.HasPrefix(got, "{") || !strings.HasSuffix(got, "}") {
			t.Fatalf("non-balanced result: %q", got)
		}
		// Invariant 2: must be a substring of the input.
		if !strings.Contains(in, got) {
			t.Fatalf("result is not a substring of input")
		}
		// Invariant 3: braces inside should balance to depth 0 at the end
		// (allowing for braces inside string literals).
		depth := 0
		inStr := false
		esc := false
		for i := 0; i < len(got); i++ {
			ch := got[i]
			if inStr {
				if esc {
					esc = false
					continue
				}
				switch ch {
				case '\\':
					esc = true
				case '"':
					inStr = false
				}
				continue
			}
			switch ch {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				depth--
				if depth < 0 {
					t.Fatalf("brace depth went negative at %d in %q", i, got)
				}
			}
		}
		if depth != 0 {
			t.Fatalf("unbalanced braces (depth=%d) in %q", depth, got)
		}
	})
}

// FuzzParseVerdictFromText exercises the higher-level entry that callers
// actually use. It ensures that any input is either rejected with an error
// or produces a strictly typed AIVerdict that round-trips through encoding.
//
// Run with:  go test -fuzz=FuzzParseVerdictFromText -fuzztime=10s ./pkg/ai
func FuzzParseVerdictFromText(f *testing.F) {
	f.Add(`{"classic_nat_type":"FullCone","mapping_behavior":"EIM",` +
		`"filtering_behavior":"EIF","hairpinning":"Supported",` +
		`"confidence":0.5,"reasoning_summary":"x","anomalies":[]}`)
	f.Add(`garbage`)
	f.Add(`{}`)
	f.Add(`{"confidence":"not-a-number"}`)

	f.Fuzz(func(t *testing.T, in string) {
		v, err := parseVerdictFromText(in)
		if err != nil {
			return
		}
		// Successful parses must be re-serializable to JSON without error.
		if _, err := json.Marshal(v); err != nil {
			t.Fatalf("verdict not re-serializable: %v", err)
		}
	})
}
