package ai

import (
	"strings"
	"testing"
)

func TestExtractFirstJSONObjectPlain(t *testing.T) {
	s := `{"a":1,"b":"x"}`
	if got := extractFirstJSONObject(s); got != s {
		t.Errorf("got %q want %q", got, s)
	}
}

func TestExtractFirstJSONObjectInsideFence(t *testing.T) {
	s := "Sure, here it is:\n```json\n{\"a\":1}\n```\n"
	got := extractFirstJSONObject(s)
	if got != `{"a":1}` {
		t.Errorf("got %q", got)
	}
}

func TestExtractFirstJSONObjectIgnoresBracesInStrings(t *testing.T) {
	s := `prefix {"msg":"close brace } here", "n":2} suffix`
	got := extractFirstJSONObject(s)
	if got != `{"msg":"close brace } here", "n":2}` {
		t.Errorf("got %q", got)
	}
}

func TestExtractFirstJSONObjectHandlesEscapedQuotes(t *testing.T) {
	s := `{"k":"a \"b\" } c"}`
	if got := extractFirstJSONObject(s); got != s {
		t.Errorf("got %q want %q", got, s)
	}
}

func TestExtractFirstJSONObjectEmptyOnNoBraces(t *testing.T) {
	if got := extractFirstJSONObject("no json here"); got != "" {
		t.Errorf("got %q want empty", got)
	}
}

func TestParseVerdictFromTextOK(t *testing.T) {
	body := `Here is JSON: {
		"classic_nat_type":"FullCone","mapping_behavior":"EIM",
		"filtering_behavior":"EIF","hairpinning":"Supported",
		"confidence":0.9,"reasoning_summary":"ok","anomalies":[]
	}`
	v, err := parseVerdictFromText(body)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if v.ClassicNATType != "FullCone" || v.MappingBehavior != "EIM" {
		t.Errorf("decoded wrong: %+v", v)
	}
	if v.Confidence < 0.89 || v.Confidence > 0.91 {
		t.Errorf("confidence=%v", v.Confidence)
	}
}

func TestParseVerdictFromTextNoJSON(t *testing.T) {
	if _, err := parseVerdictFromText("nothing here"); err == nil {
		t.Errorf("expected error")
	}
}

func TestSchemaJSONContainsRequiredKeys(t *testing.T) {
	s := SchemaJSON()
	for _, k := range []string{
		"classic_nat_type", "mapping_behavior", "filtering_behavior",
		"hairpinning", "confidence", "reasoning_summary", "anomalies",
	} {
		if !strings.Contains(s, k) {
			t.Errorf("schema missing %q: %s", k, s)
		}
	}
}
