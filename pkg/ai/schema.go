// Package ai provides an OpenAI-compatible client that asks an LLM to
// classify a NAT probe report. The model's response is constrained to a
// strict JSON Schema so the output can be parsed deterministically into
// result.AIVerdict.
//
// Two endpoint flavors are supported and chosen via the Mode field:
//   - "chat"      -> POST {base_url}/chat/completions
//   - "responses" -> POST {base_url}/responses
//
// When the upstream supports `response_format: json_schema` (strict),
// that mode is used. Otherwise the client falls back to a system-prompt
// instruction that requires JSON-only output, then parses the first
// JSON object found in the assistant message.
package ai

import (
	"encoding/json"
)

// VerdictJSONSchema is the strict JSON Schema (Draft 2020-12 subset that
// OpenAI's structured outputs accept) describing result.AIVerdict.
//
// Centralizing this makes it easy to keep the schema in sync with the Go
// type and to reuse it across both endpoints.
var VerdictJSONSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"required": []string{
		"classic_nat_type",
		"mapping_behavior",
		"filtering_behavior",
		"hairpinning",
		"confidence",
		"reasoning_summary",
		"anomalies",
	},
	"properties": map[string]any{
		"classic_nat_type": map[string]any{
			"type": "string",
			"enum": []string{
				"OpenInternet", "UDPBlocked",
				"FullCone", "RestrictedCone", "PortRestrictedCone",
				"Symmetric", "Unknown",
			},
		},
		"mapping_behavior": map[string]any{
			"type": "string",
			"enum": []string{"EIM", "ADM", "APDM", "Unknown"},
		},
		"filtering_behavior": map[string]any{
			"type": "string",
			"enum": []string{"EIF", "ADF", "APDF", "Unknown"},
		},
		"hairpinning": map[string]any{
			"type": "string",
			"enum": []string{"Supported", "NotSupported", "Unknown"},
		},
		"confidence": map[string]any{
			"type":    "number",
			"minimum": 0.0,
			"maximum": 1.0,
		},
		"reasoning_summary": map[string]any{
			"type":      "string",
			"maxLength": 500,
		},
		"anomalies": map[string]any{
			"type":  "array",
			"items": map[string]any{"type": "string"},
		},
	},
}

// SchemaJSON returns the JSON-encoded schema (handy for embedding into
// fallback prompts).
func SchemaJSON() string {
	b, _ := json.Marshal(VerdictJSONSchema)
	return string(b)
}

// SystemPrompt is the fixed instruction sent to the model.
const SystemPrompt = `You are a network engineering assistant specialized in NAT
behavior diagnosis under RFC 3489 and RFC 4787 / RFC 5780.

You will receive a JSON report describing a UDP STUN probe: per-packet
events (send/recv/timeout), STUN attributes observed (MAPPED-ADDRESS,
XOR-MAPPED-ADDRESS, OTHER-ADDRESS, RESPONSE-ORIGIN, CHANGE-REQUEST), and
the tool's preliminary classification.

Your task is to independently re-classify the NAT and produce a strict
JSON object that matches the provided schema EXACTLY. Do not include any
prose, explanations or code fences outside the JSON object. Use the
"reasoning_summary" field for a concise explanation (<= 500 chars).
Mark a field "Unknown" when the evidence is insufficient.`
