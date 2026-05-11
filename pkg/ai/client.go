package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// Mode selects the upstream endpoint flavor.
type Mode string

const (
	ModeChat      Mode = "chat"
	ModeResponses Mode = "responses"
)

// Config configures a Client.
type Config struct {
	BaseURL      string        // e.g. https://api.openai.com/v1 (no trailing slash)
	APIKey       string        // bearer token
	Model        string        // e.g. gpt-4o-mini
	Mode         Mode          // chat | responses
	Timeout      time.Duration // HTTP timeout
	StrictSchema bool          // try response_format=json_schema strict
	HTTPClient   *http.Client  // optional override
}

// Client talks to an OpenAI-compatible API.
type Client struct {
	cfg  Config
	http *http.Client
}

// New creates a Client. Defaults: Mode=chat, Timeout=30s.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("ai: BaseURL is required")
	}
	if cfg.APIKey == "" {
		return nil, errors.New("ai: APIKey is required")
	}
	if cfg.Model == "" {
		return nil, errors.New("ai: Model is required")
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeChat
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: cfg.Timeout}
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &Client{cfg: cfg, http: hc}, nil
}

// Analyze submits the probe report to the model and parses the verdict.
//
// The report is JSON-encoded and embedded in the user message verbatim.
// Very long event lists are kept intact - it's the caller's job to trim
// if the model has a hard token limit.
func (c *Client) Analyze(ctx context.Context, report *result.Report) (*result.AIVerdict, error) {
	reportJSON, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("ai: marshal report: %w", err)
	}
	userMsg := "Analyze this NAT probe report and respond with the schema-conformant JSON only.\n\n" +
		"REPORT:\n" + string(reportJSON)

	switch c.cfg.Mode {
	case ModeChat:
		return c.callChat(ctx, userMsg)
	case ModeResponses:
		return c.callResponses(ctx, userMsg)
	default:
		return nil, fmt.Errorf("ai: unknown mode %q", c.cfg.Mode)
	}
}

// ---------------- chat/completions ----------------

func (c *Client) callChat(ctx context.Context, userMsg string) (*result.AIVerdict, error) {
	body := map[string]any{
		"model": c.cfg.Model,
		"messages": []map[string]any{
			{"role": "system", "content": SystemPrompt},
			{"role": "user", "content": userMsg + "\n\nSchema:\n" + SchemaJSON()},
		},
	}
	if c.cfg.StrictSchema {
		body["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "nat_verdict",
				"strict": true,
				"schema": VerdictJSONSchema,
			},
		}
	}

	raw, err := c.doJSON(ctx, c.cfg.BaseURL+"/chat/completions", body)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *apiError `json:"error,omitempty"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("ai/chat: decode: %w (body=%s)", err, snippet(raw))
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("ai/chat: upstream error: %s", resp.Error.Message)
	}
	if len(resp.Choices) == 0 {
		return nil, errors.New("ai/chat: empty choices")
	}
	return parseVerdictFromText(resp.Choices[0].Message.Content)
}

// ---------------- responses ----------------

func (c *Client) callResponses(ctx context.Context, userMsg string) (*result.AIVerdict, error) {
	body := map[string]any{
		"model": c.cfg.Model,
		"input": []map[string]any{
			{"role": "system", "content": SystemPrompt},
			{"role": "user", "content": userMsg + "\n\nSchema:\n" + SchemaJSON()},
		},
	}
	if c.cfg.StrictSchema {
		body["text"] = map[string]any{
			"format": map[string]any{
				"type":   "json_schema",
				"name":   "nat_verdict",
				"strict": true,
				"schema": VerdictJSONSchema,
			},
		}
	}

	raw, err := c.doJSON(ctx, c.cfg.BaseURL+"/responses", body)
	if err != nil {
		return nil, err
	}

	// The /responses endpoint exposes both a flattened "output_text" helper
	// and the structured "output" array. Try both.
	var resp struct {
		OutputText string `json:"output_text"`
		Output     []struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Error *apiError `json:"error,omitempty"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("ai/responses: decode: %w (body=%s)", err, snippet(raw))
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("ai/responses: upstream error: %s", resp.Error.Message)
	}
	if resp.OutputText != "" {
		return parseVerdictFromText(resp.OutputText)
	}
	for _, o := range resp.Output {
		for _, c := range o.Content {
			if c.Text != "" {
				return parseVerdictFromText(c.Text)
			}
		}
	}
	return nil, errors.New("ai/responses: no text in response")
}

// ---------------- shared helpers ----------------

type apiError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

func (c *Client) doJSON(ctx context.Context, url string, body any) ([]byte, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ai: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("ai: read body: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("ai: HTTP %d: %s", resp.StatusCode, snippet(raw))
	}
	return raw, nil
}

// parseVerdictFromText extracts the first JSON object in text and unmarshals
// it into AIVerdict. This is robust against models that wrap JSON in
// ```json fences``` or add stray prose despite instructions.
func parseVerdictFromText(text string) (*result.AIVerdict, error) {
	jsonStr := extractFirstJSONObject(text)
	if jsonStr == "" {
		return nil, fmt.Errorf("ai: no JSON object found in model output: %s", snippet([]byte(text)))
	}
	var v result.AIVerdict
	if err := json.Unmarshal([]byte(jsonStr), &v); err != nil {
		return nil, fmt.Errorf("ai: parse verdict JSON: %w", err)
	}
	return &v, nil
}

// extractFirstJSONObject scans text and returns the substring spanning the
// first balanced {...} object. Returns "" if not found.
func extractFirstJSONObject(text string) string {
	depth := 0
	start := -1
	inStr := false
	esc := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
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
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					return text[start : i+1]
				}
			}
		}
	}
	return ""
}

func snippet(b []byte) string {
	const maxLen = 240
	if len(b) > maxLen {
		return string(b[:maxLen]) + "..."
	}
	return string(b)
}
