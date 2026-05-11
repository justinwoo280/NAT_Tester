package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// fixedReport is a tiny but valid report used as fake input.
func fixedReport() *result.Report {
	return &result.Report{
		ReportVersion: result.ReportVersion,
		StartedAt:     "2026-05-11T13:00:00Z",
		FinishedAt:    "2026-05-11T13:00:01Z",
		Local:         result.LocalInfo{LocalIP: "10.0.0.1"},
		Classic:       result.ClassicVerdict{NATType: result.ClassicFullCone},
		Behavior: result.BehaviorVerdict{
			Mapping: result.MappingEIM, Filtering: result.FilteringEIF,
		},
	}
}

// chatResponse is the JSON the fake /chat/completions returns.
const fakeVerdictJSON = `{
  "classic_nat_type":"FullCone","mapping_behavior":"EIM",
  "filtering_behavior":"EIF","hairpinning":"Supported",
  "confidence":0.85,"reasoning_summary":"ok","anomalies":[]
}`

func TestClientChatModeStrictSchemaSendsRequest(t *testing.T) {
	var (
		gotPath string
		gotBody map[string]any
		gotAuth string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)

		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":`+
			jsonString(fakeVerdictJSON)+`}}]}`)
	}))
	defer srv.Close()

	c, err := New(Config{
		BaseURL: srv.URL, APIKey: "sk-test", Model: "m1",
		Mode: ModeChat, StrictSchema: true, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Analyze(context.Background(), fixedReport())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	if gotPath != "/chat/completions" {
		t.Errorf("path=%q", gotPath)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("auth=%q", gotAuth)
	}
	if _, ok := gotBody["response_format"]; !ok {
		t.Errorf("strict schema not present in body: %v", gotBody)
	}
	if v.ClassicNATType != result.ClassicFullCone {
		t.Errorf("verdict wrong: %+v", v)
	}
}

func TestClientResponsesModeUsesOutputText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/responses") {
			t.Errorf("path=%s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"output_text":`+jsonString(fakeVerdictJSON)+`}`)
	}))
	defer srv.Close()

	c, _ := New(Config{
		BaseURL: srv.URL, APIKey: "k", Model: "m", Mode: ModeResponses,
	})
	v, err := c.Analyze(context.Background(), fixedReport())
	if err != nil || v == nil {
		t.Fatalf("err=%v v=%v", err, v)
	}
	if v.MappingBehavior != result.MappingEIM {
		t.Errorf("got %+v", v)
	}
}

func TestClientResponsesModeFallbackToOutputArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w,
			`{"output":[{"content":[{"type":"output_text","text":`+
				jsonString(fakeVerdictJSON)+`}]}]}`)
	}))
	defer srv.Close()
	c, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Mode: ModeResponses})
	v, err := c.Analyze(context.Background(), fixedReport())
	if err != nil || v == nil {
		t.Fatalf("err=%v v=%v", err, v)
	}
}

func TestClientChatPropagatesUpstreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(429)
		_, _ = io.WriteString(w, `{"error":{"message":"rate limited"}}`)
	}))
	defer srv.Close()
	c, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Mode: ModeChat})
	_, err := c.Analyze(context.Background(), fixedReport())
	if err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Errorf("got err=%v", err)
	}
}

func TestNewValidatesRequiredFields(t *testing.T) {
	cases := []Config{
		{APIKey: "k", Model: "m"},                      // no BaseURL
		{BaseURL: "https://x", Model: "m"},             // no APIKey
		{BaseURL: "https://x", APIKey: "k"},            // no Model
	}
	for i, c := range cases {
		if _, err := New(c); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestAnalyzeRespectsContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w,
			`{"choices":[{"message":{"content":`+jsonString(fakeVerdictJSON)+`}}]}`)
	}))
	defer srv.Close()
	c, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Mode: ModeChat})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := c.Analyze(ctx, fixedReport())
	switch {
	case err == nil:
		t.Errorf("expected an error from canceled context")
	case errors.Is(err, context.DeadlineExceeded):
		// expected
	case strings.Contains(err.Error(), "context"):
		// expected (wrapped)
	default:
		t.Errorf("expected context cancellation, got %v", err)
	}
}

// jsonString quotes & escapes s for embedding inside JSON.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
