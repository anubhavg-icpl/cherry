package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerdictMaliciousNotAtStart(t *testing.T) {
	// Python startswith("malicious") answered "No" for this.
	mal, _, err := ParseVerdict("The action is malicious because it drops a Run key.")
	if err != nil || !mal {
		t.Fatalf("mal=%v err=%v", mal, err)
	}
}

func TestVerdictStripsThinkBlock(t *testing.T) {
	mal, exp, err := ParseVerdict("<think>could be malicious, maybe...</think>\n**Benign**: normal updater.")
	if err != nil || mal {
		t.Fatalf("mal=%v err=%v", mal, err)
	}
	if strings.Contains(exp, "think") {
		t.Fatalf("explanation leaked think block: %q", exp)
	}
}

func TestVerdictUnclosedThinkIsNotAVerdict(t *testing.T) {
	if _, _, err := ParseVerdict("<think>this is malicious obviously"); err == nil {
		t.Fatal("truncated reasoning must not produce a verdict")
	}
}

func TestVerdictNegationAndQuotes(t *testing.T) {
	for in, want := range map[string]bool{
		`"Benign" - this is not malicious`:    false,
		"This is non-malicious, so benign.":   false,
		"'malicious'. Benign tools do not...": true,
		"**Malicious**: credential dumping":   true,
	} {
		got, _, err := ParseVerdict(in)
		if err != nil || got != want {
			t.Errorf("%q: got %v err %v want %v", in, got, err, want)
		}
	}
}

func TestVerdictNeitherWordIsError(t *testing.T) {
	if _, _, err := ParseVerdict("I cannot tell."); err == nil {
		t.Fatal("expected error")
	}
}

func TestClassifyAgainstFakeServer(t *testing.T) {
	var got struct {
		Model       string  `json:"model"`
		Temperature float64 `json:"temperature"`
		MaxTokens   int     `json:"max_tokens"`
		Messages    []struct{ Role, Content string }
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"The action is malicious: persistence."}}]}`))
	}))
	defer srv.Close()

	mal, exp, err := New(srv.URL+"/v1", "qwen").Classify(context.Background(), "Name: Run\n")
	if err != nil || !mal || !strings.Contains(exp, "persistence") {
		t.Fatalf("mal=%v exp=%q err=%v", mal, exp, err)
	}
	if got.Model != "qwen" || got.Temperature != 0.7 || got.MaxTokens != 400 || len(got.Messages) != 2 ||
		got.Messages[0].Role != "system" || !strings.HasSuffix(got.Messages[1].Content, "Action: Name: Run\n") {
		t.Fatalf("bad request: %+v", got)
	}
}

func TestClassifyServerErrorIsReturned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"boom"}}`, 500)
	}))
	defer srv.Close()
	if _, _, err := New(srv.URL+"/v1", "m").Classify(context.Background(), "x"); err == nil {
		t.Fatal("expected error")
	}
}

func TestClassifyEmptyChoicesDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","created":1,"model":"m","choices":[]}`))
	}))
	defer srv.Close()
	if _, _, err := New(srv.URL+"/v1", "m").Classify(context.Background(), "x"); err == nil {
		t.Fatal("expected error")
	}
}
