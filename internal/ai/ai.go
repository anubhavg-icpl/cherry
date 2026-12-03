// Package ai asks an OpenAI-compatible endpoint (Ollama) whether one captured
// action looks malicious.
//
// Invariants: Classify never panics and never guesses - if the reply holds
// neither "malicious" nor "benign" it returns an error rather than a verdict.
// The prompts and temperature match the Python so verdicts stay comparable.
package ai

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
)

const (
	systemPrompt = "You are a malware analysis assistant."
	// 150 tokens (the Python value) cut explanations mid-sentence.
	maxTokens   = 400
	temperature = 0.7
)

// Client talks to one endpoint with one model.
type Client struct {
	api   openai.Client
	model string
}

// New targets baseURL (e.g. http://localhost:11434/v1). Ollama ignores the key
// but the SDK requires a non-empty one. Retries are off: the analyst clicks
// again, and a hidden retry multiplies latency on a slow local model.
func New(baseURL, model string) *Client {
	return &Client{
		api: openai.NewClient(
			option.WithBaseURL(baseURL),
			option.WithAPIKey("not-needed"),
			option.WithMaxRetries(0),
		),
		model: model,
	}
}

// Classify returns the verdict and the model's explanation (think blocks removed).
func (c *Client) Classify(ctx context.Context, summary string) (malicious bool, explanation string, err error) {
	prompt := "Is the following action malicious or benign? Answer with 'malicious' or 'benign'. " +
		"Then provide a brief explanation of your reasoning.\n\nAction: " + summary
	resp, err := c.api.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model: c.model,
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.SystemMessage(systemPrompt),
			openai.UserMessage(prompt),
		},
		Temperature: openai.Float(temperature),
		MaxTokens:   openai.Int(maxTokens),
	})
	if err != nil {
		return false, "", err
	}
	if len(resp.Choices) == 0 {
		return false, "", errors.New("ai: response has no choices")
	}
	return ParseVerdict(resp.Choices[0].Message.Content)
}

var thinkBlock = regexp.MustCompile(`(?is)<think>.*?</think>`)

// ParseVerdict decides by whichever of "malicious"/"benign" appears first, not
// by prefix: "The action is malicious" must count (the Python startswith did
// not). Reasoning models emit <think> blocks that mention both words, so they
// are removed first; an unclosed one (truncated at max tokens) is all thinking.
func ParseVerdict(reply string) (malicious bool, explanation string, err error) {
	text := thinkBlock.ReplaceAllString(reply, "")
	if i := strings.Index(strings.ToLower(text), "<think>"); i >= 0 {
		text = text[:i]
	}
	text = strings.TrimSpace(text)
	lower := strings.ToLower(text)

	m := indexMalicious(lower)
	b := strings.Index(lower, "benign")
	switch {
	case m < 0 && b < 0:
		return false, text, errors.New("ai: reply contains neither 'malicious' nor 'benign'")
	case b < 0 || (m >= 0 && m < b):
		return true, text, nil
	default:
		return false, text, nil
	}
}

// indexMalicious skips negated uses ("not malicious", "non-malicious"), which
// would otherwise flip a benign verdict.
func indexMalicious(lower string) int {
	from := 0
	for {
		i := strings.Index(lower[from:], "malicious")
		if i < 0 {
			return -1
		}
		i += from
		pre := lower[:i]
		if !(strings.HasSuffix(pre, "not ") || strings.HasSuffix(pre, "non-") || strings.HasSuffix(pre, "non ") || strings.HasSuffix(pre, "n't ")) {
			return i
		}
		from = i + len("malicious")
	}
}
