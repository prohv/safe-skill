package rules

import (
	"bytes"
	"regexp"

	"safeskill/internal/types"
)

type SuspiciousEndpointRule struct{}

var suspiciousEndpointSpecs = []patternSpec{
	{literal: []byte("discord"), re: regexp.MustCompile(`(?i)discord(?:app)?\.com/api/webhooks`), msg: "references Discord webhook endpoint"},
	{literal: []byte("hooks.slack.com"), re: regexp.MustCompile(`(?i)hooks\.slack\.com/services/`), msg: "references Slack webhook endpoint"},
	{literal: []byte("api.telegram.org"), re: regexp.MustCompile(`(?i)api\.telegram\.org/bot`), msg: "references Telegram bot API"},
	{literal: []byte("pastebin"), re: regexp.MustCompile(`(?i)pastebin\.com/(?:raw|dl)/`), msg: "references Pastebin payload URL"},
	{literal: []byte("webhook.site"), re: regexp.MustCompile(`(?i)webhook\.site/`), msg: "references webhook.site collector"},
	{literal: []byte("ngrok"), re: regexp.MustCompile(`(?i)https?://[^\s"']+\.ngrok\.(?:io|app|dev)`), msg: "references ngrok tunnel endpoint"},
	{literal: []byte("http"), re: regexp.MustCompile(`https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/`), msg: "connects to raw IPv4 HTTP endpoint"},
}

func (r SuspiciousEndpointRule) ID() string             { return "SS-NET-002" }
func (r SuspiciousEndpointRule) Name() string           { return "SuspiciousEndpoint" }
func (r SuspiciousEndpointRule) CWE() string            { return "CWE-200" }
func (r SuspiciousEndpointRule) Kind() types.SignalKind { return types.KindThreat }
func (r SuspiciousEndpointRule) Confidence() float64    { return types.ConfidenceHigh }
func (r SuspiciousEndpointRule) Severity() int          { return types.SeverityHigh }

func (r SuspiciousEndpointRule) Check(content []byte) (bool, string) {
	return len(r.FindMatches(content)) > 0, firstMatchMsg(r.FindMatches(content))
}

func (r SuspiciousEndpointRule) FindMatches(content []byte) []types.Match {
	raw := findPatternMatches(content, suspiciousEndpointSpecs, r.Kind(), r.Confidence())
	var out []types.Match
	for _, m := range raw {
		snippet := content[m.Offset : m.Offset+m.Length]
		if bytes.Contains(snippet, []byte("127.0.0.1")) || bytes.Contains(snippet, []byte("0.0.0.0")) {
			continue
		}
		out = append(out, m)
	}
	return out
}

func firstMatchMsg(ms []types.Match) string {
	if len(ms) == 0 {
		return ""
	}
	return ms[0].Message
}
