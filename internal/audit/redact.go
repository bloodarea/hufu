// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；凭据必须先脱敏，禁止输出原文。
package audit

import "regexp"

const redacted = "[REDACTED]"

var redactionRules = []*regexp.Regexp{
	// Also consume incomplete PEM material: an unterminated key is still secret.
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
	// Entire header values, including folded continuation lines, are untrusted.
	regexp.MustCompile(`(?im)(?:authorization|proxy-authorization|cookie|set-cookie|x-access-token|x-csrf-token|x-xsrf-token)["']?\s*:\s*[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*`),
	regexp.MustCompile(`(?i)(?:access[_-]?token|refresh[_-]?token|csrf[_-]?token|xsrf[_-]?token|session(?:[_-]?(?:cookie|id))?|csrf|xsrf|x-access-token|token|password|private[_-]?key|secret)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s&;,"'<>]+)`),
	regexp.MustCompile(`(?i)\b(?:bearer|basic|token)\s+[^\s,"';<>]+`),
	regexp.MustCompile(`(?i)(?:ghp_|github_pat_)[a-z0-9_]+`),
	regexp.MustCompile(`[A-Za-z_-][A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
}

// Redact removes credential patterns before text reaches persistence, SSE, or
// standard output. It deliberately over-redacts ambiguous values. Callers must
// still avoid supplying arbitrary request bodies or unlabeled opaque secrets.
func Redact(value string) string {
	for _, rule := range redactionRules {
		value = rule.ReplaceAllString(value, redacted)
	}
	return value
}
