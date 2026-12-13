// Package grouping turns raw error events into stable fingerprints so that
// repeated symptoms of one defect land in the same group.
package grouping

import (
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	reUUID   = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reHex    = regexp.MustCompile(`\b(0x)?[0-9a-fA-F]{12,}\b`)
	reIP     = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
	reURL    = regexp.MustCompile(`\bhttps?://[^\s"']+`)
	reQuoted = regexp.MustCompile(`"[^"]{0,200}"|'[^']{0,200}'`)
	reEmail  = regexp.MustCompile(`\b[\w.+-]+@[\w-]+\.[\w.]+\b`)
	reNum    = regexp.MustCompile(`\b\d+(\.\d+)?(ms|s|µs|ns|mb|gb|kb)?\b`)
	reSpace  = regexp.MustCompile(`\s+`)
	// Keep only the message text, drop volatile prefixes such as timestamps.
	reNoise = regexp.MustCompile(`\[?(?:request|trace|span|session|user|order|job|conn|conn_id)[-_ ]?id[:=]?\s*[^\s,;]+`)
)

// Template replaces variable parts of a message with placeholders.
func Template(msg string) string {
	s := strings.ToLower(strings.TrimSpace(msg))
	if s == "" {
		return ""
	}
	s = reNoise.ReplaceAllString(s, "<id>")
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reURL.ReplaceAllString(s, "<url>")
	s = reEmail.ReplaceAllString(s, "<email>")
	s = reIP.ReplaceAllString(s, "<ip>")
	s = reHex.ReplaceAllString(s, "<hex>")
	s = reQuoted.ReplaceAllString(s, "<str>")
	s = reNum.ReplaceAllString(s, "<n>")
	s = reSpace.ReplaceAllString(s, " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return strings.TrimSpace(s)
}

// TopFrame extracts the most relevant stack frame (function + file) from a
// Go, JavaScript, Python or Java style stack trace.
func TopFrame(stack string) string {
	if strings.TrimSpace(stack) == "" {
		return ""
	}
	lines := strings.Split(stack, "\n")
	for _, line := range lines {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		switch {
		case strings.HasPrefix(l, "at "): // JS / Java / .NET
			// Drop trailing line numbers and "native".
			l = strings.TrimSuffix(l, ")")
			frame := strings.Fields(l)
			if len(frame) >= 2 {
				return trimVolatile(frame[1])
			}
		case strings.Contains(l, ".go:") || strings.Contains(l, ".py\"") || strings.Contains(l, ".java:"):
			// Go: "\tgithub.com/x/y.Func(...)\n\t/app/file.go:42 +0x1d"
			fields := strings.Fields(l)
			if len(fields) > 0 {
				return trimVolatile(fields[0])
			}
		}
	}
	// No recognizable frame: use the first non-empty line.
	return trimVolatile(strings.TrimSpace(lines[0]))
}

func trimVolatile(s string) string {
	s = strings.TrimSuffix(s, ",")
	if i := strings.Index(s, ":"); i > 0 && !strings.HasPrefix(s, "http") {
		// drop ":line" but keep package paths with drive letters out of scope
		if strings.Contains(s[i:], "line") || strings.Contains(s, ".go") || strings.Contains(s, ".js") || strings.Contains(s, ".ts") {
			s = s[:i]
		}
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// Fingerprint is a stable hash for one logical error.
// It does not use the message body alone: the service, the exception type and
// the top stack frame are stronger signals than numbers in a message.
func Fingerprint(service, exceptionType, message, stack string) (fingerprint, template string) {
	template = Template(message)
	frame := TopFrame(stack)
	if template == "" {
		template = strings.ToLower(strings.TrimSpace(exceptionType))
	}
	key := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(service)),
		strings.ToLower(strings.TrimSpace(exceptionType)),
		frame,
		template,
	}, "|")
	sum := sha1.Sum([]byte(key))
	return "fp_" + hex.EncodeToString(sum[:])[:16], template
}

// Title builds a short human label for a group.
func Title(exceptionType, template string) string {
	switch {
	case exceptionType != "" && template != "":
		return exceptionType + ": " + template
	case exceptionType != "":
		return exceptionType
	case template != "":
		return template
	default:
		return "Unnamed error"
	}
}

// Similarity returns a 0..1 token overlap score between two templates.
func Similarity(a, b string) float64 {
	ta := tokens(a)
	tb := tokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	common := 0
	for t := range ta {
		if tb[t] {
			common++
		}
	}
	return 2 * float64(common) / float64(len(ta)+len(tb))
}

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(strings.ToLower(s)) {
		f = strings.Trim(f, ".,;:!?()[]{}<>\"'`")
		if len(f) < 3 || f == "<n>" || f == "<id>" || f == "<str>" || f == "<uuid>" || f == "<hex>" {
			continue
		}
		out[f] = true
	}
	return out
}
