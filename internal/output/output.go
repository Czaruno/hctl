package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode"
)

// ExtractJSONFlag strips --json / -j from args and returns the remaining args.
func ExtractJSONFlag(args []string) (rest []string, asJSON bool) {
	rest = make([]string, 0, len(args))
	for _, a := range args {
		if a == "--json" || a == "-j" {
			asJSON = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, asJSON
}

func PrintJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func PrintError(err error, asJSON bool) {
	if asJSON {
		_ = PrintJSON(os.Stderr, map[string]string{"error": err.Error()})
		return
	}
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
}

func Table(w io.Writer, headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if len(headers) > 0 {
		fmt.Fprintln(tw, strings.Join(headers, "\t"))
	}
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
}

// SanitizeLabel collapses XML newline entities and control whitespace into single spaces.
func SanitizeLabel(s string) string {
	s = strings.ReplaceAll(s, "&#xA;", " ")
	s = strings.ReplaceAll(s, "&#xD;", " ")
	s = strings.ReplaceAll(s, "&#10;", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.Join(strings.Fields(s), " ")
}

// Slug turns "Master Bedroom" or "Guest's Room" into "master-bedroom" / "guests-room"
// for crisp autocomplete and case/punctuation-insensitive matching.
func Slug(s string) string {
	var b strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastDash = false
		case r == '\'' || r == '’':
			// drop apostrophes so "Guest's" -> "guests"
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// MatchesQuery checks if query matches any candidate by exact slug, normalized substring,
// or all whitespace/dash-separated tokens appearing across the joined candidates.
// An empty or punctuation-only query never matches.
func MatchesQuery(query string, candidates ...string) bool {
	qSlug := Slug(query)
	if qSlug == "" {
		return false
	}
	joined := Slug(strings.Join(candidates, " "))
	if joined == "" {
		return false
	}
	for _, c := range candidates {
		cs := Slug(c)
		if cs != "" && (cs == qSlug || strings.Contains(cs, qSlug)) {
			return true
		}
	}
	if strings.Contains(joined, qSlug) {
		return true
	}
	tokens := strings.Split(qSlug, "-")
	for _, tok := range tokens {
		if tok != "" && !strings.Contains(joined, tok) {
			return false
		}
	}
	return len(tokens) > 0
}
