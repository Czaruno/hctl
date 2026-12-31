package complete

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Candidate represents a single shell completion suggestion with an optional description.
type Candidate struct {
	Value string
	Desc  string
}

// Print filters candidates by prefix, deduplicates, sorts, and prints "value\tdesc" lines
// consumed by bash/zsh/fish completion scripts.
func Print(w io.Writer, prefix string, items []Candidate) {
	p := strings.ToLower(prefix)
	seen := make(map[string]struct{}, len(items))
	var matched []Candidate
	for _, it := range items {
		val := sanitizeCandidate(it.Value)
		if val == "" {
			continue
		}
		if _, dup := seen[val]; dup {
			continue
		}
		if p == "" || strings.HasPrefix(strings.ToLower(val), p) {
			seen[val] = struct{}{}
			matched = append(matched, Candidate{Value: val, Desc: sanitizeDesc(it.Desc)})
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Value < matched[j].Value })
	for _, m := range matched {
		if m.Desc != "" {
			fmt.Fprintf(w, "%s\t%s\n", m.Value, m.Desc)
		} else {
			fmt.Fprintln(w, m.Value)
		}
	}
}

func sanitizeCandidate(s string) string {
	s = strings.TrimSpace(s)
	// Strip shell metacharacters so remote device names cannot inject into shell completion.
	for _, bad := range []string{"\n", "\r", "\t", "$", "`", ";", "|", "&", "(", ")", "<", ">", "\"", "'"} {
		s = strings.ReplaceAll(s, bad, "")
	}
	return s
}

func sanitizeDesc(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	for _, bad := range []string{"$", "`", ";"} {
		s = strings.ReplaceAll(s, bad, "")
	}
	return strings.TrimSpace(s)
}

// WriteScript outputs a dynamic completion script for bash, zsh, or fish for the given binary.
func WriteScript(w io.Writer, shell, bin string) error {
	switch shell {
	case "bash":
		fmt.Fprintf(w, `# bash completion for %[1]s
_%[1]s_complete() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local args=("${COMP_WORDS[@]:1:COMP_CWORD}")
  COMPREPLY=()
  local line
  while IFS=$'\t' read -r line _; do
    [[ -n "$line" ]] && COMPREPLY+=("$line")
  done < <(%[1]s __complete "${args[@]}" 2>/dev/null)
}
complete -o default -F _%[1]s_complete %[1]s
`, bin)
		return nil

	case "zsh":
		fmt.Fprintf(w, `#compdef %[1]s
_%[1]s() {
  local -a completions
  local line val desc
  while IFS=$'\t' read -r val desc; do
    [[ -z "$val" ]] && continue
    if [[ -n "$desc" ]]; then
      completions+=("${val//:/\\:}:${desc}")
    else
      completions+=("${val//:/\\:}")
    fi
  done < <(%[1]s __complete "${words[@]:1:$((CURRENT-1))}" 2>/dev/null)
  _describe '%[1]s' completions
}
compdef _%[1]s %[1]s
`, bin)
		return nil

	case "fish":
		fmt.Fprintf(w, `# fish completion for %[1]s
function __%[1]s_complete
  set -l tokens (commandline -opc)
  set -e tokens[1]
  set -l cur (commandline -ct)
  %[1]s __complete $tokens "$cur" 2>/dev/null
end
complete -c %[1]s -f -a "(__%[1]s_complete)"
`, bin)
		return nil

	default:
		return fmt.Errorf("unsupported shell %q (use bash, zsh, or fish)", shell)
	}
}
