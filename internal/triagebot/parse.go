package triagebot

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrNotACommand indicates a comment that does not start with a known command name.
var ErrNotACommand = errors.New("not a command")

const (
	commandRelevant     = "/relevant"
	commandNotRelevant  = "/not-relevant"
	commandAffectedness = "/affectedness"
	commandClear        = "/clear"
)

// ParseComment parses a single-line slash-command comment.
// Only comments whose first word is a known command name are commands. Outer whitespace
// is ignored, but embedded line breaks invalidate command comments.
func ParseComment(body string) (Command, error) { //nolint:ireturn // Commands expose a shared mutation operation.
	cmd, _, err := parseCommand(body)
	return cmd, err
}

//nolint:ireturn // Parser dispatches to command implementations.
func parseCommand(body string) (parsedCommand, string, error) {
	commandLine := strings.TrimSpace(body)

	// Unknown names stay discussion, so pasted paths and typos get no reply.
	fields := strings.Fields(commandLine)
	if len(fields) == 0 || !isCommandName(fields[0]) {
		return nil, "", ErrNotACommand
	}

	if strings.ContainsFunc(commandLine, isLineBreak) {
		return nil, "", errors.New("command comments must be on a single line")
	}

	cmd, err := parseCommandLine(commandLine)
	if err != nil {
		return nil, "", err
	}

	return cmd, commandLine, nil
}

//nolint:ireturn // Parser constructs a command from the accepted line.
func parseCommandLine(commandLine string) (parsedCommand, error) {
	parts := strings.Fields(commandLine)
	name := parts[0]
	rest := strings.TrimSpace(strings.TrimPrefix(commandLine, name))

	switch name {
	case commandRelevant, commandNotRelevant:
		return parseScreening(name, rest)
	case commandAffectedness:
		return parseAffectedness(rest)
	case commandClear:
		return parseClear(rest)
	default:
		return nil, fmt.Errorf("unknown command %q", name)
	}
}

func isCommandName(name string) bool {
	switch name {
	case commandRelevant, commandNotRelevant, commandAffectedness, commandClear:
		return true
	default:
		return false
	}
}

func isLineBreak(r rune) bool {
	return r == '\r' || r == '\n' || r == '\u0085' || r == '\u2028' || r == '\u2029'
}

func parseFlags(text string, allowed ...string) (map[string]string, string, error) {
	flags := make(map[string]string)
	rest := strings.TrimSpace(text)

	for rest != "" {
		token := strings.Fields(rest)[0]
		if token == "--" {
			reason := strings.TrimSpace(strings.TrimPrefix(rest, token))
			if err := validateReason(reason); err != nil {
				return nil, "", err
			}

			return flags, reason, nil
		}

		key, value, ok := strings.Cut(token, "=")
		if !ok {
			return nil, "", fmt.Errorf("unexpected argument %q (the reason must follow --)", token)
		}

		if !slices.Contains(allowed, key) {
			return nil, "", fmt.Errorf("unknown argument %q", key)
		}

		if _, exists := flags[key]; exists {
			return nil, "", fmt.Errorf("duplicate argument %q", key)
		}

		if value == "" {
			return nil, "", fmt.Errorf("argument %q must not be empty", key)
		}

		flags[key] = value

		rest = strings.TrimSpace(strings.TrimPrefix(rest, token))
	}

	return nil, "", errors.New("a reason introduced with -- is required")
}
