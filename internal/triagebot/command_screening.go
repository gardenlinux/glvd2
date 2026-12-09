package triagebot

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

// ScreeningCommand sets global CVE relevance.
// A relevant decision assigns the source packages to assess, a not-relevant decision assigns none.
type ScreeningCommand struct {
	Status        assessment.RelevanceStatus
	Packages      []string
	Justification string
}

func parseScreening(name, rest string) (ScreeningCommand, error) {
	if name == commandNotRelevant {
		_, reason, err := parseFlags(rest)
		if err != nil {
			return ScreeningCommand{}, err
		}

		return ScreeningCommand{Status: assessment.RelevanceNotRelevant, Justification: reason}, nil
	}

	flags, reason, err := parseFlags(rest, "pkg")
	if err != nil {
		return ScreeningCommand{}, err
	}

	packages, err := normalizePackageNames(strings.Split(flags["pkg"], ","))
	if err != nil {
		return ScreeningCommand{}, err
	}

	return ScreeningCommand{Status: assessment.RelevanceRelevant, Packages: packages, Justification: reason}, nil
}

//nolint:ireturn // Commands prepare different operation types.
func (c ScreeningCommand) prepare(rec *assessment.Record) (operation, error) {
	if err := validateMutation(rec, c.Justification); err != nil {
		return nil, err
	}

	screening := assessment.ManualScreening{Status: c.Status, Justification: c.Justification}

	switch c.Status {
	case assessment.RelevanceRelevant:
		packages, err := normalizePackageNames(c.Packages)
		if err != nil {
			return nil, err
		}
		screening.Packages = packages
	case assessment.RelevanceNotRelevant:
		screening.Packages = c.Packages
	default:
		return nil, fmt.Errorf("invalid relevance status %q", c.Status)
	}

	if err := screening.Validate(); err != nil {
		return nil, err
	}

	return screeningChange{screening: screening}, nil
}

func (c ScreeningCommand) Apply(rec *assessment.Record) error {
	return applyCommand(rec, c)
}

// normalizePackageNames validates source package names and returns them sorted and deduplicated,
// so the same set compares equal regardless of the order it was entered in.
func normalizePackageNames(names []string) ([]string, error) {
	if len(names) == 0 || (len(names) == 1 && names[0] == "") {
		return nil, errors.New("a relevant decision requires pkg=<name>[,<name>...]")
	}

	normalized := make([]string, 0, len(names))
	for _, name := range names {
		if err := assessment.ValidateSourcePackageName(name); err != nil {
			return nil, err
		}
		normalized = append(normalized, name)
	}

	slices.Sort(normalized)

	return slices.Compact(normalized), nil
}
