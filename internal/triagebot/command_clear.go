package triagebot

import (
	"errors"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

// ClearCommand removes explicitly targeted manual screening or release/package affectedness.
type ClearCommand struct {
	Screening     bool
	Release       string
	Pkg           string
	Justification string
}

func parseClear(rest string) (ClearCommand, error) {
	screening := false
	if parts := strings.Fields(rest); len(parts) > 0 && parts[0] == "screening" {
		screening = true
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "screening"))
	}

	allowed := []string{"release", "pkg"}
	if screening {
		allowed = nil
	}

	flags, reason, err := parseFlags(rest, allowed...)
	if err != nil {
		return ClearCommand{}, err
	}

	cmd := ClearCommand{Screening: screening, Release: flags["release"], Pkg: flags["pkg"], Justification: reason}
	if err = cmd.validateTarget(); err != nil {
		return ClearCommand{}, err
	}

	return cmd, nil
}

//nolint:ireturn // Commands prepare different operation types.
func (c ClearCommand) prepare(rec *assessment.Record) (operation, error) {
	if err := validateMutation(rec, c.Justification); err != nil {
		return nil, err
	}

	if err := c.validateTarget(); err != nil {
		return nil, err
	}

	if c.Screening {
		return screeningChange{}, nil
	}

	key, err := packageTarget(rec, c.Release, c.Pkg)
	if err != nil {
		return nil, err
	}

	return affectednessChange{release: c.Release, packageKey: key, scopePkg: key}, nil
}

func (c ClearCommand) validateTarget() error {
	if c.Screening {
		if c.Release != "" || c.Pkg != "" {
			return errors.New("screening cannot be combined with a release or package")
		}

		return nil
	}

	if c.Release == "" && c.Pkg == "" {
		return errors.New("clear requires screening or both release=<version> and pkg=<name>")
	}

	return validatePackageTarget(c.Release, c.Pkg)
}

func (c ClearCommand) Apply(rec *assessment.Record) error {
	return applyCommand(rec, c)
}
