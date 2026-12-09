package triagebot

import (
	"fmt"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

// AffectednessCommand sets manual affectedness for a release's existing automatic package assessment.
type AffectednessCommand struct {
	Release       string
	Pkg           string
	Status        assessment.ReleaseStatus
	Justification string
}

func parseAffectedness(rest string) (AffectednessCommand, error) {
	flags, reason, err := parseFlags(rest, "release", "pkg", "status")
	if err != nil {
		return AffectednessCommand{}, err
	}

	if err = validatePackageTarget(flags["release"], flags["pkg"]); err != nil {
		return AffectednessCommand{}, err
	}

	status := assessment.ReleaseStatus(flags["status"])
	if err = validatePackageStatus(status); err != nil {
		return AffectednessCommand{}, err
	}

	return AffectednessCommand{
		Release: flags["release"], Pkg: flags["pkg"], Status: status, Justification: reason,
	}, nil
}

//nolint:ireturn // Commands prepare different operation types.
func (c AffectednessCommand) prepare(rec *assessment.Record) (operation, error) {
	if err := validateMutation(rec, c.Justification); err != nil {
		return nil, err
	}

	if err := validatePackageStatus(c.Status); err != nil {
		return nil, err
	}

	key, err := packageTarget(rec, c.Release, c.Pkg)
	if err != nil {
		return nil, err
	}

	shipped, err := hasAutoPackage(rec.Releases[c.Release], c.Pkg)
	if err != nil {
		return nil, err
	}
	if !shipped {
		return nil, fmt.Errorf("unknown package %q for release %q", c.Pkg, c.Release)
	}

	return affectednessChange{
		release:      c.Release,
		packageKey:   key,
		scopePkg:     key,
		affectedness: &assessment.PackageOverride{Status: c.Status, Justification: c.Justification},
	}, nil
}

func (c AffectednessCommand) Apply(rec *assessment.Record) error {
	return applyCommand(rec, c)
}

func validatePackageStatus(status assessment.ReleaseStatus) error {
	switch status {
	case assessment.ReleaseStatusAffected, assessment.ReleaseStatusNotAffected,
		assessment.ReleaseStatusFixed, assessment.ReleaseStatusUnknown:
		return nil
	default:
		return fmt.Errorf("invalid package status %q (expected affected, not-affected, fixed, or unknown)", status)
	}
}
