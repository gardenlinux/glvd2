package triagebot

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/purl"
)

func validatePackageTarget(release, pkg string) error {
	if release == "" || pkg == "" {
		return errors.New("package commands require both release=<version> and pkg=<name>")
	}

	if strings.HasPrefix(pkg, "pkg:") {
		return fmt.Errorf("pkg=%s must be a source package name, not a PURL", pkg)
	}

	if err := assessment.ValidateSourcePackageName(pkg); err != nil {
		return fmt.Errorf("invalid package target: %w", err)
	}

	return nil
}

// packageTarget validates the release and package of a package command and returns the key
// its manual affectedness decision is stored under.
func packageTarget(rec *assessment.Record, release, pkg string) (string, error) {
	if err := validatePackageTarget(release, pkg); err != nil {
		return "", err
	}

	if _, exists := rec.Releases[release]; !exists {
		return "", fmt.Errorf("unknown release %q", release)
	}

	return assessment.ManualPackageKey(pkg), nil
}

// hasAutoPackage reports whether the release has an auto entry for the package name, in either
// deb namespace.
func hasAutoPackage(rd assessment.ReleaseDecision, name string) (bool, error) {
	found := false
	for key := range rd.Auto.Packages {
		keyName, err := purl.NameOf(key)
		if err != nil {
			return false, fmt.Errorf("invalid assessment package identity: %w", err)
		}
		if keyName != name {
			continue
		}

		// One screening path produces each release's auto entries, so a name is unique there.
		if found {
			return false, fmt.Errorf("package %q has auto entries in more than one namespace", name)
		}
		found = true
	}

	return found, nil
}
