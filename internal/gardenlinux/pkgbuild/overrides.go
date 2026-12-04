package pkgbuild

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/gardenlinux/glvd2/internal/configpath"
	"github.com/gardenlinux/glvd2/internal/debian"
	"github.com/pelletier/go-toml/v2"
)

// ProvenanceOverrides holds validated, immutable source-package policy rules.
// Its zero value contains no overrides.
type ProvenanceOverrides struct {
	rules map[string]provenanceRule
}

type provenanceRule struct {
	Provenance Provenance `toml:"provenance"`
	Reason     string     `toml:"reason"`
}

// LoadProvenanceOverrides reads exact source-name rules before store preparation.
// Rule changes, including reasons, require a pkg-build algorithm-version bump.
func LoadProvenanceOverrides(ctx context.Context, path configpath.SafePath) (ProvenanceOverrides, error) {
	if err := ctx.Err(); err != nil {
		return ProvenanceOverrides{}, fmt.Errorf("loading provenance overrides %q: %w", path, err)
	}

	data, err := os.ReadFile(string(path))
	if err != nil {
		return ProvenanceOverrides{}, fmt.Errorf("reading provenance overrides %q: %w", path, err)
	}

	if err = ctx.Err(); err != nil {
		return ProvenanceOverrides{}, fmt.Errorf("loading provenance overrides %q: %w", path, err)
	}

	var rules map[string]provenanceRule
	if err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&rules); err != nil {
		return ProvenanceOverrides{}, fmt.Errorf("decoding provenance overrides %q: %w", path, err)
	}

	for name, rule := range rules {
		if err = debian.ValidatePackageName(name); err != nil {
			return ProvenanceOverrides{}, fmt.Errorf(
				"validating provenance overrides %q, package %q: %w",
				path,
				name,
				err,
			)
		}

		switch rule.Provenance {
		case ProvenanceTakenFromTesting, ProvenancePatchedFromDebian, ProvenanceBuiltFromUpstream, ProvenanceUnknown:
		default:
			return ProvenanceOverrides{}, fmt.Errorf(
				"validating provenance overrides %q, package %q: invalid provenance %q",
				path,
				name,
				rule.Provenance,
			)
		}

		if strings.TrimSpace(rule.Reason) == "" {
			return ProvenanceOverrides{}, fmt.Errorf(
				"validating provenance overrides %q, package %q: reason must not be blank",
				path,
				name,
			)
		}
	}

	return ProvenanceOverrides{rules: rules}, nil
}

func (o ProvenanceOverrides) apply(analysis *Analysis) {
	rule, ok := o.rules[analysis.PkgName]
	if !ok {
		return
	}

	analysis.ProvenanceOverride = &ProvenanceOverride{
		Automatic:  AutomaticProvenanceDecision{Provenance: analysis.Provenance},
		Configured: ConfiguredProvenanceOverride(rule),
	}
	analysis.Provenance = analysis.ProvenanceOverride.Configured.Provenance
}
