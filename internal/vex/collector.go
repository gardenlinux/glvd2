// Package vex renders the assessed CVEs of one image flavor as a CycloneDX 1.6 VEX document.
package vex

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
)

// FlavorCollector is a [sbomanalysis.Consumer] that keeps only the analysis of one flavor.
type FlavorCollector struct {
	flavor string
	found  *sbomanalysis.Analysis
	seen   []string
}

var _ sbomanalysis.Consumer = (*FlavorCollector)(nil)

// NewFlavorCollector returns a collector for the flavor with the given cname.
func NewFlavorCollector(flavor string) *FlavorCollector {
	return &FlavorCollector{flavor: flavor}
}

// AddAnalysis remembers the analysis if it belongs to the wanted flavor.
func (c *FlavorCollector) AddAnalysis(analysis sbomanalysis.Analysis) error {
	c.seen = append(c.seen, analysis.Flavor)
	if analysis.Flavor == c.flavor {
		c.found = &analysis
	}

	return nil
}

// MissingSBOMSet fails, because a release without published SBOMs has no flavor to export.
func (c *FlavorCollector) MissingSBOMSet(_ context.Context, releaseVersion string) error {
	return fmt.Errorf("release %s has no published SBOMs, so no flavor information is available", releaseVersion)
}

// Analysis returns the collected analysis.
// The error lists the available flavors if the wanted flavor was not delivered.
func (c *FlavorCollector) Analysis() (sbomanalysis.Analysis, error) {
	if c.found == nil {
		available := slices.Sorted(slices.Values(c.seen))

		return sbomanalysis.Analysis{}, fmt.Errorf(
			"flavor %q not found in release, available flavors: %s",
			c.flavor, strings.Join(available, ", "),
		)
	}

	return *c.found, nil
}
