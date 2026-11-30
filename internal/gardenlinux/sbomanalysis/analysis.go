// Package sbomanalysis extracts and persists the inventory inputs of published SBOMs.
package sbomanalysis

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/gardenlinux/glvd2/internal/purl"
)

// Identifier preserves the identifiers used by the vendored inclusion resolver.
type Identifier struct {
	PURL string `json:"purl,omitempty"`
	CPE  string `json:"cpe,omitempty"`
}

// Inclusion relates vendored identifiers to a source package identity PURL.
type Inclusion struct {
	SourcePackagePURL string       `json:"source_package_purl"`
	Identifiers       []Identifier `json:"identifiers"`
}

const skipFIPSFlavor = "fips-flavor-temporarily-excluded"

// Analysis contains consumer inputs or an explicit exclusion with published provenance.
type Analysis struct {
	SkipReason     string              `json:"skip_reason,omitempty"`
	Release        string              `json:"release"`
	Asset          github.ReleaseAsset `json:"asset"`
	Flavor         string              `json:"flavor"`
	SourcePackages []SourcePackage     `json:"source_packages"`
	Vendored       []Inclusion         `json:"vendored,omitempty"`
}

// Packages returns the source-resolved inputs for identity, version and flavor inventories.
func (a Analysis) Packages() []packages.Package {
	result := make([]packages.Package, 0, len(a.SourcePackages))

	for _, sourcePkg := range a.SourcePackages {
		result = append(result, sourcePkg.Package())
	}

	return result
}

// VendoredGroups returns the input expected by the existing vendored resolver.
func (a Analysis) VendoredGroups() ([]packages.ShippedBy, error) {
	groups := make([]packages.ShippedBy, 0, len(a.Vendored))

	for _, inclusion := range a.Vendored {
		name, err := purl.NameOf(inclusion.SourcePackagePURL)
		if err != nil {
			return nil, err
		}

		namespace, err := purl.NamespaceOf(inclusion.SourcePackagePURL)
		if err != nil {
			return nil, err
		}

		group := packages.ShippedBy{Target: packages.Package{Source: name, Namespace: namespace}}
		for _, id := range inclusion.Identifiers {
			group.Children = append(group.Children, packages.VendoredComponent{PURL: id.PURL, CPE: id.CPE})
		}

		groups = append(groups, group)
	}

	return groups, nil
}

// Extract resolves and deduplicates one BOM before the next asset is fetched.
func Extract(ctx context.Context, release string, asset github.ReleaseAsset, bom *cdx.BOM) (Analysis, error) {
	a := Analysis{Release: release, Asset: asset}

	if err := ctx.Err(); err != nil {
		return a, err
	}

	if bom == nil || bom.Metadata == nil || bom.Metadata.Component == nil {
		return a, errors.New("missing SBOM metadata component")
	}

	component := bom.Metadata.Component
	if component.Version != release {
		return a, fmt.Errorf("SBOM release %q differs from %q", component.Version, release)
	}

	flavorCount := 0
	if component.Properties != nil {
		for _, property := range *component.Properties {
			if property.Name == "cname" { // "cname" is the SBOM property name.
				flavorCount++
				a.Flavor = property.Value
			}
		}
	}

	if flavorCount != 1 {
		return a, errors.New("SBOM must have exactly one cname property")
	}

	if err := validateFlavor(a.Flavor); err != nil {
		return a, err
	}

	if isFIPSFlavor(a.Flavor) {
		a.SkipReason = skipFIPSFlavor
		_, err := validateAnalysis(ctx, a)

		return a, err
	}

	pkgs, err := packages.PackageListFromSBOM(bom)
	if err != nil {
		return a, fmt.Errorf("extracting packages: %w", err)
	}

	for _, pkg := range pkgs {
		if err = ctx.Err(); err != nil {
			return a, err
		}

		if err = validateVersion(pkg.Version); err != nil {
			return a, fmt.Errorf("validating version for %s: %w", pkg.Name, err)
		}

		a.SourcePackages = append(
			a.SourcePackages,
			SourcePackage{Name: pkg.Source, Namespace: pkg.Namespace, Version: pkg.SourceVersion},
		)
	}

	slices.SortFunc(a.SourcePackages, compareSourcePackages)
	a.SourcePackages = slices.Compact(a.SourcePackages)

	groups, err := packages.VendoredFromSBOM(bom)
	if err != nil {
		return a, fmt.Errorf("extracting vendored groups: %w", err)
	}

	bySourcePkg := make(map[string][]Identifier)
	for _, group := range groups {
		if err = ctx.Err(); err != nil {
			return a, err
		}

		sourcePkgPURL, identityErr := group.Target.IdentityPURL()
		if identityErr != nil {
			return a, identityErr
		}

		for _, child := range group.Children {
			if child.PURL != "" || child.CPE != "" {
				bySourcePkg[sourcePkgPURL] = append(
					bySourcePkg[sourcePkgPURL],
					Identifier{PURL: child.PURL, CPE: child.CPE},
				)
			}
		}
	}

	for sourcePkgPURL, ids := range bySourcePkg {
		slices.SortFunc(ids, compareIdentifiers)
		a.Vendored = append(a.Vendored, Inclusion{SourcePackagePURL: sourcePkgPURL, Identifiers: slices.Compact(ids)})
	}

	slices.SortFunc(
		a.Vendored,
		func(a, b Inclusion) int { return strings.Compare(a.SourcePackagePURL, b.SourcePackagePURL) },
	)

	if _, err = validateAnalysis(ctx, a); err != nil {
		return a, err
	}

	return a, nil
}

func isFIPSFlavor(flavor string) bool {
	return strings.Contains(strings.ToLower(flavor), "fips")
}

func compareSourcePackages(a, b SourcePackage) int {
	return cmp.Or(
		strings.Compare(a.Namespace, b.Namespace),
		strings.Compare(a.Name, b.Name),
		strings.Compare(a.Version, b.Version),
	)
}

func compareIdentifiers(a, b Identifier) int {
	return cmp.Or(strings.Compare(a.PURL, b.PURL), strings.Compare(a.CPE, b.CPE))
}
