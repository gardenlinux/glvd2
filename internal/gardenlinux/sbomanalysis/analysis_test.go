package sbomanalysis_test

import (
	"context"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/gltest"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const release = "2150.17.0"

func asset(id int64, name string) github.ReleaseAsset {
	return github.ReleaseAsset{ID: id, Name: name + ".sbom", URL: "https://example.com/" + name + ".sbom", Size: 100}
}

func fixture(flavor string) *cdx.BOM {
	bom := gltest.BOM(
		cdx.Component{
			Name:       "libfoo",
			Version:    "1.2",
			PackageURL: "pkg:deb/gardenlinux/libfoo@1.2?arch=amd64&upstream=foo",
		},
		cdx.Component{
			Name:       "libfoo-extra",
			Version:    "1.2",
			PackageURL: "pkg:deb/gardenlinux/libfoo-extra@1.2?arch=amd64&upstream=foo",
		},
	)

	bom.Metadata = &cdx.Metadata{
		Component: &cdx.Component{Version: release, Properties: &[]cdx.Property{{Name: "cname", Value: flavor}}},
	}

	components := *bom.Components
	components[0].BOMRef = "deb"
	components = append(components, cdx.Component{
		BOMRef: "child", Name: "module", Type: cdx.ComponentTypeLibrary,
		PackageURL: "pkg:golang/example.com/module@v1.0.0", CPE: "cpe:2.3:a:example:module:*:*:*:*:*:*:*:*",
	})
	bom.Components = &components

	bom.Dependencies = &[]cdx.Dependency{{Ref: "deb", Dependencies: &[]string{"child", "child"}}}

	return bom
}

func extract(t *testing.T, input github.ReleaseAsset, flavor string) sbomanalysis.Analysis {
	t.Helper()

	a, err := sbomanalysis.Extract(t.Context(), release, input, fixture(flavor))
	require.NoError(t, err)

	return a
}

func TestExtractDeduplicatesConsumerInputs(t *testing.T) {
	t.Parallel()

	a := extract(t, asset(1, "ali"), "ali-gardener_prod-amd64-"+release)

	assert.Equal(t, "ali-gardener_prod-amd64-"+release, a.Flavor)
	assert.Equal(
		t,
		[]sbomanalysis.SourcePackage{{Name: "foo", Namespace: "gardenlinux", Version: "1.2"}},
		a.SourcePackages,
	)

	require.Len(t, a.Vendored, 1)
	assert.Equal(t, "pkg:deb/gardenlinux/foo", a.Vendored[0].SourcePackagePURL)

	require.Len(t, a.Vendored[0].Identifiers, 1)
	assert.Equal(t, "pkg:golang/example.com/module@v1.0.0", a.Vendored[0].Identifiers[0].PURL)
}

func TestExtractRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*cdx.BOM)
	}{
		{"missing metadata", func(b *cdx.BOM) { b.Metadata = nil }},
		{"missing cname", func(b *cdx.BOM) { b.Metadata.Component.Properties = nil }},
		{"empty cname", func(b *cdx.BOM) { (*b.Metadata.Component.Properties)[0].Value = "" }},
		{"unsafe cname", func(b *cdx.BOM) { (*b.Metadata.Component.Properties)[0].Value = "../ali" }},
		{"duplicate cname", func(b *cdx.BOM) {
			*b.Metadata.Component.Properties = append(
				*b.Metadata.Component.Properties,
				cdx.Property{Name: "cname", Value: "other"},
			)
		}},
		{"wrong release", func(b *cdx.BOM) { b.Metadata.Component.Version = "1877.1" }},
		{"invalid name", func(b *cdx.BOM) { (*b.Components)[0].Name = "Not valid" }},
		{"invalid version", func(b *cdx.BOM) {
			(*b.Components)[0].Version = "bad"
			(*b.Components)[0].PackageURL = "pkg:deb/gardenlinux/libfoo@bad"
		}},
		{"conflicting source versions", func(b *cdx.BOM) {
			(*b.Components)[1].Version = "2.0"
			(*b.Components)[1].PackageURL = "pkg:deb/gardenlinux/libfoo-extra@2.0?upstream=foo"
		}},
		{"unclassifiable component", func(b *cdx.BOM) {
			*b.Components = append(*b.Components, cdx.Component{Type: cdx.ComponentTypeLibrary, Name: "mystery"})
		}},
		{"no packages", func(b *cdx.BOM) { b.Components = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := fixture("ali-amd64-" + release)

			tt.mutate(b)

			_, err := sbomanalysis.Extract(t.Context(), release, asset(1, "ali"), b)
			require.Error(t, err)
		})
	}
}

func TestExtractCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := sbomanalysis.Extract(ctx, release, asset(1, "ali"), fixture("ali"))
	require.ErrorIs(t, err, context.Canceled)
}
