package presentation_test

import (
	"path/filepath"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/flavorinventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/gltest"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRendererUsesExtractedFlavorForFlavorLabelsAndLinks(t *testing.T) {
	t.Parallel()

	const release = "2150.17.0"
	const flavor = "ali-gardener_prod-amd64-2150.17.0"

	bom := gltest.BOMFromPackages(packages.Package{Name: "libfoo", Source: "foo", Version: "1.2"})
	bom.Metadata = &cdx.Metadata{Component: &cdx.Component{
		Version:    release,
		Properties: &[]cdx.Property{{Name: "cname", Value: flavor}},
	}}

	asset := github.ReleaseAsset{ID: 1, Name: "ali.sbom", URL: "https://example.com/ali.sbom", Size: 100}

	analysis, err := sbomanalysis.Extract(t.Context(), release, asset, bom)
	require.NoError(t, err)

	s := flavorinventory.NewAccumulator()
	require.NoError(t, s.AddAnalysis(analysis))

	result := render(t, s.Result(), []string{release})
	releaseHTML := readFile(t, filepath.Join(result.OutDir, releasePath(release)))
	flavorHTML := readFile(t, filepath.Join(result.OutDir, flavorPath(release, flavor)))

	assert.Contains(t, releaseHTML, flavor)
	assert.Contains(t, releaseHTML, "flavors/"+flavor+"/index.html")
	assert.Contains(t, flavorHTML, flavor)

	assert.Equal(t, []string{flavor}, s.Result().Flavors(release))
}
