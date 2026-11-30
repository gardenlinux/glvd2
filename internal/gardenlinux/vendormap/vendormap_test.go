package vendormap_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/cvelistv5"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/vendormap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inclusion(release, source, childPURL string) sbomanalysis.Analysis {
	return sbomanalysis.Analysis{
		Release:        release,
		SourcePackages: []sbomanalysis.SourcePackage{{Name: source, Namespace: "debian", Version: "1.0"}},
		Vendored: []sbomanalysis.Inclusion{{
			SourcePackagePURL: "pkg:deb/debian/" + source,
			Identifiers:       []sbomanalysis.Identifier{{PURL: childPURL}},
		}},
	}
}

func idsFromPURL(purl string) cvelistv5.Identifiers {
	return cvelistv5.Identifiers{PackageURLs: []string{purl}}
}

func TestAccumulator_ResolvesVendoredGolangToDebSource(t *testing.T) {
	t.Parallel()

	s := vendormap.NewAccumulator()
	require.NoError(t, s.AddAnalysis(inclusion("1877.3", "containerd", "pkg:golang/golang.org/x/net@v0.23.0")))

	rules, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, []string{"pkg:deb/debian/containerd"},
		rules.Lookup(idsFromPURL("pkg:golang/golang.org/x/net@v0.23.0")))
	assert.Nil(t, rules.Lookup(idsFromPURL("pkg:golang/github.com/unrelated/x@v1.0.0")))
}

func TestAccumulator_UnionsSameDepAcrossReleases(t *testing.T) {
	t.Parallel()

	s := vendormap.NewAccumulator()
	for _, release := range []string{"1877.3", "2150.8.1"} {
		require.NoError(t, s.AddAnalysis(inclusion(release, "containerd", "pkg:golang/golang.org/x/net@v0.23.0")))
	}

	rules, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, []string{"pkg:deb/debian/containerd"},
		rules.Lookup(idsFromPURL("pkg:golang/golang.org/x/net@v0.23.0")))
}

func TestAccumulator_SameDepTwoPackagesYieldsBothTargets(t *testing.T) {
	t.Parallel()

	goPURL := "pkg:golang/github.com/shared/mod@v1.0.0"
	s := vendormap.NewAccumulator()
	require.NoError(t, s.AddAnalysis(inclusion("1877.3", "pkga", goPURL)))
	require.NoError(t, s.AddAnalysis(inclusion("1877.3", "pkgb", goPURL)))

	rules, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, []string{"pkg:deb/debian/pkga", "pkg:deb/debian/pkgb"}, rules.Lookup(idsFromPURL(goPURL)))
}

func TestAccumulator_MissingSBOMSetContributesNothing(t *testing.T) {
	t.Parallel()

	s := vendormap.NewAccumulator()
	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.10"))

	rules, err := s.Result()
	require.NoError(t, err)
	assert.Nil(t, rules.Lookup(idsFromPURL("pkg:golang/github.com/any/mod@v1.0.0")))
}
