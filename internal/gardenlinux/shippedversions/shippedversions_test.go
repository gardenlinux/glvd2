package shippedversions_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/shippedversions"
	"github.com/gardenlinux/glvd2/internal/purl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccumulator_AnalysisVersionedIndex(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release: "1877.3", Flavor: "kvm", SourcePackages: []sbomanalysis.SourcePackage{
			{Name: "glibc", Namespace: "gardenlinux", Version: "2.31-13"},
			{Name: "openssl", Namespace: "debian", Version: "3.0.11-1"},
		},
	}))

	idx, err := s.Result()
	require.NoError(t, err)

	versioned, shipped, err := idx.Lookup("1877.3", "pkg:deb/debian/glibc")
	require.NoError(t, err)
	assert.True(t, shipped)
	assert.Equal(t, "pkg:deb/gardenlinux/glibc@2.31-13", versioned)

	versioned, shipped, err = idx.Lookup("1877.3", "pkg:deb/debian/openssl")
	require.NoError(t, err)
	assert.True(t, shipped)
	assert.Equal(t, "pkg:deb/debian/openssl@3.0.11-1", versioned)
}

func TestLookup_NamespaceVariantTolerant(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "1877.3",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "gardenlinux", Version: "2.31-13"}},
	}))

	idx, err := s.Result()
	require.NoError(t, err)

	for _, q := range []string{"pkg:deb/debian/glibc", "pkg:deb/gardenlinux/glibc"} {
		versioned, shipped, lookupErr := idx.Lookup("1877.3", q)
		require.NoError(t, lookupErr)
		assert.True(t, shipped, "query %q must hit", q)
		assert.Equal(t, "pkg:deb/gardenlinux/glibc@2.31-13", versioned)
	}
}

func TestLookup_NotShipped(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "1877.3",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
	}))

	idx, err := s.Result()
	require.NoError(t, err)

	_, shipped, err := idx.Lookup("1877.3", "pkg:deb/debian/wayland")
	require.NoError(t, err)
	assert.False(t, shipped, "absent source is not shipped")

	_, shipped, err = idx.Lookup("9999.9", "pkg:deb/debian/glibc")
	require.NoError(t, err)
	assert.False(t, shipped, "absent release is not shipped")
}

func TestAccumulator_SemverReleaseKey(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "2150.8.1",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
	}))

	idx, err := s.Result()
	require.NoError(t, err)
	assert.Equal(t, []string{"2150.8.1"}, idx.Releases())

	_, shipped, err := idx.Lookup("2150.8.1", "pkg:deb/debian/glibc")
	require.NoError(t, err)
	assert.True(t, shipped)
}

func TestAccumulator_DeduplicatesSourceVersionsAcrossFlavors(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	for _, flavor := range []string{"kvm-amd64", "kvm-arm64"} {
		require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
			Release: "1877.3", Flavor: flavor,
			SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
		}))
	}

	idx, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, map[string][]string{"1877.3": {"pkg:deb/debian/glibc@2.31-13"}}, idx.AuditEntries())
}

func TestAccumulator_MultipleSourceVersionsHardFails(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release: "1877.3", Flavor: "kvm-amd64",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
	}))

	err := s.AddAnalysis(sbomanalysis.Analysis{
		Release: "1877.3", Flavor: "kvm-arm64",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "gardenlinux", Version: "2.31-14"}},
	})
	require.ErrorIs(t, err, shippedversions.ErrMultipleVersions)
}

func TestAccumulator_FallsBackToInReleaseOnMissingSBOMSet(t *testing.T) {
	t.Parallel()

	inRelPkgs := []packages.Package{
		{
			Name:          "libc6",
			Source:        "glibc",
			Version:       "2.31-13",
			SourceVersion: "2.31-13",
			Namespace:     purl.NamespaceGardenLinux,
		},
		{Name: "bash", Source: "bash", Version: "5.1-2", SourceVersion: "5.1-2", Namespace: purl.NamespaceDebian},
	}

	var gotVersion string
	s := shippedversions.NewAccumulator(
		shippedversions.WithMinPerRelease(1),
		shippedversions.WithInReleaseFetch(func(_ context.Context, v string) ([]packages.Package, error) {
			gotVersion = v
			return inRelPkgs, nil
		}),
	)
	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.3"))

	idx, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, "1877.3", gotVersion)
	versioned, shipped, err := idx.Lookup("1877.3", "pkg:deb/debian/glibc")
	require.NoError(t, err)
	assert.True(t, shipped)
	assert.Equal(t, "pkg:deb/gardenlinux/glibc@2.31-13", versioned)
}

func TestResult_HardFailsBelowAnalysisThreshold(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(shippedversions.WithSBOMMinPerRelease(100))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "1877.3",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
	}))

	_, err := s.Result()
	require.ErrorIs(t, err, shippedversions.ErrBelowThreshold)
}

func TestAccumulator_HardFailsOnInReleaseFetchError(t *testing.T) {
	t.Parallel()

	fetchErr := errors.New("storage unreachable")
	s := shippedversions.NewAccumulator(shippedversions.WithInReleaseFetch(
		func(context.Context, string) ([]packages.Package, error) {
			return nil, fetchErr
		},
	))
	err := s.MissingSBOMSet(t.Context(), "1877.3")

	require.ErrorIs(t, err, fetchErr)
}
