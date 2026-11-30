package inventory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/inventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// contains queries the set and fails the test if the PURL cannot be parsed.
func contains(t *testing.T, set inventory.Set, canonicalPURL string) bool {
	t.Helper()

	ok, err := set.Contains(canonicalPURL)
	require.NoError(t, err)

	return ok
}

func TestAccumulator_TwoInventoryItems(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(inventory.WithMinPURLs(1))
	err := s.AddAnalysis(sbomanalysis.Analysis{SourcePackages: []sbomanalysis.SourcePackage{
		{Name: "glibc", Namespace: "gardenlinux", Version: "2.31-13"},
		{Name: "openssl", Namespace: "debian", Version: "3.0.11-1"},
	}})
	require.NoError(t, err)

	set, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, 2, set.Len())
	assert.True(t, contains(t, set, "pkg:deb/debian/glibc"), "debian query hits gardenlinux-stored source")
	assert.True(t, contains(t, set, "pkg:deb/gardenlinux/glibc"), "gardenlinux query hits gardenlinux-stored source")
	assert.True(t, contains(t, set, "pkg:deb/debian/openssl"), "debian query hits debian-stored source")
	assert.True(t, contains(t, set, "pkg:deb/gardenlinux/openssl"), "gardenlinux query hits debian-stored source")
	assert.False(t, contains(t, set, "pkg:deb/debian/wayland"), "unshipped source must be a miss")
	assert.False(t, contains(t, set, "pkg:deb/gardenlinux/wayland"), "unshipped source must be a miss")
}

func TestContains_ContainsWithInvalidPURLReturnsError(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(inventory.WithMinPURLs(1))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{SourcePackages: []sbomanalysis.SourcePackage{
		{Name: "glibc", Namespace: "debian", Version: "2.31-13"},
	}}))
	set, err := s.Result()
	require.NoError(t, err)

	ok, err := set.Contains("not-a-purl")
	require.Error(t, err)
	assert.False(t, ok)
}

func TestAccumulator_HardFailsOnEmptyAnalysisSource(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(inventory.WithMinPURLs(1))
	err := s.AddAnalysis(
		sbomanalysis.Analysis{SourcePackages: []sbomanalysis.SourcePackage{{Namespace: "debian", Version: "1.0"}}},
	)

	require.ErrorIs(t, err, inventory.ErrEmptySource)
}

func TestAccumulator_FallsBackToInReleaseOnMissingSBOMSet(t *testing.T) {
	t.Parallel()

	inRelPkgs := []packages.Package{
		{Name: "libc6", Source: "glibc"},
		{Name: "bash", Source: "bash"},
	}

	var gotVersion string
	s := inventory.NewAccumulator(
		inventory.WithMinPURLs(1),
		inventory.WithInReleaseFetch(func(_ context.Context, v string) ([]packages.Package, error) {
			gotVersion = v
			return inRelPkgs, nil
		}),
	)
	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.3"))

	set, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, "1877.3", gotVersion, "right fallback version used")
	assert.True(t, contains(t, set, "pkg:deb/debian/glibc"))
	assert.True(t, contains(t, set, "pkg:deb/debian/bash"))
}

func TestAccumulator_UnionsAcrossAnalyses(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(inventory.WithMinPURLs(1))
	for _, a := range []sbomanalysis.Analysis{
		{Release: "1877.3", Flavor: "kvm", SourcePackages: []sbomanalysis.SourcePackage{
			{Name: "glibc", Namespace: "debian", Version: "2.31-13"},
		}},
		{Release: "1877.3", Flavor: "metal", SourcePackages: []sbomanalysis.SourcePackage{
			{Name: "openssl", Namespace: "debian", Version: "3.0.11-1"},
		}},
		{Release: "2150.8.1", Flavor: "kvm", SourcePackages: []sbomanalysis.SourcePackage{
			{Name: "glibc", Namespace: "debian", Version: "2.40-1"},
		}},
	} {
		require.NoError(t, s.AddAnalysis(a))
	}

	set, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, 2, set.Len(), "duplicate identities dedupe across flavors, releases, and versions")
	assert.True(t, contains(t, set, "pkg:deb/debian/glibc"))
	assert.True(t, contains(t, set, "pkg:deb/debian/openssl"))
}

func TestAccumulator_MixedAnalysisAndInRelease(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(
		inventory.WithMinPURLs(1),
		inventory.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			return []packages.Package{{Name: "bash", Source: "bash"}}, nil
		}),
	)
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "1877.3",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
	}))
	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.1"))

	set, err := s.Result()
	require.NoError(t, err)

	assert.Equal(t, 2, set.Len())
	assert.True(t, contains(t, set, "pkg:deb/debian/glibc"), "from analyzed release")
	assert.True(t, contains(t, set, "pkg:deb/debian/bash"), "from InRelease fallback")
}

func TestAccumulator_HardFailsOnEmptyInReleaseSource(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(
		inventory.WithMinPURLs(1),
		inventory.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			return []packages.Package{{Name: "libc6", Source: ""}}, nil
		}),
	)
	err := s.MissingSBOMSet(t.Context(), "1877.0")

	require.ErrorIs(t, err, inventory.ErrEmptySource)
}

func TestAccumulator_HardFailsOnInReleaseFetchError(t *testing.T) {
	t.Parallel()

	fetchErr := errors.New("pool unreachable")
	s := inventory.NewAccumulator(
		inventory.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			return nil, fetchErr
		}),
	)
	err := s.MissingSBOMSet(t.Context(), "1877.0")

	require.ErrorIs(t, err, fetchErr)
}

func TestAccumulator_HardFailsBelowThreshold(t *testing.T) {
	t.Parallel()

	s := inventory.NewAccumulator(inventory.WithMinPURLs(100))
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{SourcePackages: []sbomanalysis.SourcePackage{
		{Name: "glibc", Namespace: "debian", Version: "2.31-13"},
	}}))

	_, err := s.Result()
	require.ErrorIs(t, err, inventory.ErrBelowThreshold)
}

func TestAccumulator_HardFailsOnEmptyInventory(t *testing.T) {
	t.Parallel()

	_, err := inventory.NewAccumulator().Result()
	require.ErrorIs(t, err, inventory.ErrBelowThreshold)
}
