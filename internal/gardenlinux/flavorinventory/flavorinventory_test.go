package flavorinventory_test

import (
	"encoding/json"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/flavorinventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func analysis(release, flavor string, names ...string) sbomanalysis.Analysis {
	a := sbomanalysis.Analysis{Release: release, Flavor: flavor}
	for _, name := range names {
		a.SourcePackages = append(
			a.SourcePackages,
			sbomanalysis.SourcePackage{Name: name, Namespace: "gardenlinux", Version: "1.0"},
		)
	}

	return a
}

func TestRecord_PerFlavorAnalyses(t *testing.T) {
	t.Parallel()

	rel := "1877.3"
	s := flavorinventory.NewAccumulator()
	require.NoError(t, s.AddAnalysis(analysis(rel, "kvm", "glibc", "openssl")))
	require.NoError(t, s.AddAnalysis(analysis(rel, "metal", "glibc", "grub2")))

	rec := s.Result().Record()

	require.Len(t, rec.Releases, 1)
	assert.Equal(t, rel, rec.Releases[0].Release)
	assert.Equal(t, map[string][]string{
		"kvm":   {"pkg:deb/gardenlinux/glibc", "pkg:deb/gardenlinux/openssl"},
		"metal": {"pkg:deb/gardenlinux/glibc", "pkg:deb/gardenlinux/grub2"},
	}, rec.Releases[0].Flavors)
}

func TestRecord_ZeroPublishedSBOMsRecordsNoRelease(t *testing.T) {
	t.Parallel()

	s := flavorinventory.NewAccumulator()
	require.NoError(t, s.MissingSBOMSet(t.Context(), "2150.8.1"))

	rec := s.Result().Record()

	assert.Empty(t, rec.Releases, "zero published SBOMs provide no flavor membership")
}

func TestRecord_NumericReleaseOrdering(t *testing.T) {
	t.Parallel()

	s := flavorinventory.NewAccumulator()
	for _, rel := range []string{"1000.1", "99.1", "184.1"} {
		require.NoError(t, s.AddAnalysis(analysis(rel, "kvm", "glibc")))
	}

	rec := s.Result().Record()
	got := make([]string, len(rec.Releases))
	for i, r := range rec.Releases {
		got[i] = r.Release
	}

	assert.Equal(t, []string{"99.1", "184.1", "1000.1"}, got)
}

func TestRecord_StableAcrossArrivalOrder(t *testing.T) {
	t.Parallel()

	build := func(order int) flavorinventory.Inventory {
		s := flavorinventory.NewAccumulator()
		rel := "1877.3"
		if order == 0 {
			require.NoError(t, s.AddAnalysis(analysis(rel, "metal", "grub2", "glibc")))
			require.NoError(t, s.AddAnalysis(analysis(rel, "kvm", "openssl", "glibc")))
		} else {
			require.NoError(t, s.AddAnalysis(analysis(rel, "kvm", "glibc", "openssl")))
			require.NoError(t, s.AddAnalysis(analysis(rel, "metal", "glibc", "grub2")))
		}

		return s.Result()
	}

	first, err := json.Marshal(build(0).Record())
	require.NoError(t, err)
	second, err := json.Marshal(build(1).Record())
	require.NoError(t, err)

	assert.Equal(t, string(first), string(second), "same input yields identical bytes regardless of feed order")
}

func TestAccumulator_HardFailsOnInvalidSourceIdentity(t *testing.T) {
	t.Parallel()

	s := flavorinventory.NewAccumulator()
	err := s.AddAnalysis(analysis("1877.3", "kvm", ""))

	require.Error(t, err)
}

func TestInventory_Accessors(t *testing.T) {
	t.Parallel()

	s := flavorinventory.NewAccumulator()
	require.NoError(t, s.AddAnalysis(analysis("1877.3", "zlast", "glibc")))
	require.NoError(t, s.AddAnalysis(analysis("1877.3", "metal", "glibc")))
	require.NoError(t, s.AddAnalysis(analysis("1877.3", "kvm", "glibc", "openssl")))

	inv := s.Result()

	assert.True(t, inv.HasFlavors("1877.3"))
	assert.False(t, inv.HasFlavors("9999.0"))
	assert.Equal(t, []string{"1877.3"}, inv.Releases())
	assert.Equal(t, []string{"kvm", "metal", "zlast"}, inv.Flavors("1877.3"), "flavors are sorted")
	assert.Nil(t, inv.Flavors("9999.0"))
}

func TestInventory_ContainsIsNamespaceTolerant(t *testing.T) {
	t.Parallel()

	s := flavorinventory.NewAccumulator()
	require.NoError(t, s.AddAnalysis(analysis("1877.3", "kvm", "openssl")))

	inv := s.Result()

	found, err := inv.Contains("1877.3", "kvm", "pkg:deb/debian/openssl")
	require.NoError(t, err)
	assert.True(t, found)

	absent, err := inv.Contains("1877.3", "kvm", "pkg:deb/gardenlinux/glibc")
	require.NoError(t, err)
	assert.False(t, absent)

	missing, err := inv.Contains("9999.0", "kvm", "pkg:deb/gardenlinux/openssl")
	require.NoError(t, err)
	assert.False(t, missing)
}
