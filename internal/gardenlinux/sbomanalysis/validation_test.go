package sbomanalysis_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/gltest"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnalysisValidatesDebianSourceVersions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		valid   bool
	}{
		{"1.2", true},
		{"1:2.3-4+deb12u1", true},
		{"2.4.0-1gl0~bp2150", true},
		{"1.2~rc1", true},
		{"", false},
		{"not-a-version", false},
		{"1.2-", false},
		{"x:1.2", false},
		{"1.0-1:2", false},
		{"1.2/3", false},
		{"1.2 3", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()

			a := extract(t, asset(1, "ali"), "ali")
			a.SourcePackages[0].Version = tt.version
			s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

			_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())

			if tt.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestExtractionSerializationIsDeterministic(t *testing.T) {
	t.Parallel()

	bom := fixture("ali-amd64-" + release)
	*bom.Components = append(*bom.Components, gltest.DebComponent(packages.Package{Name: "bar", Version: "2.0"}))

	first, err := sbomanalysis.Extract(t.Context(), release, asset(1, "ali"), bom)
	require.NoError(t, err)

	slices.Reverse(*bom.Components)
	slices.Reverse(*(*bom.Dependencies)[0].Dependencies)

	second, err := sbomanalysis.Extract(t.Context(), release, asset(1, "ali"), bom)
	require.NoError(t, err)

	firstJSON, err := json.Marshal(first)
	require.NoError(t, err)

	secondJSON, err := json.Marshal(second)
	require.NoError(t, err)

	// Byte ordering is part of deterministic persistence.
	assert.Equal(t, firstJSON, secondJSON) //nolint:testifylint // Compare serialized bytes, not JSON equivalence.
	require.Len(t, first.SourcePackages, 2)
}

func TestExtractCollapsesBinNMUsToOneSourceVersion(t *testing.T) {
	t.Parallel()

	bom := fixture("kvm")

	pkgs := gltest.BOMFromPackages(
		packages.Package{
			Name: "libc6", Source: "glibc", Version: "2.31-13", SourceVersion: "2.31-13",
			Namespace: "debian", Architecture: "amd64",
		},
		packages.Package{
			Name: "libc6", Source: "glibc", Version: "2.31-13+b1", SourceVersion: "2.31-13",
			Namespace: "debian", Architecture: "arm64",
		},
	)

	bom.Components = pkgs.Components
	bom.Dependencies = nil

	a, err := sbomanalysis.Extract(t.Context(), release, asset(1, "kvm"), bom)
	require.NoError(t, err)

	assert.Equal(
		t,
		[]sbomanalysis.SourcePackage{{Name: "glibc", Namespace: "debian", Version: "2.31-13"}},
		a.SourcePackages,
	)
}

func TestStoreRequiresEveryDiscoveredAsset(t *testing.T) {
	t.Parallel()

	a := extract(t, asset(1, "ali"), "ali")
	b := extract(t, asset(2, "aws"), "aws")

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	_, err := s.Save(t.Context(), discovery(a, b), []sbomanalysis.Analysis{a}, thresholds())
	require.Error(t, err)

	_, _, err = s.Load(t.Context(), release, thresholds())
	require.ErrorIs(t, err, sbomanalysis.ErrNotFound)
}
