package sbomanalysis_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func thresholds() sbomanalysis.Thresholds {
	return sbomanalysis.Thresholds{MinFlavors: 1, MinSourcePackagesPerFlavor: 1, MinSourcePackagesPerRelease: 1}
}

func discovery(analyses ...sbomanalysis.Analysis) github.ReleaseAssets {
	d := github.ReleaseAssets{
		ReleaseID:    42,
		Tag:          release,
		DiscoveredAt: time.Now().UTC(),
	}

	for _, a := range analyses {
		d.Assets = append(d.Assets, a.Asset)
	}

	return d
}

func TestStoreRoundTripAndImmutability(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "store")

	s := sbomanalysis.NewStore(dir)
	a := extract(t, asset(1, "ali"), "ali-amd64-"+release)
	m, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.NoError(t, err)

	loaded, analyses, err := s.Load(t.Context(), release, thresholds())
	require.NoError(t, err)

	assert.Equal(t, m, loaded)
	assert.Equal(t, []sbomanalysis.Analysis{a}, analyses)

	_, err = s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.Error(t, err)

	after, _, err := s.Load(t.Context(), release, thresholds())
	require.NoError(t, err)

	assert.Equal(t, m, after)

	files, err := os.ReadDir(filepath.Dir(dir))
	require.NoError(t, err)

	require.Len(t, files, 1, "no staging directories remain")
}

func TestStoreThresholdsAndStructuralValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*sbomanalysis.Analysis, *sbomanalysis.Thresholds)
		want   error
	}{
		{"exact boundary", func(_ *sbomanalysis.Analysis, _ *sbomanalysis.Thresholds) {}, nil},
		{
			"flavor floor",
			func(_ *sbomanalysis.Analysis, c *sbomanalysis.Thresholds) { c.MinFlavors = 2 },
			sbomanalysis.ErrBelowThreshold,
		},
		{
			"flavor source package floor",
			func(_ *sbomanalysis.Analysis, c *sbomanalysis.Thresholds) { c.MinSourcePackagesPerFlavor = 2 },
			sbomanalysis.ErrBelowThreshold,
		},
		{
			"release source package floor",
			func(_ *sbomanalysis.Analysis, c *sbomanalysis.Thresholds) { c.MinSourcePackagesPerRelease = 2 },
			sbomanalysis.ErrBelowThreshold,
		},
		{
			"zero threshold",
			func(_ *sbomanalysis.Analysis, c *sbomanalysis.Thresholds) { c.MinFlavors = 0 },
			errors.New("invalid"),
		},
		{
			"invalid source",
			func(a *sbomanalysis.Analysis, _ *sbomanalysis.Thresholds) { a.SourcePackages[0].Name = "../bad" },
			errors.New("invalid"),
		},
		{
			"invalid source version",
			func(a *sbomanalysis.Analysis, _ *sbomanalysis.Thresholds) {
				a.SourcePackages[0].Version = "bad version"
			},
			errors.New("invalid"),
		},
		{"duplicate source", func(a *sbomanalysis.Analysis, _ *sbomanalysis.Thresholds) {
			a.SourcePackages = append(a.SourcePackages, a.SourcePackages[0])
		}, errors.New("invalid")},
		{"namespace variants count once", func(a *sbomanalysis.Analysis, c *sbomanalysis.Thresholds) {
			other := a.SourcePackages[0]
			other.Namespace = "debian"
			a.SourcePackages = append([]sbomanalysis.SourcePackage{other}, a.SourcePackages...)
			c.MinSourcePackagesPerFlavor = 2
		}, sbomanalysis.ErrBelowThreshold},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "store")

			s := sbomanalysis.NewStore(dir)
			a := extract(t, asset(1, "ali"), "ali-amd64-"+release)
			c := thresholds()
			tt.mutate(&a, &c)

			_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, c)

			if tt.want == nil {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			if errors.Is(tt.want, sbomanalysis.ErrBelowThreshold) {
				require.ErrorIs(t, err, tt.want)
			}

			_, statErr := os.Stat(filepath.Join(dir, release))
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestStoreRejectsDuplicateFlavorAndConflictingVersions(t *testing.T) {
	t.Parallel()

	for _, duplicateFlavor := range []bool{true, false} {
		t.Run(
			map[bool]string{true: "duplicate flavor", false: "conflicting versions"}[duplicateFlavor],

			func(t *testing.T) {
				t.Parallel()

				s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))
				a := extract(t, asset(1, "ali"), "ali-amd64-"+release)
				b := extract(t, asset(2, "aws"), "aws-arm64-"+release)

				if duplicateFlavor {
					b.Flavor = a.Flavor
				} else {
					b.SourcePackages[0].Version = "2.0"
				}

				_, err := s.Save(t.Context(), discovery(a, b), []sbomanalysis.Analysis{a, b}, thresholds())
				require.Error(t, err)

				if !duplicateFlavor {
					require.ErrorIs(t, err, sbomanalysis.ErrMultipleVersions)
				}
			},
		)
	}
}

func TestStoredIntegrityFailuresNeverMeanNotFound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{
			"missing manifest",
			func(t *testing.T, dir string) {
				t.Helper()

				require.NoError(t, os.Remove(filepath.Join(dir, "release.json")))
			},
		},
		{
			"missing analysis",
			func(t *testing.T, dir string) {
				t.Helper()

				require.NoError(t, os.Remove(filepath.Join(dir, "analyses", "ali-amd64-"+release+".json")))
			},
		},
		{"corrupt manifest", func(t *testing.T, dir string) {
			t.Helper()

			require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte("bad"), 0o600))
		}},
		{"corrupt analysis", func(t *testing.T, dir string) {
			t.Helper()

			require.NoError(
				t,
				os.WriteFile(filepath.Join(dir, "analyses", "ali-amd64-"+release+".json"), []byte("bad"), 0o600),
			)
		}},
		{"unsafe reference", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.Analyses[0].File = "../1.json" })
		}},
		{"missing references", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.Analyses = nil })
		}},
		{"duplicate reference", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.Analyses = append(m.Analyses, m.Analyses[0]) })
		}},
		{"cname mismatch", func(t *testing.T, dir string) {
			t.Helper()

			require.NoError(t, os.Rename(
				filepath.Join(dir, "analyses", "ali-amd64-"+release+".json"),
				filepath.Join(dir, "analyses", "other.json"),
			))

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.Analyses[0].File = "analyses/other.json" })
		}},
		{"release mismatch", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.Release = "1877.1" })
		}},
		{"missing release ID", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.ReleaseID = 0 })
		}},
		{"missing discovery time", func(t *testing.T, dir string) {
			t.Helper()

			rewriteManifest(t, dir, func(m *sbomanalysis.Manifest) { m.DiscoveredAt = time.Time{} })
		}},
		{"symlink analysis", func(t *testing.T, dir string) {
			t.Helper()

			path := filepath.Join(dir, "analyses", "ali-amd64-"+release+".json")

			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink("../release.json", path))
		}},
		{"symlink analyses directory", func(t *testing.T, dir string) {
			t.Helper()

			path := filepath.Join(dir, "analyses")

			require.NoError(t, os.Rename(path, filepath.Join(dir, "moved")))
			require.NoError(t, os.Symlink("moved", path))
		}},
		{"valid checksum invalid record", func(t *testing.T, dir string) {
			t.Helper()

			path := filepath.Join(dir, "analyses", "ali-amd64-"+release+".json")

			data, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary fixture.
			require.NoError(t, err)

			var a sbomanalysis.Analysis

			require.NoError(t, json.Unmarshal(data, &a))
			a.Release = "1877.1"

			data, err = json.Marshal(a)
			require.NoError(t, err)

			require.NoError(t, os.WriteFile(path, data, 0o600))

			sum := sha256.Sum256(data)
			rewriteManifest(
				t,
				dir,
				func(m *sbomanalysis.Manifest) { m.Analyses[0].SHA256 = hex.EncodeToString(sum[:]) },
			)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "store")
			s := sbomanalysis.NewStore(dir)
			a := extract(t, asset(1, "ali"), "ali-amd64-"+release)

			_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
			require.NoError(t, err)

			tt.mutate(t, filepath.Join(dir, release))

			_, _, err = s.Load(t.Context(), release, thresholds())
			require.Error(t, err)

			assert.NotErrorIs(t, err, sbomanalysis.ErrNotFound)
		})
	}
}

func rewriteManifest(t *testing.T, dir string, mutate func(*sbomanalysis.Manifest)) {
	t.Helper()

	path := filepath.Join(dir, "release.json")
	data, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary manifest.
	require.NoError(t, err)

	var m sbomanalysis.Manifest
	require.NoError(t, json.Unmarshal(data, &m))

	mutate(&m)

	data, err = json.Marshal(m)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func TestStoreRechecksThresholdsOnReuse(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	a := extract(t, asset(1, "ali"), "ali-amd64-"+release)

	_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.NoError(t, err)

	c := thresholds()
	c.MinFlavors = 2

	_, _, err = s.Load(t.Context(), release, c)

	require.ErrorIs(t, err, sbomanalysis.ErrBelowThreshold)
}

func TestStoreCancellationAndFilesystemErrors(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "file")

	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))

	s := sbomanalysis.NewStore(dir)

	a := extract(t, asset(1, "ali"), "ali-amd64-"+release)

	_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.Error(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	s = sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	_, err = s.Save(ctx, discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.ErrorIs(t, err, context.Canceled)

	_, _, err = s.Load(ctx, release, thresholds())
	require.ErrorIs(t, err, context.Canceled)

	_, _, err = s.Load(t.Context(), "../bad", thresholds())
	require.Error(t, err)
}
