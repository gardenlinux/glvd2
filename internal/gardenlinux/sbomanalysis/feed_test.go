package sbomanalysis_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/flavorinventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/inventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/shippedversions"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/vendormap"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/gardenlinux/glvd2/internal/glmap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type outputs struct {
	inventory []string
	versions  map[string][]string
	flavors   flavorinventory.Record
	vendored  []glmap.AuditEntry
}

func consumers() (
	*inventory.Accumulator,
	*shippedversions.Accumulator,
	*flavorinventory.Accumulator,
	*vendormap.Accumulator,
) {
	return inventory.NewAccumulator(inventory.WithMinPURLs(1)),
		shippedversions.NewAccumulator(shippedversions.WithMinPerRelease(1), shippedversions.WithSBOMMinPerRelease(1)),
		flavorinventory.NewAccumulator(), vendormap.NewAccumulator()
}

func results(
	t *testing.T,
	i *inventory.Accumulator,
	v *shippedversions.Accumulator,
	f *flavorinventory.Accumulator,
	m *vendormap.Accumulator,
) outputs {
	t.Helper()

	inv, err := i.Result()
	require.NoError(t, err)

	versions, err := v.Result()
	require.NoError(t, err)

	mapping, err := m.Result()
	require.NoError(t, err)

	return outputs{
		inventory: inv.AuditEntries(),
		versions:  versions.AuditEntries(),
		flavors:   f.Result().Record(),
		vendored:  mapping.AuditEntries(),
	}
}

func TestFeedFreshAndStoredProduceExpectedInventories(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "store")

	s := sbomanalysis.NewStore(dir)

	a := asset(1, "ali")
	b := asset(2, "aws")

	calls := 0

	discover := func(context.Context, string) (github.ReleaseAssets, error) {
		calls++
		return github.ReleaseAssets{
			ReleaseID:    42,
			Tag:          release,
			Assets:       []github.ReleaseAsset{a, b},
			DiscoveredAt: time.Now().UTC(),
		}, nil
	}

	fetch := func(_ context.Context, input github.ReleaseAsset) (*cdx.BOM, error) {
		calls++
		return fixture(input.Name + "-amd64-" + release), nil
	}

	i, v, f, m := consumers()

	err := sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch, i, v, f, m)
	require.NoError(t, err)

	assert.Equal(t, 3, calls)

	fresh := results(t, i, v, f, m)

	assert.Equal(t, outputs{
		inventory: []string{"pkg:deb/gardenlinux/foo"},
		versions:  map[string][]string{release: {"pkg:deb/gardenlinux/foo@1.2"}},
		flavors: flavorinventory.Record{Releases: []flavorinventory.ReleaseEntry{{
			Release: release,
			Flavors: map[string][]string{
				"ali.sbom-amd64-" + release: {"pkg:deb/gardenlinux/foo"},
				"aws.sbom-amd64-" + release: {"pkg:deb/gardenlinux/foo"},
			},
		}}},
		vendored: []glmap.AuditEntry{
			{Identifier: "cpe|example|module", Targets: []string{"pkg:deb/gardenlinux/foo"}},
			{Identifier: "purl|pkg:golang/example.com/module", Targets: []string{"pkg:deb/gardenlinux/foo"}},
		},
	}, fresh)

	i, v, f, m = consumers()

	err = sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch, i, v, f, m)
	require.NoError(t, err)

	assert.Equal(t, 3, calls, "reuse makes no discovery or download requests")
	assert.Equal(t, fresh, results(t, i, v, f, m))

	require.NoError(t, os.RemoveAll(filepath.Join(dir, release)))

	err = sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch)
	require.NoError(t, err)

	assert.Equal(t, 6, calls, "manual invalidation triggers full discovery")
}

func TestFeedZeroSBOMPersistsExplicitFallback(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	discoveries := 0
	fallbackCalls := 0

	discover := func(context.Context, string) (github.ReleaseAssets, error) {
		discoveries++
		return discovery(), nil
	}

	fetch := func(context.Context, github.ReleaseAsset) (*cdx.BOM, error) {
		t.Error("zero assets must not fetch")
		return nil, errors.New("unexpected fetch")
	}

	fetchInRelease := func(context.Context, string) ([]packages.Package, error) {
		fallbackCalls++
		return []packages.Package{{Source: "foo", SourceVersion: "1.2", Namespace: "gardenlinux"}}, nil
	}

	for range 2 {
		i := inventory.NewAccumulator(inventory.WithMinPURLs(1), inventory.WithInReleaseFetch(fetchInRelease))
		v := shippedversions.NewAccumulator(
			shippedversions.WithMinPerRelease(1),
			shippedversions.WithInReleaseFetch(fetchInRelease),
		)
		f := flavorinventory.NewAccumulator()
		m := vendormap.NewAccumulator()
		c := sbomanalysis.Thresholds{MinFlavors: 50, MinSourcePackagesPerFlavor: 50, MinSourcePackagesPerRelease: 100}

		err := sbomanalysis.Feed(t.Context(), s, []string{release}, c, discover, fetch, i, v, f, m)
		require.NoError(t, err)

		result := results(t, i, v, f, m)
		assert.Empty(t, result.flavors.Releases)
		assert.Equal(t, []string{"pkg:deb/gardenlinux/foo"}, result.inventory)
	}

	assert.Equal(t, 1, discoveries)
	assert.Equal(t, 4, fallbackCalls)
}

func TestFeedProcessingFailuresNeverPersistsSnapshot(t *testing.T) {
	t.Parallel()

	for _, failure := range []string{"discovery", "download", "extraction", "threshold", "cancellation"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "store")

			s := sbomanalysis.NewStore(dir)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			d := discovery(extract(t, asset(1, "ali"), "ali"), extract(t, asset(2, "aws"), "aws"))

			discover := func(context.Context, string) (github.ReleaseAssets, error) {
				if failure == "discovery" {
					return github.ReleaseAssets{}, errors.New("API failure")
				}
				return d, nil
			}

			fetch := func(_ context.Context, a github.ReleaseAsset) (*cdx.BOM, error) {
				if a.ID == 2 {
					switch failure {
					case "download":
						return nil, errors.New("download failed")
					case "extraction":
						return &cdx.BOM{}, nil
					case "cancellation":
						cancel()
					}
				}
				return fixture(a.Name), nil
			}

			c := thresholds()
			if failure == "threshold" {
				c.MinSourcePackagesPerRelease = 2
			}

			err := sbomanalysis.Feed(ctx, s, []string{release}, c, discover, fetch)
			require.Error(t, err)

			_, _, err = s.Load(t.Context(), release, thresholds())
			require.ErrorIs(t, err, sbomanalysis.ErrNotFound)
		})
	}
}

func TestFeedExtractsBeforeFetchingNextAsset(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	d := discovery(extract(t, asset(1, "ali"), "ali"), extract(t, asset(2, "aws"), "aws"))

	discover := func(context.Context, string) (github.ReleaseAssets, error) { return d, nil }

	calls := 0

	fetch := func(context.Context, github.ReleaseAsset) (*cdx.BOM, error) {
		calls++

		return &cdx.BOM{}, nil
	}

	err := sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch)

	require.Error(t, err)
	assert.Equal(t, 1, calls, "the first invalid BOM must stop processing before another download")
}

func TestFeedCorruptionDoesNotRediscover(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "store")

	s := sbomanalysis.NewStore(dir)

	a := extract(t, asset(1, "ali"), "ali")

	_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
	require.NoError(t, err)

	require.NoError(t, os.Remove(filepath.Join(dir, release, "analyses", a.Flavor+".json")))

	discover := func(context.Context, string) (github.ReleaseAssets, error) {
		t.Error("corruption must not rediscover")
		return discovery(), nil
	}

	err = sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, nil)
	require.Error(t, err)
}

func TestFeedRetainedHistoryDoesNotExtendSelectedReleases(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	_, err := s.Save(t.Context(), discovery(), nil, thresholds())
	require.NoError(t, err)

	i := inventory.NewAccumulator(
		inventory.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			t.Error("unselected releases must not reach consumers")

			return nil, errors.New("unexpected fallback")
		}),
	)

	err = sbomanalysis.Feed(t.Context(), s, nil, thresholds(), nil, nil, i)
	require.NoError(t, err)
}

// TestFeedOnlyPublishedAliAMD64DefinesFlavorCoverage checks that a release's flavor
// coverage is defined solely by its published SBOM assets. With a single discovered
// asset, the release covers exactly the one flavor extracted from that SBOM.
func TestFeedOnlyPublishedAliAMD64DefinesFlavorCoverage(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(filepath.Join(t.TempDir(), "store"))

	a := asset(1, "ali-gardener_prod-amd64")

	discover := func(context.Context, string) (github.ReleaseAssets, error) {
		return github.ReleaseAssets{
			ReleaseID:    42,
			Tag:          release,
			Assets:       []github.ReleaseAsset{a},
			DiscoveredAt: time.Now().UTC(),
		}, nil
	}

	fetched := false
	fetch := func(_ context.Context, input github.ReleaseAsset) (*cdx.BOM, error) {
		assert.Equal(t, a, input)
		require.False(t, fetched)
		fetched = true

		return fixture("ali-gardener_prod-amd64-" + release), nil
	}

	f := flavorinventory.NewAccumulator()

	err := sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch, f)
	require.NoError(t, err)

	assert.Equal(t, []string{"ali-gardener_prod-amd64-" + release}, f.Result().Flavors(release))
}
