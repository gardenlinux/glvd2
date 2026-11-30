package shippedversions_test

import (
	"context"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/shippedversions"
	"github.com/stretchr/testify/require"
)

func TestAnalysisThresholdDoesNotWeakenFallbackSafeguard(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(
		shippedversions.WithSBOMMinPerRelease(1),
		shippedversions.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			return []packages.Package{{Source: "foo", SourceVersion: "1.0", Namespace: "debian"}}, nil
		}),
	)
	require.NoError(t, s.AddAnalysis(sbomanalysis.Analysis{
		Release:        "2150.17.0",
		SourcePackages: []sbomanalysis.SourcePackage{{Name: "foo", Version: "1.0", Namespace: "debian"}},
	}))
	_, err := s.Result()
	require.NoError(t, err)

	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.1"))
	_, err = s.Result()
	require.ErrorIs(t, err, shippedversions.ErrBelowThreshold)
}

func TestAnalysisThresholdDoesNotRaiseFallbackSafeguard(t *testing.T) {
	t.Parallel()

	s := shippedversions.NewAccumulator(
		shippedversions.WithSBOMMinPerRelease(200),
		shippedversions.WithMinPerRelease(1),
		shippedversions.WithInReleaseFetch(func(context.Context, string) ([]packages.Package, error) {
			return []packages.Package{{Source: "foo", SourceVersion: "1.0", Namespace: "debian"}}, nil
		}),
	)
	require.NoError(t, s.MissingSBOMSet(t.Context(), "1877.1"))

	_, err := s.Result()
	require.NoError(t, err)
}
