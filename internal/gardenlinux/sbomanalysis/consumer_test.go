package sbomanalysis_test

import (
	"context"
	"errors"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingConsumer struct {
	analyses []sbomanalysis.Analysis
	missing  []string
	err      error
}

func (c *recordingConsumer) AddAnalysis(a sbomanalysis.Analysis) error {
	c.analyses = append(c.analyses, a)

	return c.err
}

func (c *recordingConsumer) MissingSBOMSet(_ context.Context, release string) error {
	c.missing = append(c.missing, release)

	return c.err
}

func TestFeedDeliversEachAnalysisOnceToEveryConsumer(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(t.TempDir())
	a := extract(t, asset(1, "ali"), "zulu")
	b := extract(t, asset(2, "aws"), "alpha")

	discoveries, fetches := 0, 0
	discover := func(context.Context, string) (github.ReleaseAssets, error) {
		discoveries++
		return discovery(a, b), nil
	}
	fetch := func(_ context.Context, input github.ReleaseAsset) (*cdx.BOM, error) {
		fetches++
		if input == a.Asset {
			return fixture(a.Flavor), nil
		}

		return fixture(b.Flavor), nil
	}

	for range 2 {
		first, second := &recordingConsumer{}, &recordingConsumer{}

		err := sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch, first, second)
		require.NoError(t, err)

		assert.Equal(t, []sbomanalysis.Analysis{b, a}, first.analyses)
		assert.Equal(t, first.analyses, second.analyses)
		assert.Empty(t, first.missing)
		assert.Empty(t, second.missing)
	}

	assert.Equal(t, 1, discoveries)
	assert.Equal(t, 2, fetches, "fetch each asset once regardless of consumer count or reuse")
}

func TestFeedForwardsConsumerErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		fallback bool
		stored   bool
	}{
		{"fresh analysis", false, false},
		{"stored analysis", false, true},
		{"fresh fallback", true, false},
		{"stored fallback", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := sbomanalysis.NewStore(t.TempDir())
			var analyses []sbomanalysis.Analysis
			if !tt.fallback {
				analyses = append(analyses, extract(t, asset(1, "ali"), "ali"))
			}

			d := discovery(analyses...)
			if tt.stored {
				_, err := s.Save(t.Context(), d, analyses, thresholds())
				require.NoError(t, err)
			}

			discover := func(context.Context, string) (github.ReleaseAssets, error) { return d, nil }
			fetch := func(context.Context, github.ReleaseAsset) (*cdx.BOM, error) { return fixture("ali"), nil }
			consumerErr := errors.New("consumer failed")

			first := &recordingConsumer{err: consumerErr}
			second := &recordingConsumer{}

			err := sbomanalysis.Feed(t.Context(), s, []string{release}, thresholds(), discover, fetch, first, second)
			require.ErrorIs(t, err, consumerErr)
			assert.Empty(t, second.analyses, "stop delivery at the failing consumer")
			assert.Empty(t, second.missing)
			if tt.fallback {
				assert.Equal(t, []string{release}, first.missing)
				assert.Empty(t, first.analyses)
			} else {
				assert.Equal(t, analyses, first.analyses)
				assert.Empty(t, first.missing)
			}
		})
	}
}
