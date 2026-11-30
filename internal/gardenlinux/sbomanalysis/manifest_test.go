package sbomanalysis_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoreWritesMinimalManifestAndEnrichedAnalysis(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	s := sbomanalysis.NewStore(dir)

	a := extract(t, asset(123, "ali"), "release")

	d := discovery(a)

	_, err := s.Save(t.Context(), d, []sbomanalysis.Analysis{a}, thresholds())
	require.NoError(t, err)

	path := filepath.Join(dir, release, "analyses", "release.json")
	data, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary analysis.
	require.NoError(t, err)

	digest := sha256.Sum256(data)
	var stored struct {
		SourcePackages []string `json:"source_packages"`
	}
	require.NoError(t, json.Unmarshal(data, &stored))
	assert.Equal(t, []string{"pkg:deb/gardenlinux/foo@1.2"}, stored.SourcePackages)

	var analysis sbomanalysis.Analysis
	require.NoError(t, json.Unmarshal(data, &analysis))
	assert.Equal(t, a, analysis)

	path = filepath.Join(dir, release, "release.json")
	manifest, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary manifest.
	require.NoError(t, err)

	assert.JSONEq(t, fmt.Sprintf(`{
		"release": %q,
		"release_id": 42,
		"discovered_at": %q,
		"analyses": [{"file": "analyses/release.json", "sha256": %q}]
	}`, release, d.DiscoveredAt.Format(time.RFC3339Nano), hex.EncodeToString(digest[:])), string(manifest))
}

func TestStoreOrdersReferencesByFlavorWithoutMutatingInputs(t *testing.T) {
	t.Parallel()

	s := sbomanalysis.NewStore(t.TempDir())

	a := extract(t, asset(1, "ali"), "zulu")

	b := extract(t, asset(2, "aws"), "alpha")

	input := []sbomanalysis.Analysis{a, b}
	m, err := s.Save(t.Context(), discovery(a, b), input, thresholds())
	require.NoError(t, err)

	assert.Equal(t, []sbomanalysis.Analysis{a, b}, input)
	require.Len(t, m.Analyses, 2)
	assert.Equal(t, "analyses/alpha.json", m.Analyses[0].File)
	assert.Equal(t, "analyses/zulu.json", m.Analyses[1].File)

	_, analyses, err := s.Load(t.Context(), release, thresholds())
	require.NoError(t, err)

	assert.Equal(t, []sbomanalysis.Analysis{b, a}, analyses)
}

func TestStoreWritesExplicitEmptyAnalyses(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s := sbomanalysis.NewStore(dir)
	_, err := s.Save(t.Context(), discovery(), nil, thresholds())
	require.NoError(t, err)

	path := filepath.Join(dir, release, "release.json")
	data, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary manifest.
	require.NoError(t, err)

	var m struct {
		Analyses json.RawMessage `json:"analyses"`
	}
	require.NoError(t, json.Unmarshal(data, &m))

	assert.JSONEq(t, `[]`, string(m.Analyses))
}

func TestStoreRejectsUnsafeAnalysisReferences(t *testing.T) {
	t.Parallel()

	for _, file := range []string{
		"../ali.json", "analyses/../ali.json", "/analyses/ali.json", "analyses/ali/child.json",
		"analyses/ali", "ali.json", "analyses//ali.json", `analyses\ali.json`,
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			s := sbomanalysis.NewStore(dir)

			a := extract(t, asset(1, "ali"), "ali")

			_, err := s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
			require.NoError(t, err)

			rewriteManifest(
				t,
				filepath.Join(dir, release),
				func(m *sbomanalysis.Manifest) { m.Analyses[0].File = file },
			)

			_, _, err = s.Load(t.Context(), release, thresholds())
			require.Error(t, err)
			assert.NotErrorIs(t, err, sbomanalysis.ErrNotFound)
		})
	}
}
