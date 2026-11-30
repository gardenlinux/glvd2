package sbomanalysis_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlavorValidationAtInputBoundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		flavor string
		valid  bool
	}{
		{"simple", "container", true},
		{"versioned", "ali-gardener_prod-amd64-" + release, true},
		{"opaque", "Custom_1..2--arm64", true},
		{"maximum length", strings.Repeat("a", 250), true},
		{"too long", strings.Repeat("a", 251), false},
		{"empty", "", false},
		{"dot", ".", false},
		{"parent", "..", false},
		{"traversal", "../ali", false},
		{"absolute", "/ali", false},
		{"slash", "ali/amd64", false},
		{"backslash", `ali\amd64`, false},
		{"leading dot", ".ali", false},
		{"leading hyphen", "-ali", false},
		{"leading underscore", "_ali", false},
		{"leading space", " ali", false},
		{"trailing space", "ali ", false},
		{"embedded space", "ali amd64", false},
		{"tab", "ali\tamd64", false},
		{"newline", "ali\n", false},
		{"carriage return", "ali\r", false},
		{"nul", "ali\x00", false},
		{"delete", "ali\x7f", false},
		{"query", "ali?arch=amd64", false},
		{"fragment", "ali#amd64", false},
		{"percent encoding", "ali%2famd64", false},
		{"colon", "ali:amd64", false},
		{"unicode", "ali-ä", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, err := sbomanalysis.Extract(t.Context(), release, asset(1, "ali"), fixture(tt.flavor))
			if tt.valid {
				require.NoError(t, err)
				assert.Equal(t, tt.flavor, a.Flavor)
			} else {
				require.Error(t, err)
			}

			dir := filepath.Join(t.TempDir(), "store")
			s := sbomanalysis.NewStore(dir)

			a = extract(t, asset(1, "ali"), "ali")
			a.Flavor = tt.flavor

			_, err = s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
			if tt.valid {
				require.NoError(t, err)

				_, analyses, loadErr := s.Load(t.Context(), release, thresholds())
				require.NoError(t, loadErr)

				assert.Equal(t, []sbomanalysis.Analysis{a}, analyses)

				return
			}

			require.Error(t, err)

			var pathErr *os.PathError
			assert.NotErrorAs(t, err, &pathErr, "reject invalid identifiers before filesystem access")

			a.Flavor = "ali"
			_, err = s.Save(t.Context(), discovery(a), []sbomanalysis.Analysis{a}, thresholds())
			require.NoError(t, err)

			rewriteManifest(t, filepath.Join(dir, release), func(m *sbomanalysis.Manifest) {
				m.Analyses[0].File = "analyses/" + tt.flavor + ".json"
			})

			_, _, err = s.Load(t.Context(), release, thresholds())
			require.Error(t, err)
			assert.NotErrorAs(t, err, &pathErr, "reject invalid references before filesystem access")
			assert.NotErrorIs(t, err, sbomanalysis.ErrNotFound)
		})
	}
}
