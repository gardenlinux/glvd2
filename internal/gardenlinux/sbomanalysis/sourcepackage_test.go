package sbomanalysis_test

import (
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSourcePackagePURLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		purl    string
	}{
		{"1.2", "pkg:deb/gardenlinux/foo@1.2"},
		{"1:2.3-4+deb12u1", "pkg:deb/gardenlinux/foo@1:2.3-4%2Bdeb12u1"},
		{"3.5.5-1gl58~bp1877", "pkg:deb/gardenlinux/foo@3.5.5-1gl58~bp1877"},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()

			s := sbomanalysis.SourcePackage{Name: "foo", Namespace: "gardenlinux", Version: tt.version}
			data, err := json.Marshal(s)
			require.NoError(t, err)

			var raw string
			require.NoError(t, json.Unmarshal(data, &raw))
			assert.Equal(t, tt.purl, raw)

			var decoded sbomanalysis.SourcePackage
			require.NoError(t, json.Unmarshal(data, &decoded))
			assert.Equal(t, s, decoded)
		})
	}
}

func TestSourcePackageRejectsNonCanonicalOrUnversionedPURLs(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"not-a-purl",
		"pkg:deb/gardenlinux/foo",
		"pkg:npm/gardenlinux/foo@1.2",
		"pkg:deb/foo@1.2",
		"pkg:deb/GardenLinux/foo@1.2",
		"pkg:deb/gardenlinux/foo@1.2?arch=amd64",
		"pkg:deb/gardenlinux/foo@1.2#subpath",
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			data, err := json.Marshal(raw)
			require.NoError(t, err)

			var s sbomanalysis.SourcePackage
			require.Error(t, json.Unmarshal(data, &s))
		})
	}
}

func TestExtractSerializesResolvedSourcePURLs(t *testing.T) {
	t.Parallel()

	bom := fixture("ali")
	bom.Components = &[]cdx.Component{{
		Name: "libc6", Version: "2.31-13+b1",
		PackageURL: "pkg:deb/debian/libc6@2.31-13+b1?upstream=glibc@2.31-13&arch=amd64",
	}}
	bom.Dependencies = nil

	a, err := sbomanalysis.Extract(t.Context(), release, asset(1, "ali"), bom)
	require.NoError(t, err)

	data, err := json.Marshal(a.SourcePackages)
	require.NoError(t, err)

	assert.JSONEq(t, `["pkg:deb/debian/glibc@2.31-13"]`, string(data))
}
