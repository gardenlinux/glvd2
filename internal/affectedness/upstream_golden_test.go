// White-box tests: access to buildUpstreamRange and upstreamSignal is required to test
// the range-building algorithm against real CVE JSON without the policy wrapper.

//nolint:testpackage // white-box tests require access to unexported types
package affectedness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadCVE reads a CVE JSON file from testdata/ and unmarshals it.
func loadCVE(t *testing.T, id string) *cve_v5.CVEV5 {
	t.Helper()

	//nolint:gosec // testdata path is constructed from a fixed directory and a test-controlled id
	data, err := os.ReadFile(filepath.Join("testdata", id+".json"))
	require.NoError(t, err)

	var cve cve_v5.CVEV5
	require.NoError(t, json.Unmarshal(data, &cve))

	return &cve
}

// TestUpstreamGolden runs buildUpstreamRange against real CVE JSON files and
// asserts both the signal and, where applicable, the exact vulnerable range.
func TestUpstreamGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		id         string
		compare    string
		wantSignal upstreamSignal
		wantRange  string // non-empty only for signalVersionRange
	}{
		// CVE-2026-22976: Linux kernel (linux:linux -> pkg:deb/debian/linux).
		// Six-branch forest (5.10, 5.15, 6.1, 6.6, 6.12, 6.18)
		// with an introduction floor at 3.0 and a catch-all fix at 6.19.
		// Three compare values exercise the three distinct forest outcomes.
		{
			name:       "kernel_forest_named_branch_before_fix",
			id:         "CVE-2026-22976",
			compare:    "5.15.197",
			wantSignal: signalVersionRange,
			wantRange:  "vers:generic/>=3.0|<5.15.198",
		},
		{
			// Branch 5.4 is absent from the fix map: the forest returns unbounded-above from the introduction floor.
			name:       "kernel_forest_old_branch_absent_from_fix_map",
			id:         "CVE-2026-22976",
			compare:    "5.4.0",
			wantSignal: signalUnbounded,
		},
		{
			// Version 2.5.0 is below the introduction floor (3.0); the
			// forest contribution is contribSkip, so no interval is added.
			name:       "kernel_forest_below_introduction_floor",
			id:         "CVE-2026-22976",
			compare:    "2.5.0",
			wantSignal: signalNotAffected,
		},

		{
			name:       "unknown_default_below_affected_interval",
			id:         "CVE-2026-118405",
			compare:    "3.9",
			wantSignal: signalAmbiguous,
		},
		{
			name:       "unknown_default_inside_affected_interval",
			id:         "CVE-2026-118405",
			compare:    "5.0",
			wantSignal: signalVersionRange,
			wantRange:  "vers:generic/>=4.0|<=6.1.6",
		},
		{
			name:       "unknown_default_above_affected_interval",
			id:         "CVE-2026-118405",
			compare:    "6.1.7",
			wantSignal: signalAmbiguous,
		},

		// CVE-2026-0819: wolfSSL (wolfssl:wolfssl -> pkg:deb/debian/wolfssl).
		// Single bounded interval in affected.versions, no cpeApplicability.
		{
			name:       "simple_interval_affected_versions_only",
			id:         "CVE-2026-0819",
			compare:    "5.7.0",
			wantSignal: signalVersionRange,
			wantRange:  "vers:generic/>=5.5.0|<5.9.0",
		},

		// CVE-2024-8244: Go standard library path/filepath
		// (go standard library:path/filepath -> pkg:deb/debian/golang-1.15).
		// defaultStatus: affected with no version items at all - the cleanest unbounded signal.
		{
			name:       "unbounded_default_affected_no_versions",
			id:         "CVE-2024-8244",
			compare:    "1.22.0",
			wantSignal: signalUnbounded,
		},

		// CVE-2026-10723: ISC BIND 9 (isc:bind 9 -> pkg:deb/debian/bind9).
		// cpeApplicability mixes regular (9.18.x) and subscription (9.18.x-S1)
		// version ranges that overlap under generic comparison. fromApplicability
		// detects the overlap and falls back to fromAffected, which then finds
		// that the raw intervals span different major.minor branches and cannot
		// be safely merged - exercising the ambiguousIntervalOverlap path.
		{
			name:       "cpe_applicability_overlap_fallback_ambiguous",
			id:         "CVE-2026-10723",
			compare:    "9.20.0",
			wantSignal: signalAmbiguous,
		},

		// CVE-2024-1086: Linux kernel netfilter use-after-free (linux:kernel -> pkg:deb/debian/linux).
		// A well-known 2024 CVE with a single affected.versions interval.
		// Shows that the old format for the kernel still works.
		{
			name:       "simple_interval_2024_linux_kernel",
			id:         "CVE-2024-1086",
			compare:    "6.1.0",
			wantSignal: signalVersionRange,
			wantRange:  "vers:generic/>=3.15|<6.8",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cve := loadCVE(t, tc.id)
			res := buildUpstreamRange(cve, tc.compare)

			assert.Equal(t, tc.wantSignal, res.signal)
			if tc.wantRange != "" {
				require.NotNil(t, res.vulnRange)
				assert.Equal(t, tc.wantRange, vers.ToVersString(res.vulnRange, genericScheme))
			}
		})
	}
}

func TestUpstreamGoldenWildcardUpperBound(t *testing.T) {
	t.Parallel()

	cve := loadCVE(t, "CVE-2026-118598")

	res := buildUpstreamRange(cve, "51.0")

	require.Equal(t, signalUnboundedAbove, res.signal)

	assert.Equal(t, "45.0", res.lowerBound)
	assert.True(t, res.lowerInc)
	assert.Nil(t, res.vulnRange)
}

// These records have CPE matches without separate version bounds, so resolution falls back
// to affected.versions in the same container. Usable entries yield a range,
// missing defaults or unsupported entries can leave the result ambiguous
// and git-only entries provide no usable version signal.
func TestUpstreamGoldenApplicabilityWithoutBounds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		id         string
		version    string
		signal     upstreamSignal
		vulnerable bool
	}{
		{
			name: "VirtualBox exact affected version", id: "CVE-2026-87277", version: "7.2.16",
			signal: signalVersionRange, vulnerable: true,
		},
		{
			name: "VirtualBox unlisted version with omitted default", id: "CVE-2026-87277", version: "7.2.15",
			signal: signalAmbiguous,
		},
		{
			name: "Java exact versions include unsupported encoding", id: "CVE-2026-47057", version: "11.0.31",
			signal: signalAmbiguous,
		},
		{
			name: "PcVue affected version", id: "CVE-2026-1696", version: "16.3.3",
			signal: signalVersionRange, vulnerable: true,
		},
		{
			name: "PcVue fixed version", id: "CVE-2026-1696", version: "16.3.4",
			signal: signalVersionRange,
		},
		{
			name: "FFmpeg unsupported affected block", id: "CVE-2026-64831", version: "8.1.1",
			signal: signalAmbiguous,
		},
		{
			name: "AVideo git only affected evidence", id: "CVE-2026-64626", version: "14.0",
			signal: signalNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cve := loadCVE(t, tt.id)

			res := buildUpstreamRange(cve, tt.version)

			require.Equal(t, tt.signal, res.signal, res.why)
			if tt.signal == signalVersionRange {
				require.NotNil(t, res.vulnRange)
				res.vulnRange.Scheme = genericScheme
				assert.Equal(t, tt.vulnerable, res.vulnRange.Contains(tt.version))
			} else {
				assert.Nil(t, res.vulnRange)
			}
		})
	}
}
