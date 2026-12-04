package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamMultipleDebianPackagesEscalates(t *testing.T) {
	t.Parallel()

	// The CVE itself is single-product, but DST maps it to more than one source package,
	// so its version signals cannot be attributed to this package.
	a := analysis(pkgbuild.ProvenanceTakenFromTesting)
	builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{"openssl\x00" + testVersion: a}}
	r := affectedness.NewResolver(
		builds,
		fakeVerdicts{
			verdict:      debsectracker.Verdict{Reason: debsectracker.ReasonNoEntry},
			packageCount: 2,
		},
	)

	res, err := r.Resolve(t.Context(), affectedness.Request{
		CVEID:          testCVE,
		SourcePURL:     testSource,
		ShippedVersion: testVersion,
		CVE:            cpeApplicabilityCVE("1.0", "2.0"),
	})
	require.NoError(t, err)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamPatchedFromDebianFallsThrough(t *testing.T) {
	t.Parallel()

	// When Debian is undecided it must fall through to the upstream path just like TakenFromTesting.
	a := analysis(pkgbuild.ProvenancePatchedFromDebian)
	builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{"openssl\x00" + testVersion: a}}
	r := affectedness.NewResolver(
		builds,
		fakeVerdicts{verdict: debsectracker.Verdict{Reason: debsectracker.ReasonUndetermined}},
	)

	res, err := r.Resolve(t.Context(), affectedness.Request{
		CVEID:          testCVE,
		SourcePURL:     testSource,
		ShippedVersion: testVersion,
		CVE:            cpeApplicabilityCVE("", "2.0"),
	})
	require.NoError(t, err)

	assert.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
}

func TestUpstreamMultipleAffectedProductsEscalates(t *testing.T) {
	t.Parallel()

	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			Vendor: "openssl", Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected}},
		},
		{
			Vendor: "gnu", Product: "glibc", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "3.0", Status: cve_v5.StatusAffected}},
		},
	}

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamGenericAndSpecificProductEscalates(t *testing.T) {
	t.Parallel()

	// One entry names a product, another carries no identifier.
	// The generic and specific identities differ, so attribution is ambiguous.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected}},
		},
		{
			DefaultStatus: cve_v5.StatusUnaffected,
			Versions:      []cve_v5.Version{{Version: "0", LessThan: "3.0", Status: cve_v5.StatusAffected}},
		},
	}

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}

func TestUpstreamSameProductMultipleEntriesResolves(t *testing.T) {
	t.Parallel()

	// Several entries for the same product share one identity, so they resolve normally rather than escalating.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			Vendor: "openssl", Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected}},
		},
		{Vendor: "openssl", Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected},
	}

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, "vers:generic/<2.0", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamMultipleCPEProductsEscalates(t *testing.T) {
	t.Parallel()

	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
		{Vulnerable: true, Criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0"},
		{Vulnerable: true, Criteria: "cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*", VersionEndExcluding: "3.0"},
	}}
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}

func TestUpstreamProductChecksPrecedeSourceSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		multiAffected      bool
		multiApplicability bool
	}{
		{name: "single product preserves applicability preference"},
		{name: "multiple affected products", multiAffected: true},
		{name: "multiple applicability products", multiApplicability: true},
		{name: "both sources name multiple products", multiAffected: true, multiApplicability: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
				{Vulnerable: true, Criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0"},
			}}
			if tt.multiApplicability {
				node.CPEMatch = append(node.CPEMatch, cve_v5.CPEMatch{
					Vulnerable: true, Criteria: "cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.40",
				})
			}

			cve := &cve_v5.CVEV5{}
			cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
				{Nodes: []cve_v5.LogicalNode{node}},
			}
			cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
				{
					Vendor: "openssl", Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected,
					Versions: []cve_v5.Version{{Version: "0", LessThan: "1.5", Status: cve_v5.StatusAffected}},
				},
			}
			if tt.multiAffected {
				cve.Containers.CNAContainer.Affected = append(cve.Containers.CNAContainer.Affected, cve_v5.Affected{
					Vendor: "gnu", Product: "glibc", DefaultStatus: cve_v5.StatusUnaffected,
					Versions: []cve_v5.Version{{Version: "0", LessThan: "2.40", Status: cve_v5.StatusAffected}},
				})
			}

			res := resolveUpstream(t, cve)

			if tt.multiAffected || tt.multiApplicability {
				assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
				assert.Equal(t, affectedness.AuthorityNone, res.Authority)
				assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
				assert.Nil(t, res.Range)

				return
			}

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
			require.NotNil(t, res.Range)
			assert.Equal(t, "vers:generic/<2.0", vers.ToVersString(res.Range, "generic"))
		})
	}
}

func TestUpstreamPrefersCNAOverADPRenaming(t *testing.T) {
	t.Parallel()

	// The CNA names one product; the ADP re-states it under a different name with a
	// different bound. We commit to the CNA and must not escalate or use the ADP range.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected}},
		},
	}
	cve.Containers.ADPContainer = []cve_v5.ADPContainer{
		{Affected: []cve_v5.Affected{
			{
				Vendor: "linux", Product: "linux_kernel", DefaultStatus: cve_v5.StatusUnaffected,
				Versions: []cve_v5.Version{{Version: "0", LessThan: "9.9", Status: cve_v5.StatusAffected}},
			},
		}},
	}

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, "vers:generic/<2.0", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamFallsBackToADPWhenCNAEmpty(t *testing.T) {
	t.Parallel()

	// The CNA carries no version signals, so the first ADP container with data is used.
	cve := &cve_v5.CVEV5{}
	cve.Containers.ADPContainer = []cve_v5.ADPContainer{
		{Affected: []cve_v5.Affected{
			{
				Vendor: "openssl", Product: "openssl", DefaultStatus: cve_v5.StatusUnaffected,
				Versions: []cve_v5.Version{{Version: "0", LessThan: "2.4", Status: cve_v5.StatusAffected}},
			},
		}},
	}

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, "vers:generic/<2.4", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamMultiProductInCNAEscalatesDespiteCleanADP(t *testing.T) {
	t.Parallel()

	// The CNA lists two products with different lineages (Firefox vs Thunderbird).
	// We commit to the CNA, so a clean single-product ADP does not rescue it.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			Vendor: "mozilla", Product: "firefox", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "126", Status: cve_v5.StatusAffected}},
		},
		{
			Vendor: "mozilla", Product: "thunderbird", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{{Version: "0", LessThan: "115.11", Status: cve_v5.StatusAffected}},
		},
	}
	cve.Containers.ADPContainer = []cve_v5.ADPContainer{
		{Affected: []cve_v5.Affected{
			{
				Vendor: "mozilla", Product: "firefox", DefaultStatus: cve_v5.StatusUnaffected,
				Versions: []cve_v5.Version{{Version: "0", LessThan: "126", Status: cve_v5.StatusAffected}},
			},
		}},
	}

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}
