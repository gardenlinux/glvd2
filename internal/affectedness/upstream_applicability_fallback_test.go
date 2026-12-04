package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamBoundlessApplicabilityFallsBack(t *testing.T) {
	t.Parallel()

	exact := cve_v5.CPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:openssl:openssl:1.4.2:*:*:*:*:*:*:*"}
	wildcard := cve_v5.CPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}
	bounded := wildcard
	bounded.VersionEndExcluding = "9.0"

	// Versions embedded in CPE criteria are not interpreted yet.
	// Any match without separate version bounds makes the whole applicability set fall back to
	// affected.versions, even alongside bounded matches and regardless of order.
	tests := map[string][]cve_v5.CPEMatch{
		"exact version":         {exact},
		"wildcard version":      {wildcard},
		"boundless first":       {exact, bounded},
		"boundless last":        {bounded, exact},
		"multiple boundless":    {exact, wildcard},
		"wildcard with bounded": {wildcard, bounded},
	}

	for name, matches := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := affectedCVE(cve_v5.StatusUnaffected,
				cve_v5.Version{Version: "0", LessThan: "1.0", Status: cve_v5.StatusAffected})
			cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
				{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: matches}}},
			}

			res := resolveUpstream(t, cve)

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
			require.NotNil(t, res.Range)
			assert.Equal(t, "vers:generic/<1.0", vers.ToVersString(res.Range, "generic"))
			assert.False(t, res.Range.Contains(res.CompareVersion))
		})
	}
}

func TestUpstreamBoundlessApplicabilityFallbackEvidence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		entries []cve_v5.Affected
		outcome affectedness.Outcome
	}{
		{
			name:    "missing affected evidence does not consult ADP",
			outcome: affectedness.OutcomeUndecided,
		},
		{
			name: "multiple affected products",
			entries: []cve_v5.Affected{
				{Product: "openssl", DefaultStatus: cve_v5.StatusAffected},
				{Product: "glibc", DefaultStatus: cve_v5.StatusAffected},
			},
			outcome: affectedness.OutcomeUndecided,
		},
		{
			name: "unsupported version changes",
			entries: []cve_v5.Affected{{
				DefaultStatus: cve_v5.StatusUnaffected,
				Versions: []cve_v5.Version{{
					Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected,
					Changes: []cve_v5.VersionStatusChange{{At: "1.5", Status: cve_v5.StatusUnaffected}},
				}},
			}},
			outcome: affectedness.OutcomeUndecided,
		},
		{
			name: "unknown outside affected interval",
			entries: []cve_v5.Affected{{
				DefaultStatus: cve_v5.StatusUnknown,
				Versions: []cve_v5.Version{
					{Version: "0", LessThan: "1.0", Status: cve_v5.StatusAffected},
				},
			}},
			outcome: affectedness.OutcomeUndecided,
		},
		{
			name:    "explicit whole product evidence",
			entries: []cve_v5.Affected{{DefaultStatus: cve_v5.StatusAffected}},
			outcome: affectedness.OutcomeAffectedNoRange,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cve := cpeApplicabilityCVE("", "")
			cve.Containers.CNAContainer.Affected = tt.entries
			cve.Containers.ADPContainer = []cve_v5.ADPContainer{{
				Affected: []cve_v5.Affected{{DefaultStatus: cve_v5.StatusAffected}},
			}}

			res := resolveUpstream(t, cve)

			assert.Equal(t, tt.outcome, res.Outcome, res.Why)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamBoundlessApplicabilityDoesNotBypassRejections(t *testing.T) {
	t.Parallel()

	tests := map[string]cve_v5.LogicalNode{
		"AND":     {Operator: cve_v5.OperatorAnd},
		"negated": {Operator: cve_v5.OperatorOr, Negate: true},
		"non vulnerable match": {
			Operator: cve_v5.OperatorOr,
			CPEMatch: []cve_v5.CPEMatch{{Vulnerable: false, VersionEndExcluding: "2.0"}},
		},
		"contradictory bounds": {
			Operator: cve_v5.OperatorOr,
			CPEMatch: []cve_v5.CPEMatch{{
				Vulnerable: true, VersionStartIncluding: "1.0", VersionStartExcluding: "1.0",
			}},
		},
		"multiple CPE products": {
			Operator: cve_v5.OperatorOr,
			CPEMatch: []cve_v5.CPEMatch{{
				Vulnerable: true, Criteria: "cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0",
			}},
		},
	}

	for order, boundlessFirst := range map[string]bool{"boundless first": true, "boundless last": false} {
		for name, rejected := range tests {
			t.Run(order+"/"+name, func(t *testing.T) {
				t.Parallel()

				cve := affectedCVE(cve_v5.StatusAffected)
				boundless := cve_v5.LogicalNode{
					Operator: cve_v5.OperatorOr,
					CPEMatch: []cve_v5.CPEMatch{{Vulnerable: true}},
				}
				nodes := []cve_v5.LogicalNode{boundless, rejected}
				if !boundlessFirst {
					nodes[0], nodes[1] = nodes[1], nodes[0]
				}

				cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{{Nodes: nodes}}

				res := resolveUpstream(t, cve)

				assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome, res.Why)
				assert.Nil(t, res.Range)
			})
		}
	}
}

func TestUpstreamBoundlessApplicabilityUsesBranchMap(t *testing.T) {
	t.Parallel()

	cve := kernelForestCVE()
	cve.Containers.CNAContainer.CPEApplicability[0].Nodes[0].CPEMatch = []cve_v5.CPEMatch{{Vulnerable: true}}

	res := resolveKernel(t, cve, "6.6.30")

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
	require.NotNil(t, res.Range)
	assert.Equal(t, "vers:generic/>=4.17|<6.6.34", vers.ToVersString(res.Range, "generic"))
}
