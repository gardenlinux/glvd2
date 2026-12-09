package reactor_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/reactor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ assessment.Reactor = reactor.ScreeningDisagreement{}

const (
	cveID     = "CVE-2026-11"
	opensslID = "pkg:deb/debian/openssl"
	glibcID   = "pkg:deb/debian/glibc"
	curlID    = "pkg:deb/debian/curl"
)

// fakeEscalator records only successful calls, so a failed attempt and its retry are told apart.
type fakeEscalator struct {
	escalated   []reactor.ScreeningReview
	resolved    []string
	escalateErr error
	resolveErr  error
}

func (f *fakeEscalator) Escalate(_ context.Context, review reactor.ScreeningReview) error {
	if f.escalateErr != nil {
		return f.escalateErr
	}

	f.escalated = append(f.escalated, review)

	return nil
}

func (f *fakeEscalator) Resolve(_ context.Context, cveID string) error {
	if f.resolveErr != nil {
		return f.resolveErr
	}

	f.resolved = append(f.resolved, cveID)

	return nil
}

func glibcManual() assessment.ManualScreening {
	return assessment.ManualScreening{
		Status: assessment.RelevanceRelevant, Packages: []string{"glibc"}, Justification: "concerns glibc",
	}
}

// runs replays consecutive pipeline runs. Each run diffs against the record the previous run committed.
type runs struct {
	t         *testing.T
	esc       *fakeEscalator
	committed assessment.Record
	rec       assessment.Record
}

func newRuns(t *testing.T) *runs {
	t.Helper()

	return &runs{t: t, esc: &fakeEscalator{}, rec: assessment.Record{ID: cveID}}
}

// react runs the reactor once and commits the record only on success, like a failed pipeline run.
func (r *runs) react() error {
	s := reactor.ScreeningDisagreement{Escalator: r.esc}
	if err := s.React(r.t.Context(), r.committed, &r.rec, assessment.ChangeSet{}); err != nil {
		return err
	}

	r.committed = r.rec

	return nil
}

func (r *runs) run() {
	r.t.Helper()

	require.NoError(r.t, r.react())
}

func (r *runs) debianAssigns(ids ...string) {
	r.rec.Screening.Auto = assessment.AutoScreening{
		Reason:  assessment.ScreeningReasonAffectsDebianPackage,
		Matched: slices.Clone(ids),
		Debian:  assessment.DebianEvidence{Packages: slices.Clone(ids)},
	}
}

func (r *runs) debianUndecided() {
	r.rec.Screening.Auto = assessment.AutoScreening{Reason: assessment.ScreeningReasonAwaitingDebian}
}

func TestScreeningDisagreement_Kind(t *testing.T) {
	t.Parallel()

	assert.Equal(t, assessment.ReactorKindChange, reactor.ScreeningDisagreement{}.Kind())
}

func TestScreeningDisagreement_EscalatesDebianDecidingAgainstEarlierDecision(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()

	r.debianAssigns(opensslID)
	r.run()
	r.run()

	require.Len(t, r.esc.escalated, 1)
	review := r.esc.escalated[0]
	assert.Equal(t, cveID, review.CVEID)
	assert.Equal(t, []assessment.Disagreement{assessment.DisagreementPackages}, review.Disagreements)
	assert.Equal(t, []string{"glibc"}, review.ManualOnly)
	assert.Equal(t, []string{"openssl"}, review.DebianOnly)
	assert.Equal(t, glibcManual(), review.Manual)
	assert.True(t, r.rec.Meta.ScreeningReview.ReviewOpen())

	// The manual decision is never touched.
	assert.Equal(t, glibcManual(), r.rec.Screening.Manual)
}

func TestScreeningDisagreement_DeliberateOverrideIsNotEscalated(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianAssigns(opensslID)
	r.run()

	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.run()

	assert.Empty(t, r.esc.escalated)
	assert.Empty(t, r.esc.resolved)
	assert.False(t, r.rec.Meta.ScreeningReview.ReviewOpen())
}

func TestScreeningDisagreement_EscalatesDebianChangingOpinionAfterOverride(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianAssigns(opensslID)
	r.run()
	r.rec.Screening.Manual = glibcManual()
	r.run()

	r.debianAssigns(curlID, opensslID)
	r.run()

	require.Len(t, r.esc.escalated, 1)
	review := r.esc.escalated[0]
	assert.Equal(t, r.rec.Screening.Auto, review.Auto)
	assert.Equal(t, []string{"glibc"}, review.ManualOnly)
	assert.Equal(t, []string{"curl", "openssl"}, review.DebianOnly)
}

func TestScreeningDisagreement_EscalatesEvidenceArrivingWithManualEdit(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.run()

	// The maintainer edited the committed record, which did not show Debian's verdict yet.
	r.rec.Screening.Manual = glibcManual()
	r.debianAssigns(opensslID)
	r.run()

	assert.Len(t, r.esc.escalated, 1)
}

func TestScreeningDisagreement_ManualEditResolvesOpenReview(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.debianAssigns(opensslID)
	r.run()

	// The maintainer reviews and keeps the decision with a new justification.
	r.rec.Screening.Manual.Justification = "reviewed, still only glibc"
	r.run()
	r.run()

	assert.Len(t, r.esc.escalated, 1)
	assert.Equal(t, []string{cveID}, r.esc.resolved)
	assert.False(t, r.rec.Meta.ScreeningReview.ReviewOpen())
}

func TestScreeningDisagreement_ResolvesWhenEvidenceAgrees(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(r *runs)
	}{
		{"Debian reverts to the acknowledged verdict", func(r *runs) { r.debianAssigns(opensslID) }},
		{"Debian agrees with the decision", func(r *runs) { r.debianAssigns(glibcID) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newRuns(t)
			r.debianAssigns(opensslID)
			r.run()
			r.rec.Screening.Manual = glibcManual()
			r.run()
			r.debianAssigns(curlID)
			r.run()
			require.Len(t, r.esc.escalated, 1)
			require.True(t, r.rec.Meta.ScreeningReview.ReviewOpen())

			tt.change(r)
			r.run()
			r.run()

			assert.Len(t, r.esc.escalated, 1)
			assert.Equal(t, []string{cveID}, r.esc.resolved)
			assert.False(t, r.rec.Meta.ScreeningReview.ReviewOpen())
		})
	}
}

func TestScreeningDisagreement_EscalatesDisagreementAfterAgreement(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.debianAssigns(glibcID)
	r.run()

	r.debianAssigns(opensslID)
	r.run()

	assert.Len(t, r.esc.escalated, 1)
}

func TestScreeningDisagreement_WithdrawnEvidenceKeepsReview(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.debianAssigns(opensslID)
	r.run()

	r.debianUndecided()
	r.run()
	assert.True(t, r.rec.Meta.ScreeningReview.ReviewOpen())

	r.debianAssigns(opensslID)
	r.run()

	assert.Len(t, r.esc.escalated, 1)
	assert.Empty(t, r.esc.resolved)
}

func TestScreeningDisagreement_ClearedManualResolves(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.debianAssigns(opensslID)
	r.run()

	r.rec.Screening.Manual = assessment.ManualScreening{}
	r.run()
	r.run()

	assert.Equal(t, []string{cveID}, r.esc.resolved)
	assert.Equal(t, assessment.ScreeningReviewMark{}, r.rec.Meta.ScreeningReview)
}

func TestScreeningDisagreement_IgnoresUnchangedVerdict(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(r *runs)
	}{
		{
			// openssl is no longer shipped, which changes the reason and matches but not Debian's verdict.
			name: "inventory change",
			change: func(r *runs) {
				r.rec.Screening.Auto.Reason = assessment.ScreeningReasonDebianPackageNotShipped
				r.rec.Screening.Auto.Matched = nil
			},
		},
		{
			name:   "namespace change",
			change: func(r *runs) { r.debianAssigns("pkg:deb/gardenlinux/openssl") },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newRuns(t)
			r.debianUndecided()
			r.rec.Screening.Manual = glibcManual()
			r.run()
			r.debianAssigns(opensslID)
			r.run()

			tt.change(r)
			r.run()

			assert.Len(t, r.esc.escalated, 1)
			assert.Empty(t, r.esc.resolved)
		})
	}
}

func TestScreeningDisagreement_EscalatesChangedEvidence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		manual assessment.ManualScreening
		change func(r *runs)
		want   []assessment.Disagreement
	}{
		{
			name:   "upstream rejects a relevant CVE",
			manual: glibcManual(),
			change: func(r *runs) {
				r.rec.Screening.Auto = assessment.AutoScreening{Reason: assessment.ScreeningReasonRejectedUpstream}
			},
			want: []assessment.Disagreement{assessment.DisagreementStatus},
		},
		{
			name:   "Debian marks a relevant CVE as not for us",
			manual: glibcManual(),
			change: func(r *runs) {
				r.rec.Screening.Auto = assessment.AutoScreening{
					Reason: assessment.ScreeningReasonDebianNotForUs,
					Debian: assessment.DebianEvidence{NotForUs: true},
				}
			},
			want: []assessment.Disagreement{assessment.DisagreementStatus},
		},
		{
			name: "Debian assigns packages to a not-relevant CVE",
			manual: assessment.ManualScreening{
				Status: assessment.RelevanceNotRelevant, Justification: "not built",
			},
			change: func(r *runs) { r.debianAssigns(opensslID) },
			want:   []assessment.Disagreement{assessment.DisagreementStatus},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newRuns(t)
			r.debianUndecided()
			r.rec.Screening.Manual = tt.manual
			r.run()

			tt.change(r)
			r.run()

			require.Len(t, r.esc.escalated, 1)
			assert.Equal(t, tt.want, r.esc.escalated[0].Disagreements)
		})
	}
}

func TestScreeningDisagreement_EscalatorErrorIsRetried(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	mark := r.rec.Meta.ScreeningReview

	r.esc.escalateErr = errors.New("unavailable")
	r.debianAssigns(opensslID)

	require.Error(t, r.react())
	assert.Equal(t, mark, r.rec.Meta.ScreeningReview)

	r.esc.escalateErr = nil
	r.run()

	assert.Len(t, r.esc.escalated, 1)
	assert.True(t, r.rec.Meta.ScreeningReview.ReviewOpen())
}

func TestScreeningDisagreement_ResolverErrorIsRetried(t *testing.T) {
	t.Parallel()

	r := newRuns(t)
	r.debianUndecided()
	r.rec.Screening.Manual = glibcManual()
	r.run()
	r.debianAssigns(opensslID)
	r.run()
	mark := r.rec.Meta.ScreeningReview

	r.esc.resolveErr = errors.New("unavailable")
	r.rec.Screening.Manual = assessment.ManualScreening{}

	require.Error(t, r.react())
	assert.Equal(t, mark, r.rec.Meta.ScreeningReview)

	r.esc.resolveErr = nil
	r.run()

	assert.Equal(t, []string{cveID}, r.esc.resolved)
	assert.False(t, r.rec.Meta.ScreeningReview.ReviewOpen())
}
