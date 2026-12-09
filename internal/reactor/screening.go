package reactor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/purl"
)

// ScreeningDisagreement is a change-reactor that escalates when screening evidence changes under an
// existing manual decision and the decision then contradicts it. A manual decision made against the
// current evidence is a deliberate override and is not escalated. The manual decision stays in effect.
type ScreeningDisagreement struct {
	Escalator ReviewEscalator
}

// ReviewEscalator hands screening disagreements to a human.
type ReviewEscalator interface {
	// Escalate reports a new or changed disagreement.
	Escalate(ctx context.Context, review ScreeningReview) error
	// Resolve reports that a previously escalated disagreement no longer needs review.
	Resolve(ctx context.Context, cveID string) error
}

// ScreeningReview carries the facts a human needs to review a screening disagreement.
type ScreeningReview struct {
	CVEID         string
	Auto          assessment.AutoScreening
	Manual        assessment.ManualScreening
	Disagreements []assessment.Disagreement
	// ManualOnly are assigned packages Debian does not assign, DebianOnly the reverse.
	ManualOnly []string
	DebianOnly []string
}

// Kind reports that the reactor runs only when the record changed, since the manual decision and
// the evidence can only change through a change of the record.
func (ScreeningDisagreement) Kind() assessment.ReactorKind { return assessment.ReactorKindChange }

// React escalates a disagreement only when the evidence changes after the manual decision was made.
// A decision made against the evidence it contradicts is a deliberate override and is not escalated.
// The evidence each decision was made against and the escalated evidence are kept in the preserved metadata.
func (r ScreeningDisagreement) React(
	ctx context.Context,
	baseline assessment.Record,
	updated *assessment.Record,
	_ assessment.ChangeSet,
) error {
	mark := updated.Meta.ScreeningReview

	// Without a manual decision there is nothing to disagree with, so any open review ends.
	if updated.Screening.Manual.IsEmpty() {
		if err := r.resolve(ctx, updated.ID, mark); err != nil {
			return err
		}
		updated.Meta.ScreeningReview = assessment.ScreeningReviewMark{}

		return nil
	}

	// A new or revised manual decision acknowledges the evidence the maintainer saw and ends any open review.
	mark, err := r.acknowledgeManualChange(ctx, baseline, *updated, mark)
	if err != nil {
		return err
	}

	current, err := evidenceFingerprint(updated.Screening)
	if err != nil {
		return err
	}

	switch current {
	case "":
		// Withdrawn evidence neither resolves nor escalates, so a repeated verdict does not fire again.
	case mark.Acknowledged:
		// The evidence is back to what the decision was made against, so a deliberate override stands again.
		if err = r.resolve(ctx, updated.ID, mark); err != nil {
			return err
		}
		mark.Escalated = ""
	default:
		// The evidence changed since the decision was made.
		if mark, err = r.reactToChangedEvidence(ctx, *updated, mark, current); err != nil {
			return err
		}
	}

	// The mark is written only after the escalator succeeded, so a failed escalation is retried on the next run.
	updated.Meta.ScreeningReview = mark

	return nil
}

// acknowledgeManualChange records the evidence a new or revised manual decision was made against.
// The maintainer edited the baseline, so its evidence is acknowledged rather than the merged one.
// Evidence arriving in the same run is thereby still treated as a change.
func (r ScreeningDisagreement) acknowledgeManualChange(
	ctx context.Context,
	baseline, updated assessment.Record,
	mark assessment.ScreeningReviewMark,
) (assessment.ScreeningReviewMark, error) {
	manual, err := manualFingerprint(updated.Screening.Manual)
	if err != nil {
		return assessment.ScreeningReviewMark{}, err
	}
	// The mark, not the diff, detects edits. The baseline stays old while a run's output is uncommitted,
	// so a diff would report the same edit again on every run.
	if manual == mark.Manual {
		return mark, nil
	}

	acknowledged, err := evidenceFingerprint(baseline.Screening)
	if err != nil {
		return assessment.ScreeningReviewMark{}, err
	}

	if err = r.resolve(ctx, updated.ID, mark); err != nil {
		return assessment.ScreeningReviewMark{}, err
	}

	return assessment.ScreeningReviewMark{Manual: manual, Acknowledged: acknowledged}, nil
}

func (r ScreeningDisagreement) reactToChangedEvidence(
	ctx context.Context,
	updated assessment.Record,
	mark assessment.ScreeningReviewMark,
	current string,
) (assessment.ScreeningReviewMark, error) {
	disagreements, err := updated.Screening.Disagreements()
	if err != nil {
		return assessment.ScreeningReviewMark{}, fmt.Errorf(
			"deriving screening disagreements for %s: %w",
			updated.ID,
			err,
		)
	}

	// Evidence that agrees becomes the new acknowledged evidence, so a later disagreement counts as a change.
	if len(disagreements) == 0 {
		if err = r.resolve(ctx, updated.ID, mark); err != nil {
			return assessment.ScreeningReviewMark{}, err
		}
		mark.Acknowledged = current
		mark.Escalated = ""

		return mark, nil
	}

	// The same evidence is escalated only once.
	if current == mark.Escalated {
		return mark, nil
	}

	review, err := newScreeningReview(updated, disagreements)
	if err != nil {
		return assessment.ScreeningReviewMark{}, err
	}

	if err = r.Escalator.Escalate(ctx, review); err != nil {
		return assessment.ScreeningReviewMark{}, fmt.Errorf("escalating screening review for %s: %w", updated.ID, err)
	}
	mark.Escalated = current

	return mark, nil
}

func (r ScreeningDisagreement) resolve(ctx context.Context, cveID string, mark assessment.ScreeningReviewMark) error {
	if !mark.ReviewOpen() {
		return nil
	}

	if err := r.Escalator.Resolve(ctx, cveID); err != nil {
		return fmt.Errorf("resolving screening review for %s: %w", cveID, err)
	}

	return nil
}

func newScreeningReview(rec assessment.Record, disagreements []assessment.Disagreement) (ScreeningReview, error) {
	review := ScreeningReview{
		CVEID:         rec.ID,
		Auto:          rec.Screening.Auto,
		Manual:        rec.Screening.Manual,
		Disagreements: disagreements,
	}

	if slices.Contains(disagreements, assessment.DisagreementPackages) {
		debian, err := packageNames(rec.Screening.Auto.Debian.Packages)
		if err != nil {
			return ScreeningReview{}, err
		}

		review.ManualOnly = difference(rec.Screening.Manual.Packages, debian)
		review.DebianOnly = difference(debian, rec.Screening.Manual.Packages)
	}

	return review, nil
}

// evidenceFingerprint hashes the inventory-independent automatic evidence a manual decision can
// contradict. It returns an empty fingerprint when there is no such evidence.
// Debian's packages are compared by name, so a namespace change alone is no new evidence.
func evidenceFingerprint(s assessment.Screening) (string, error) {
	debian, err := packageNames(s.Auto.Debian.Packages)
	if err != nil {
		return "", err
	}

	rejected := s.Auto.Reason == assessment.ScreeningReasonRejectedUpstream
	if !rejected && !s.Auto.Debian.NotForUs && len(debian) == 0 {
		return "", nil
	}

	return fingerprintOf(struct {
		Rejected bool     `json:"rejected"`
		NotForUs bool     `json:"not_for_us"`
		Packages []string `json:"packages"`
	}{
		Rejected: rejected,
		NotForUs: s.Auto.Debian.NotForUs,
		Packages: slices.Compact(slices.Sorted(slices.Values(debian))),
	})
}

// manualFingerprint includes the justification, so editing it alone acknowledges the current evidence.
func manualFingerprint(m assessment.ManualScreening) (string, error) {
	return fingerprintOf(m)
}

func fingerprintOf[T any](v T) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("encoding screening review fingerprint: %w", err)
	}

	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:]), nil
}

func packageNames(purls []string) ([]string, error) {
	names := make([]string, 0, len(purls))

	for _, p := range purls {
		name, err := purl.NameOf(p)
		if err != nil {
			return nil, fmt.Errorf("deriving Debian package name of %q: %w", p, err)
		}

		names = append(names, name)
	}

	return names, nil
}

func difference(a, b []string) []string {
	var out []string

	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}

	return out
}

// LogEscalator logs screening reviews until escalation through GitHub issues exists.
type LogEscalator struct {
	// Logger defaults to slog.Default() when nil.
	Logger *slog.Logger
}

func (l LogEscalator) logger() *slog.Logger {
	if l.Logger != nil {
		return l.Logger
	}

	return slog.Default()
}

// Escalate logs the disagreement with the automatic evidence and the manual decision.
func (l LogEscalator) Escalate(ctx context.Context, review ScreeningReview) error {
	// TODO: Add a review label to the CVE issue.
	l.logger().LogAttrs(ctx, slog.LevelInfo, "would escalate screening disagreement to human review (stub)",
		slog.String("cve_id", review.CVEID),
		slog.Any("disagreements", review.Disagreements),
		slog.Group("automatic",
			slog.String("reason", string(review.Auto.Reason)),
			slog.Bool("debian_not_for_us", review.Auto.Debian.NotForUs),
			slog.Any("debian_packages", review.Auto.Debian.Packages),
		),
		slog.Group("manual",
			slog.String("status", string(review.Manual.Status)),
			slog.Any("packages", review.Manual.Packages),
			slog.String("justification", review.Manual.Justification),
		),
		slog.Any("manual_only", review.ManualOnly),
		slog.Any("debian_only", review.DebianOnly),
	)

	return nil
}

// Resolve logs that an escalated disagreement no longer needs review.
func (l LogEscalator) Resolve(ctx context.Context, cveID string) error {
	// TODO: Remove the review label from the CVE issue.
	l.logger().LogAttrs(ctx, slog.LevelInfo, "screening disagreement resolved (stub)",
		slog.String("cve_id", cveID),
	)

	return nil
}
