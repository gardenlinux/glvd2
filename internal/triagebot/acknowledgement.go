package triagebot

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	acknowledgementHeading = "## GLVD2 triage results"
	acknowledgementMarker  = "<!-- glvd2-triage-ack"
	acknowledgementPrefix  = acknowledgementMarker + ": "
	acknowledgementSuffix  = " -->"

	// A byte limit is conservative for GitHub's comment character limit.
	maxAcknowledgementBytes = 65536
	maxRejectionReasonBytes = 1024

	// Upper bounds for the heading, part counter, and marker framing, and for one marker ID with its separator.
	partOverheadBytes = len(acknowledgementHeading) + len(acknowledgementPrefix) + len(acknowledgementSuffix) + 64
	markerIDBytes     = 20
)

// ErrMalformedAcknowledgement indicates a damaged processing marker.
var ErrMalformedAcknowledgement = errors.New("malformed triage acknowledgement")

// ParseAcknowledgement returns handled comment IDs, or no IDs for an ordinary message.
// It does not authenticate the author. Callers must verify the App's bot-user identity.
func ParseAcknowledgement(body string) ([]int64, error) {
	body = strings.TrimSpace(body)
	if !strings.Contains(body, acknowledgementMarker) && !strings.HasPrefix(body, acknowledgementHeading) {
		return nil, nil
	}
	if !strings.HasPrefix(body, acknowledgementHeading+"\n") ||
		strings.Count(body, acknowledgementMarker) != 1 {
		return nil, ErrMalformedAcknowledgement
	}

	start := strings.Index(body, acknowledgementPrefix)
	if start < 0 || !strings.HasSuffix(body, acknowledgementSuffix) {
		return nil, ErrMalformedAcknowledgement
	}

	payload, complete := strings.CutSuffix(body[start+len(acknowledgementPrefix):], acknowledgementSuffix)
	if !complete {
		return nil, ErrMalformedAcknowledgement
	}

	var ids []int64
	seen := make(map[int64]struct{})
	for token := range strings.SplitSeq(payload, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(token), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: parsing comment ID: %w", ErrMalformedAcknowledgement, err)
		}

		if id <= 0 {
			return nil, fmt.Errorf("%w: comment IDs must be positive", ErrMalformedAcknowledgement)
		}

		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("%w: duplicate comment ID %d", ErrMalformedAcknowledgement, id)
		}

		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	return ids, nil
}

// FormatAcknowledgement renders a complete batch as one or more comment bodies without posting them.
// Each body carries the marker for its own results, so a partially posted sequence stays recoverable.
// The caller must confirm persistence before supplying commitURL. Selected results
// require that URL. No-change results still require a freshly verified assessment.
func FormatAcknowledgement(issueURL, commitURL string, results []CommentResult) ([]string, error) {
	return formatAcknowledgement(issueURL, commitURL, results, nil)
}

func formatAcknowledgement(
	issueURL, commitURL string,
	results []CommentResult,
	relatedIssues []string,
) ([]string, error) {
	issue, err := acknowledgementURL(issueURL)
	if err != nil {
		return nil, fmt.Errorf("invalid issue URL: %w", err)
	}

	if commitURL != "" {
		if _, err = acknowledgementURL(commitURL); err != nil {
			return nil, fmt.Errorf("invalid commit URL: %w", err)
		}
	}

	if err = validateAcknowledgementResults(results, commitURL); err != nil {
		return nil, err
	}

	preamble, err := acknowledgementPreamble(commitURL, relatedIssues)
	if err != nil {
		return nil, err
	}

	sections := make([]acknowledgementSection, 0, len(results))
	for _, result := range results {
		sections = append(sections, acknowledgementSection{id: result.Comment.ID, text: formatResult(issue, result)})
	}

	parts := packAcknowledgement(preamble, sections)
	bodies := make([]string, 0, len(parts))
	for i, part := range parts {
		body := renderAcknowledgementPart(part, i, len(parts))
		if len(body) > maxAcknowledgementBytes {
			return nil, errors.New("triage acknowledgement exceeds the comment size limit")
		}

		bodies = append(bodies, body)
	}

	return bodies, nil
}

type acknowledgementSection struct {
	id   int64
	text string
}

type acknowledgementPart struct {
	preamble string
	sections []acknowledgementSection
}

func acknowledgementPreamble(commitURL string, relatedIssues []string) (string, error) {
	var preamble strings.Builder
	if len(relatedIssues) > 0 {
		preamble.WriteString(
			"**Issue association conflict.** No changes were committed. Resolve this and submit new commands.\n\n",
		)
		for _, link := range relatedIssues {
			if _, err := acknowledgementURL(link); err != nil {
				return "", fmt.Errorf("invalid related issue URL: %w", err)
			}

			fmt.Fprintf(&preamble, "- Existing issue: <a href=\"%s\">%s</a>\n",
				html.EscapeString(link), html.EscapeString(link))
		}

		preamble.WriteString("\n")
	}

	if commitURL != "" {
		fmt.Fprintf(&preamble, "Assessment commit: <a href=\"%s\">view commit</a>\n\n", html.EscapeString(commitURL))
	}

	return preamble.String(), nil
}

func formatResult(issue *url.URL, result CommentResult) string {
	var text strings.Builder

	fmt.Fprintf(&text, "### %s by %s\n\n",
		commentLink(issue, result.Comment.ID), html.EscapeString("@"+result.Comment.Author))

	switch result.Outcome {
	case OutcomeSelected:
		text.WriteString("**Applied.** The requested change was committed.\n\n")
	case OutcomeAlreadyMatching:
		text.WriteString("**Already matching.** The requested manual state is already present.\n\n")
	case OutcomeSuperseded:
		fmt.Fprintf(&text, "**Superseded.** A newer valid command was selected in %s.\n\n",
			commentLink(issue, result.SupersededBy))
	case OutcomeRejected:
		fmt.Fprintf(&text, "**Rejected.**\n\n<pre>%s</pre>\n\n", html.EscapeString(truncateReason(result.Err.Error())))
	}

	return text.String()
}

// packAcknowledgement keeps results in submission order. Superseded commands precede their
// winners, so posting parts in order never acknowledges a winner before the commands it replaced.
func packAcknowledgement(preamble string, sections []acknowledgementSection) []acknowledgementPart {
	var parts []acknowledgementPart

	current := acknowledgementPart{preamble: preamble}
	size := partOverheadBytes + len(preamble)
	for _, section := range sections {
		sectionSize := len(section.text) + markerIDBytes
		if len(current.sections) > 0 && size+sectionSize > maxAcknowledgementBytes {
			parts = append(parts, current)
			current = acknowledgementPart{}
			size = partOverheadBytes
		}

		current.sections = append(current.sections, section)
		size += sectionSize
	}

	return append(parts, current)
}

func renderAcknowledgementPart(part acknowledgementPart, index, total int) string {
	var body strings.Builder

	body.WriteString(acknowledgementHeading + "\n\n")
	if total > 1 {
		fmt.Fprintf(&body, "Part %d of %d.\n\n", index+1, total)
	}

	body.WriteString(part.preamble)

	for _, section := range part.sections {
		body.WriteString(section.text)
	}

	body.WriteString(acknowledgementPrefix)
	for i, section := range part.sections {
		if i > 0 {
			body.WriteByte(',')
		}

		body.WriteString(strconv.FormatInt(section.id, 10))
	}

	body.WriteString(acknowledgementSuffix + "\n")

	return body.String()
}

func truncateReason(reason string) string {
	if len(reason) <= maxRejectionReasonBytes {
		return reason
	}

	cut := maxRejectionReasonBytes
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}

	return reason[:cut] + " ... (truncated)"
}

func validateAcknowledgementResults(results []CommentResult, commitURL string) error {
	if len(results) == 0 {
		return errors.New("cannot acknowledge an empty batch")
	}

	comments := make([]Comment, 0, len(results))
	byID := make(map[int64]BatchOutcome, len(results))
	for _, result := range results {
		comments = append(comments, result.Comment)
		byID[result.Comment.ID] = result.Outcome
	}

	if err := validateComments(comments); err != nil {
		return fmt.Errorf("invalid acknowledgement comments: %w", err)
	}

	for _, result := range results {
		if err := validateAcknowledgementResult(result, commitURL, byID); err != nil {
			return fmt.Errorf("invalid result for comment %d: %w", result.Comment.ID, err)
		}
	}

	return nil
}

func validateAcknowledgementResult(result CommentResult, commitURL string, byID map[int64]BatchOutcome) error {
	if result.Outcome != OutcomeRejected && result.Err != nil {
		return errors.New("only rejected results may contain an error")
	}
	if result.Outcome != OutcomeSuperseded && result.SupersededBy != 0 {
		return errors.New("only superseded results may reference a replacement")
	}

	switch result.Outcome {
	case OutcomeSelected:
		if commitURL == "" {
			return errors.New("selected results require a confirmed assessment commit URL")
		}
	case OutcomeAlreadyMatching:
	case OutcomeSuperseded:
		outcome, exists := byID[result.SupersededBy]
		if !exists || result.SupersededBy == result.Comment.ID ||
			(outcome != OutcomeSelected && outcome != OutcomeAlreadyMatching) {
			return errors.New("superseded result must reference a selected or already-matching command in the batch")
		}
	case OutcomeRejected:
		if result.Err == nil {
			return errors.New("rejected results require an explanation")
		}
	default:
		return fmt.Errorf("unknown outcome %q", result.Outcome)
	}

	return nil
}

func acknowledgementURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parsing URL: %w", err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.Path == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("expected an absolute HTTPS URL without credentials, query, or fragment")
	}

	return parsed, nil
}

func commentLink(issue *url.URL, id int64) string {
	link := *issue
	link.Fragment = "issuecomment-" + strconv.FormatInt(id, 10)

	return fmt.Sprintf("<a href=\"%s\">Comment #%d</a>", html.EscapeString(link.String()), id)
}
