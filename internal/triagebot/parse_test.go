package triagebot_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func relevantLinux(reason string) triagebot.ScreeningCommand {
	return triagebot.ScreeningCommand{
		Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: reason,
	}
}

func TestParseComment(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
		want triagebot.Command
	}{
		{
			name: "relevant",
			body: "/relevant pkg=linux -- confirmed reachable",
			want: relevantLinux("confirmed reachable"),
		},
		{
			name: "relevant with package list",
			body: "/relevant pkg=openssl,linux,openssl -- confirmed in both",
			want: triagebot.ScreeningCommand{
				Status: assessment.RelevanceRelevant, Packages: []string{"linux", "openssl"},
				Justification: "confirmed in both",
			},
		},
		{
			name: "not relevant",
			body: "/not-relevant -- false positive",
			want: triagebot.ScreeningCommand{Status: assessment.RelevanceNotRelevant, Justification: "false positive"},
		},
		{
			name: "outer whitespace and blank lines",
			body: "\r\n \n  /relevant pkg=linux\t--\tconfirmed reachable  \r\n\t\n",
			want: relevantLinux("confirmed reachable"),
		},
		{
			name: "affectedness",
			body: "/affectedness release=1592.15 pkg=linux status=not-affected -- subsystem not compiled",
			want: triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusNotAffected,
				Justification: "subsystem not compiled",
			},
		},
		{
			name: "reordered arguments",
			body: "/affectedness status=fixed pkg=linux release=1592.15 -- fix included",
			want: triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusFixed,
				Justification: "fix included",
			},
		},
		{
			name: "free text preserves whitespace quotes equals signs and separators",
			body: "/affectedness release=1592.15 pkg=linux status=affected -- " +
				"confirmed  with\tconfig=\"yes\" -- reason=it's enabled",
			want: triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusAffected,
				Justification: "confirmed  with\tconfig=\"yes\" -- reason=it's enabled",
			},
		},
		{
			name: "unknown is a manual affectedness decision",
			body: "/affectedness release=1592.15 pkg=linux status=unknown -- needs investigation",
			want: triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusUnknown,
				Justification: "needs investigation",
			},
		},
		{
			name: "clear screening",
			body: "/clear screening -- use automatic screening",
			want: triagebot.ClearCommand{Screening: true, Justification: "use automatic screening"},
		},
		{
			name: "clear screening with whitespace",
			body: "/clear\tscreening\t -- use automatic screening",
			want: triagebot.ClearCommand{Screening: true, Justification: "use automatic screening"},
		},
		{
			name: "clear package",
			body: "/clear release=1592.15 pkg=linux -- obsolete override",
			want: triagebot.ClearCommand{Release: "1592.15", Pkg: "linux", Justification: "obsolete override"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.ParseComment(tc.body)
			require.NoError(t, err)
			assert.Equal(t, tc.want, s)
		})
	}
}

func TestParseCommentRejectsInvalidCommands(t *testing.T) {
	t.Parallel()

	cases := []string{
		"/relevant",
		"/relevant --",
		"/relevant pkg=linux -- \t",
		"/relevant --confirmed reachable",
		"/relevant confirmed reachable",
		"/relevant reason=confirmed reachable",
		"/relevant extra=value -- confirmed",
		"/relevant -- confirmed without packages",
		"/relevant pkg= -- empty package list",
		"/relevant pkg=linux, -- trailing separator",
		"/relevant pkg=linux,,openssl -- empty list element",
		"/relevant pkg=pkg:deb/debian/linux -- purl instead of name",
		"/relevant pkg=Linux -- uppercase name",
		"/relevant pkg=linux pkg=openssl -- repeated flag",
		"/not-relevant pkg=linux -- not-relevant takes no packages",
		"/not-relevant product not shipped",
		"/not-relevant \t",
		"/affectedness",
		"/affectedness release=1592.15 -- reason",
		"/affectedness pkg=linux status=fixed -- reason",
		"/affectedness release=1592.15 pkg=linux -- reason",
		"/affectedness release=1592.15 pkg=linux status=invalid -- reason",
		"/affectedness release=1592.15 pkg=linux status=fixed",
		"/affectedness release=1592.15 pkg=linux status=fixed -- \t",
		"/affectedness release=1592.15 pkg=linux status=fixed status=affected -- reason",
		"/affectedness release=1592.15 pkg=linux status=fixed fix included without separator",
		"/affectedness release=1592.15 pkg=linux status=fixed reason=fix included",
		"/affectedness release=1592.15 pkg=pkg:deb/debian/linux status=fixed -- purl instead of name",
		"/affectedness release=1592.15 pkg=Linux status=fixed -- uppercase name",
		"/affectedness release=1592.15 release=2150.8.0 pkg=linux status=fixed -- reason",
		"/affectedness release=1592.15 pkg=linux pkg=openssl status=fixed -- reason",
		"/affectedness release=1592.15 pkg=linux status=fixed extra=value -- reason",
		"/affectedness release= pkg=linux status=fixed -- reason",
		"/affectedness release=1592.15 pkg= status=fixed -- reason",
		"/affectedness release=1592.15 pkg=linux status= -- reason",
		"/affectedness release=1592.15 pkg=linux status=fixed-- reason",
		"/affectedness -- release=1592.15 pkg=linux status=fixed reason",
		"/clear",
		"/clear --",
		"/clear -- reason",
		"/clear -- \t",
		"/clear screening",
		"/clear screening --",
		"/clear screening -- \t",
		"/clear screening release=1592.15 pkg=linux -- reason",
		"/clear screening release=1592.15 -- reason",
		"/clear screening pkg=linux -- reason",
		"/clear screening screening -- reason",
		"/clear screeningXYZ -- reason",
		"/clear reason=obsolete override",
		"/clear release=1592.15 -- reason",
		"/clear pkg=linux -- reason",
		"/clear release=1592.15 pkg=linux",
		"/clear release=1592.15 pkg=linux status=unknown -- reason",
		"/clear release=1592.15 pkg=linux pkg=openssl -- reason",
		"/clear release= -- reason",
		"/clear release=1592.15 pkg= -- reason",
		"/clear release=1592.15 pkg=pkg:deb/gardenlinux/linux -- purl instead of name",
	}

	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.ParseComment(body)
			require.Error(t, err)
			require.NotErrorIs(t, err, triagebot.ErrNotACommand)
			assert.Nil(t, s)
		})
	}
}

func TestParseCommentRejectsMultilineCommands(t *testing.T) {
	t.Parallel()

	for _, newline := range []string{"\n", "\r\n", "\r", "\u0085", "\u2028", "\u2029"} {
		for _, body := range []string{
			"/relevant pkg=linux -- confirmed" + newline + "reachable",
			"/relevant pkg=linux -- confirmed" + newline + "More context",
			"/relevant" + newline + "-- confirmed",
			"/relevant --" + newline + "confirmed",
			"/affectedness release=1592.15" + newline + "pkg=linux status=fixed -- confirmed",
			"/clear screening -- obsolete" + newline + "/relevant pkg=linux -- confirmed",
		} {
			t.Run(body, func(t *testing.T) {
				t.Parallel()

				s, err := triagebot.ParseComment(body)
				require.Error(t, err)
				require.NotErrorIs(t, err, triagebot.ErrNotACommand)
				assert.Nil(t, s)
			})
		}
	}
}

func TestParseCommentIgnoresDiscussion(t *testing.T) {
	t.Parallel()

	cases := []string{
		"", " \n\t", "ordinary discussion", "See https://example.com/path", "Use /clear to undo",
		"Context\nMore discussion", "Use /clear to undo\r\nMore context",
		"Crash in\n/usr/lib/x86_64-linux-gnu/libssl.so", "Reproduce with\n/tmp/poc --flag\nthen check",
		"/usr/bin/foo\nsegfaults", "/usr/bin/foo segfaults", "Typo\n/relevnt -- reason", "/relevnt -- reason",
		"Context\n/relevant pkg=linux -- confirmed", "Context\r\n/clear screening -- reason",
		"/unknown -- reason\n/relevant pkg=linux -- confirmed",
		"/relevantXYZ -- reason", "/not-relevantXYZ -- reason",
		"/affectednessXYZ release=1592.15 pkg=linux status=fixed -- reason", "/clearXYZ -- reason",
		"/relevant--reason", "/override release=1592.15 pkg=linux status=fixed -- reason",
		"/unknown -- reason", "/rescore release=1592.15 pkg=linux score=4.2 -- reason",
		"/notes -- reason", "/reopen -- reason",
	}

	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.ParseComment(body)
			require.ErrorIs(t, err, triagebot.ErrNotACommand)
			assert.Nil(t, s)
		})
	}
}
