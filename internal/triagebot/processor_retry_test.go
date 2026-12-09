package triagebot_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type processorRoundTripFunc func(*http.Request) (*http.Response, error)

func (f processorRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestProcessorCancellationDuringRetryWait(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		requests := 0
		client, err := gogithub.NewClient(gogithub.WithHTTPClient(&http.Client{
			Transport: processorRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, processorIssuePath, r.URL.Path)
				return nil, io.ErrUnexpectedEOF
			}),
		}))
		require.NoError(t, err)

		cfg := processorConfig()
		cfg.RetryDelay = time.Hour
		s, err := triagebot.NewProcessor(client, cfg)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		started := time.Now()
		done := make(chan error, 1)
		// The test cancels and waits for the processing goroutine before returning.
		go func() {
			done <- s.ProcessIssue(ctx, 42)
		}()

		synctest.Wait()
		assert.Equal(t, 1, requests)
		require.Empty(t, done, "processing should be waiting to retry")

		cancel()
		select {
		case processErr := <-done:
			require.ErrorIs(t, processErr, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("processing did not stop after cancellation")
		}

		assert.Equal(t, 1, requests)
		assert.Less(t, time.Since(started), time.Second)
	})
}

func TestProcessorDoesNotRetryRateLimits(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		status  int
		primary bool
	}{
		{"primary forbidden", http.StatusForbidden, true},
		{"primary too many requests", http.StatusTooManyRequests, true},
		{"secondary forbidden", http.StatusForbidden, false},
		{"secondary too many requests", http.StatusTooManyRequests, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				requests := 0
				client, err := gogithub.NewClient(gogithub.WithHTTPClient(&http.Client{
					Transport: processorRoundTripFunc(func(r *http.Request) (*http.Response, error) {
						requests++
						assert.Equal(t, http.MethodGet, r.Method)
						assert.Equal(t, processorIssuePath, r.URL.Path)

						header := make(http.Header)
						body := `{"message":"API rate limit exceeded"}`
						if tc.primary {
							header.Set("X-Ratelimit-Remaining", "0")
							header.Set("X-Ratelimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
						} else {
							header.Set("Retry-After", "60")
							body = `{"message":"Secondary rate limit exceeded","documentation_url":` +
								`"https://docs.github.com/rest/using-the-rest-api/` +
								`rate-limits-for-the-rest-api#about-secondary-rate-limits"}`
						}

						return &http.Response{
							StatusCode: tc.status, Header: header,
							Body: io.NopCloser(strings.NewReader(body)), Request: r,
						}, nil
					}),
				}))
				require.NoError(t, err)

				cfg := processorConfig()
				cfg.RetryDelay = time.Second
				s, err := triagebot.NewProcessor(client, cfg)
				require.NoError(t, err)

				started := time.Now()
				err = s.ProcessIssue(t.Context(), 42)

				if tc.primary {
					var rateErr *gogithub.RateLimitError
					require.ErrorAs(t, err, &rateErr)
				} else {
					var rateErr *gogithub.AbuseRateLimitError
					require.ErrorAs(t, err, &rateErr)
				}

				assert.Equal(t, 1, requests)
				// Cached rate limits can suppress HTTP calls even if the processor retries.
				assert.Zero(t, time.Since(started), "rate limits must not enter the retry wait")
			})
		})
	}
}

func TestProcessorRescansAfterWriteTransportFailure(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
	}{
		{"EOF", io.EOF},
		{"truncated response", io.ErrUnexpectedEOF},
		{"network timeout", &net.DNSError{Err: "timeout", IsTimeout: true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			client := f.client(t)
			httpClient := client.Client()
			transport := httpClient.Transport
			failed := false
			httpClient.Transport = processorRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := transport.RoundTrip(r)
				if err != nil || r.Method != http.MethodPut || failed {
					return resp, err
				}

				// Persist the write, then simulate losing its response on the connection.
				_, readErr := io.Copy(io.Discard, resp.Body)
				assert.NoError(t, readErr)
				assert.NoError(t, resp.Body.Close())
				failed = true
				return nil, tc.err
			})

			client, err := gogithub.NewClient(
				gogithub.WithHTTPClient(httpClient),
				gogithub.WithURLs(new(client.BaseURL()), nil),
			)
			require.NoError(t, err)

			s, err := triagebot.NewProcessor(client, processorConfig())
			require.NoError(t, err)

			require.NoError(t, s.ProcessIssue(t.Context(), 42))
			assert.True(t, failed)

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 2, f.requests["GET "+processorCommentsPath])
			assert.Equal(t, 2, f.requests["GET "+processorAssessmentPath])
			assert.Equal(t, 1, f.requests["PUT "+processorAssessmentPath])
			assert.Equal(t, 1, f.writes)
			assert.Equal(t, 1, f.posts)
			assert.Equal(t, "confirmed", f.rec.Screening.Manual.Justification)
			assert.Contains(t, f.acknowledgement, "**Already matching.**")
			assert.NotContains(t, f.acknowledgement, "**Applied.**")
		})
	}
}

func TestProcessorStopsWithoutAcknowledgingOperationalFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(*processorFixture)
	}{
		{"PR", func(f *processorFixture) { f.issue.PullRequestLinks = &gogithub.PullRequestLinks{} }},
		{"bad title", func(f *processorFixture) { f.issue.Title = new("not a CVE") }},
		{"colon suffix", func(f *processorFixture) { f.issue.Title = new("CVE-2024-1234: description") }},
		{"whitespace suffix", func(f *processorFixture) { f.issue.Title = new("CVE-2024-1234 description") }},
		{"malformed trusted acknowledgement", func(f *processorFixture) {
			f.comments = append(f.comments, appComment(2, "<!-- glvd2-triage-ack: broken -->"))
		}},
		{"unknown membership state", func(f *processorFixture) { f.memberships["alice"] = "unknown" }},
		{"missing team", func(f *processorFixture) {
			f.hook = respondWith(http.MethodGet, processorTeamPath, http.StatusNotFound)
		}},
		{"incomplete team", func(f *processorFixture) {
			f.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != processorTeamPath {
					return false
				}

				writeRepositoryResponse(t, w, `{}`)
				return true
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			tc.setup(f)
			before := cloneRecord(t, f.rec)
			s := f.processor(t, processorConfig())

			require.Error(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Zero(t, f.writes)
			assert.Zero(t, f.posts)
			assert.Equal(t, before, f.rec)
			assert.LessOrEqual(t, f.requests["GET "+processorCommentsPath], 1)
		})
	}
}

func TestProcessorDoesNotRetryMalformedReads(t *testing.T) {
	t.Parallel()

	for _, response := range []string{`{"number":`, `{"number":"invalid"}`} {
		t.Run(response, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodGet || r.URL.Path != processorIssuePath {
					return false
				}

				writeRepositoryResponse(t, w, response)
				return true
			}
			s := f.processor(t, processorConfig())

			err := s.ProcessIssue(t.Context(), 42)

			require.Error(t, err)
			require.NotErrorIs(t, err, triagebot.ErrAssessmentWriteUnconfirmed)
			require.NotErrorIs(t, err, triagebot.ErrAcknowledgementUnconfirmed)

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 1, f.requests["GET "+processorIssuePath])
			assert.Zero(t, f.writes)
			assert.Zero(t, f.posts)
		})
	}
}

func TestProcessorBoundsRetriesAndDoesNotAcknowledgeFailure(t *testing.T) {
	t.Parallel()

	cases := []struct {
		status       int
		wantAttempts int
	}{
		{http.StatusConflict, 3},
		{http.StatusServiceUnavailable, 3},
		{http.StatusForbidden, 1},
	}

	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.hook = respondWith(http.MethodPut, processorAssessmentPath, tc.status)
			s := f.processor(t, processorConfig())

			require.Error(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, tc.wantAttempts, f.requests["GET "+processorCommentsPath])
			assert.Zero(t, f.posts)
			assert.Zero(t, f.writes)
		})
	}
}

func TestProcessorSucceedsOnFinalAttempt(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || r.URL.Path != processorCommentsPath ||
			f.requests["GET "+processorCommentsPath] >= 3 {
			return false
		}

		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 3, f.requests["GET "+processorCommentsPath])
	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 1, f.posts)
}

func TestProcessorCancellationDuringRequestStopsRetries(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	f.hook = func(w http.ResponseWriter, _ *http.Request) bool {
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}

	cfg := processorConfig()
	cfg.RetryDelay = time.Hour
	s := f.processor(t, cfg)

	require.Error(t, s.ProcessIssue(ctx, 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 1, f.requests["GET "+processorIssuePath])
	assert.Zero(t, f.posts)
}
