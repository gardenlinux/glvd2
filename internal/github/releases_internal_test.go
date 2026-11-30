package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/whttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func respond(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()

	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

func TestDiscoverSBOMsPaginatesFiltersAndSorts(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)

		assert.Equal(t, "Bearer test", r.Header.Get("Authorization"))

		switch r.URL.RequestURI() {
		case "/repos/gardenlinux/gardenlinux/releases/tags/2150.17.0":
			respond(t, w, `{"id":42,"tag_name":"2150.17.0","assets":[{"id":999,"name":"ignored.sbom"}]}`)
		case "/repos/gardenlinux/gardenlinux/releases/42/assets?per_page=100":
			w.Header().Set("Link", `<http://`+r.Host+`/next>; rel="next"`)
			respond(t, w, `[
    {"id":2,"name":"aws-arm64.sbom","browser_download_url":"https://example.com/aws.sbom",
     "size":123,"digest":"sha256:abc"},
    {"id":3,"name":"ali-arm64.raw"}
   ]`)
		case "/next":
			respond(t, w, `[
    {"id":1,"name":"ali-amd64.sbom","browser_download_url":"https://example.com/ali.sbom","size":100},
    {"id":4,"name":"image.raw"}
   ]`)
		default:
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	defer server.Close()

	client := whttp.NewClient()
	client.Headers.Set("Authorization", "Bearer test")

	result, err := discoverSBOMs(t.Context(), client, server.URL, "2150.17.0")
	require.NoError(t, err)

	assert.EqualValues(t, 3, requests.Load())
	assert.EqualValues(t, 42, result.ReleaseID)

	require.Len(t, result.Assets, 2)

	assert.Equal(t, "ali-amd64.sbom", result.Assets[0].Name)

	assert.Equal(t, "aws-arm64.sbom", result.Assets[1].Name)
	assert.Equal(t, "sha256:abc", result.Assets[1].Digest)
	assert.Equal(t, "https://example.com/aws.sbom", result.Assets[1].URL)
}

func TestDiscoverSBOMsErrorsAreNotEmptyDiscovery(t *testing.T) {
	t.Parallel()

	cases := []string{"release HTTP", "assets HTTP", "malformed JSON", "null assets", "wrong tag", "pagination loop"}
	for _, failure := range cases {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if failure == "release HTTP" {
					w.WriteHeader(http.StatusNotFound)

					return
				}

				if r.URL.Path == "/repos/gardenlinux/gardenlinux/releases/tags/2150.17.0" {
					if failure == "wrong tag" {
						respond(t, w, `{"id":42,"tag_name":"wrong"}`)

						return
					}

					respond(t, w, `{"id":42,"tag_name":"2150.17.0"}`)
					return
				}

				switch failure {
				case "assets HTTP":
					w.WriteHeader(http.StatusForbidden)
				case "malformed JSON":
					respond(t, w, "bad JSON")
				case "null assets":
					respond(t, w, "null")
				case "pagination loop":
					w.Header().Set("Link", `<http://`+r.Host+r.URL.RequestURI()+`>; rel="next"`)
					respond(t, w, "[]")
				}
			}))

			defer server.Close()

			client := whttp.NewClient()
			client.MaxRetries = 0

			_, err := discoverSBOMs(t.Context(), client, server.URL, "2150.17.0")
			require.Error(t, err)
		})
	}
}

func TestDiscoverSBOMsCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	client := whttp.NewClient()
	client.MaxRetries = 0

	_, err := discoverSBOMs(ctx, client, "https://example.com", "2150.17.0")
	require.ErrorIs(t, err, context.Canceled)
}
