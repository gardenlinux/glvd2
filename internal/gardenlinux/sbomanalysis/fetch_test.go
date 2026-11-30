package sbomanalysis_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchChecksPublishedIntegrityAndDecodes(t *testing.T) {
	t.Parallel()

	const good = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`

	cases := []string{
		"success",
		"without digest",
		"wrong size",
		"wrong digest",
		"malformed",
		"HTTP failure",
		"canceled",
	}
	for _, test := range cases {
		t.Run(test, func(t *testing.T) {
			t.Parallel()

			body := good
			if test == "malformed" {
				body = "bad JSON"
			}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if test == "HTTP failure" {
					w.WriteHeader(http.StatusNotFound)

					return
				}

				_, err := w.Write([]byte(body))
				assert.NoError(t, err)
			}))
			defer server.Close()

			a := asset(1, "ali")
			a.URL = server.URL
			a.Size = int64(len(body))
			sum := sha256.Sum256([]byte(body))
			a.Digest = "sha256:" + hex.EncodeToString(sum[:])

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			switch test {
			case "without digest":
				a.Digest = ""
			case "wrong size":
				a.Size++
			case "wrong digest":
				a.Digest = "sha256:" + strings.Repeat("0", 64)
			case "canceled":
				cancel()
			}

			bom, err := sbomanalysis.Fetch(ctx, a)
			if test == "success" || test == "without digest" {
				require.NoError(t, err)
				require.NotNil(t, bom)
			} else {
				require.Error(t, err)
			}
		})
	}
}
