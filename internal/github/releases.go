package github

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gardenlinux/glvd2/internal/whttp"
)

// ReleaseAsset records published metadata for an input to a release analysis.
type ReleaseAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest,omitempty"`
}

// ReleaseAssets records discovered SBOM assets and their release metadata.
type ReleaseAssets struct {
	DiscoveredAt time.Time      `json:"discovered_at"`
	ReleaseID    int64          `json:"release_id"`
	Tag          string         `json:"tag"`
	Assets       []ReleaseAsset `json:"assets"`
}

// DiscoverSBOMs discovers published Garden Linux SBOMs using the authenticated client.
func DiscoverSBOMs(ctx context.Context, version string) (ReleaseAssets, error) {
	client, err := NewClient()
	if err != nil {
		return ReleaseAssets{}, err
	}

	return discoverSBOMs(ctx, client, "https://api.github.com", version)
}

func discoverSBOMs(ctx context.Context, client *whttp.HTTPClient, apiURL, tag string) (ReleaseAssets, error) {
	var result ReleaseAssets

	releasesURL := strings.TrimRight(apiURL, "/") + "/repos/gardenlinux/gardenlinux/releases"
	endpoint := releasesURL + "/tags/" + url.PathEscape(tag)

	release, _, err := whttp.GetJSON[struct {
		ID  int64  `json:"id"`
		Tag string `json:"tag_name"`
	}](ctx, client, endpoint)
	if err != nil {
		return result, fmt.Errorf("getting release %s: %w", tag, err)
	}

	if release.ID <= 0 || release.Tag != tag {
		return result, fmt.Errorf("invalid release identity for %q", tag)
	}

	result = ReleaseAssets{ReleaseID: release.ID, Tag: tag}

	// Enumerate every asset page rather than using the embedded release asset list.
	next := fmt.Sprintf("%s/%d/assets?per_page=100", releasesURL, release.ID)

	seenPages := make(map[string]bool)

	for next != "" {
		if err = ctx.Err(); err != nil {
			return ReleaseAssets{}, err
		}

		if seenPages[next] {
			return ReleaseAssets{}, fmt.Errorf("repeated release asset page %q", next)
		}

		seenPages[next] = true

		assets, response, pageErr := whttp.GetJSON[[]ReleaseAsset](ctx, client, next)
		if pageErr != nil {
			return ReleaseAssets{}, fmt.Errorf("listing release assets: %w", pageErr)
		}

		if assets == nil {
			return ReleaseAssets{}, fmt.Errorf("release asset page %q is not an array", next)
		}

		for _, asset := range assets {
			if strings.HasSuffix(asset.Name, ".sbom") {
				result.Assets = append(result.Assets, asset)
			}
		}

		next = response.LinkHeader.Next
	}

	slices.SortFunc(result.Assets, func(a, b ReleaseAsset) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})

	result.DiscoveredAt = time.Now().UTC()

	return result, nil
}
