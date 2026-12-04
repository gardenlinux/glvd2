package pkgbuild_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/gardenlinux/glvd2/internal/configpath"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	overrideReason             = "Use upstream branch evidence."
	mismatchedStoreVersionJSON = `{"version":999}`
)

func overrideFile(t *testing.T, content string) configpath.SafePath {
	t.Helper()

	path := filepath.Join(t.TempDir(), "overrides.toml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	return configpath.SafePath(path)
}

func linuxOverrides(t *testing.T, provenance pkgbuild.Provenance) pkgbuild.ProvenanceOverrides {
	t.Helper()

	path := overrideFile(t, fmt.Sprintf("[linux]\nprovenance = %q\nreason = %q\n", provenance, overrideReason))
	rules, err := pkgbuild.LoadProvenanceOverrides(t.Context(), path)
	require.NoError(t, err)

	return rules
}

func TestProvenanceOverridesValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		content string
		valid   bool
	}{
		{name: "empty", valid: true},
		{name: "comments", content: "# intentionally empty", valid: true},
		{
			name: "multiple rules", valid: true,
			content: "[linux]\nprovenance='unknown'\nreason='policy'\n" +
				"[openssl]\nprovenance='taken-from-testing'\nreason='pool'",
		},
		{name: "malformed", content: "[linux"},
		{name: "duplicate table", content: "[linux]\n[linux]"},
		{name: "duplicate field", content: "[linux]\nreason='a'\nreason='b'"},
		{name: "unknown field", content: "[linux]\nprovenance='unknown'\nreason='policy'\nversion='6.12'"},
		{name: "nested field", content: "[linux]\nprovenance='unknown'\nreason='policy'\n[linux.extra]\nname='x'"},
		{name: "invalid source", content: "['Linux']\nprovenance='unknown'\nreason='policy'"},
		{name: "namespace selector", content: "['debian/linux']\nprovenance='unknown'\nreason='policy'"},
		{name: "wildcard", content: "['linux*']\nprovenance='unknown'\nreason='policy'"},
		{name: "invalid provenance", content: "[linux]\nprovenance='upstream'\nreason='policy'"},
		{name: "missing provenance", content: "[linux]\nreason='policy'"},
		{name: "missing reason", content: "[linux]\nprovenance='unknown'"},
		{name: "empty reason", content: "[linux]\nprovenance='unknown'\nreason=''"},
		{name: "blank reason", content: "[linux]\nprovenance='unknown'\nreason=\" \\t \""},
		{name: "wrong type", content: "[linux]\nprovenance=1\nreason='policy'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := overrideFile(t, tc.content)
			_, err := pkgbuild.LoadProvenanceOverrides(t.Context(), path)
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), string(path))
			}
		})
	}
}

func TestProvenanceOverridesFileErrors(t *testing.T) {
	t.Parallel()

	for _, path := range []string{filepath.Join(t.TempDir(), "missing.toml"), t.TempDir()} {
		_, err := pkgbuild.LoadProvenanceOverrides(t.Context(), configpath.SafePath(path))
		require.Error(t, err)
		assert.Contains(t, err.Error(), path)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := pkgbuild.LoadProvenanceOverrides(ctx, overrideFile(t, ""))
	require.ErrorIs(t, err, context.Canceled)
}

func TestProvenanceOverridesAllValuesAndExactNames(t *testing.T) {
	t.Parallel()

	for _, target := range []pkgbuild.Provenance{
		pkgbuild.ProvenanceTakenFromTesting, pkgbuild.ProvenancePatchedFromDebian,
		pkgbuild.ProvenanceBuiltFromUpstream, pkgbuild.ProvenanceUnknown,
	} {
		t.Run(string(target), func(t *testing.T) {
			t.Parallel()

			store := newStore(t)
			s := pkgbuild.NewAnalyzerWithOverrides(store, newFakeFetcher(), linuxOverrides(t, target))
			for _, name := range []string{"linux", "linux-tools", "linux-headers", "util-linux"} {
				for _, version := range []string{"6.12.119-1gl15~bp1877", "6.18.65-1gl0~bp2150"} {
					got, err := s.Analyze(t.Context(), name, version)
					require.NoError(t, err)

					assert.Empty(t, got.Signals)
					assert.Empty(t, got.Repo)
					assert.Empty(t, got.FixedCVEs)
					if name == "linux" {
						assert.Equal(t, target, got.Provenance)
						assert.Equal(t, &pkgbuild.ProvenanceOverride{
							Automatic: pkgbuild.AutomaticProvenanceDecision{
								Provenance: pkgbuild.ProvenanceTakenFromTesting,
							},
							Configured: pkgbuild.ConfiguredProvenanceOverride{
								Provenance: target,
								Reason:     overrideReason,
							},
						}, got.ProvenanceOverride)
					} else {
						want, analyzeErr := newAnalyzer(t, newFakeFetcher()).Analyze(t.Context(), name, version)
						require.NoError(t, analyzeErr)
						assert.Equal(t, want, got)

						data, marshalErr := json.Marshal(got)
						require.NoError(t, marshalErr)
						assert.NotContains(t, string(data), "provenance_override")
					}
				}
			}

			for _, namespace := range []string{"debian", "gardenlinux"} {
				got, err := store.LookupByPURL("pkg:deb/" + namespace + "/linux@6.18.65-1gl0~bp2150")
				require.NoError(t, err)
				assert.Equal(t, target, got.Provenance)
				require.NotNil(t, got.ProvenanceOverride)
			}
		})
	}
}

func TestProvenanceOverrideVerifiedLinuxRecipe(t *testing.T) {
	t.Parallel()

	tc, f := loadAnalyzeCase(t, "testdata/overrides/linux")
	detected, err := newAnalyzer(t, f).Analyze(t.Context(), tc.Input.SourcePkgName, tc.Input.Version)
	require.NoError(t, err)

	data, err := json.Marshal(detected)
	require.NoError(t, err)
	assert.JSONEq(t, string(tc.Expected), string(data))

	store := newStore(t)
	s := pkgbuild.NewAnalyzerWithOverrides(store, f, linuxOverrides(t, pkgbuild.ProvenanceBuiltFromUpstream))
	got, err := s.Analyze(t.Context(), tc.Input.SourcePkgName, tc.Input.Version)
	require.NoError(t, err)

	want := detected
	want.Provenance = pkgbuild.ProvenanceBuiltFromUpstream
	want.ProvenanceOverride = &pkgbuild.ProvenanceOverride{
		Automatic:  pkgbuild.AutomaticProvenanceDecision{Provenance: detected.Provenance},
		Configured: pkgbuild.ConfiguredProvenanceOverride{Provenance: want.Provenance, Reason: overrideReason},
	}
	assert.Equal(t, want, got)

	calls := maps.Clone(f.fileCalls)
	commits := maps.Clone(f.commitCalls)
	memoized, err := s.Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	assert.Equal(t, got, memoized)

	// A changed live rule must not rewrite a persisted decision at the same version.
	s = pkgbuild.NewAnalyzerWithOverrides(store, f, linuxOverrides(t, pkgbuild.ProvenanceUnknown))
	cached, err := s.Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	assert.Equal(t, got, cached)
	assert.Equal(t, calls, f.fileCalls)
	assert.Equal(t, commits, f.commitCalls)
}

func TestProvenanceOverrideMissingRecipe(t *testing.T) {
	t.Parallel()

	f := newFakeFetcher()
	f.tags["package-linux@1-1gl1"] = "sha"
	s := pkgbuild.NewAnalyzerWithOverrides(newStore(t), f, linuxOverrides(t, pkgbuild.ProvenanceBuiltFromUpstream))
	got, err := s.Analyze(t.Context(), "linux", "1-1gl1")
	require.NoError(t, err)

	assert.Equal(t, pkgbuild.ProvenanceBuiltFromUpstream, got.Provenance)
	require.NotNil(t, got.ProvenanceOverride)
	assert.Equal(t, pkgbuild.ProvenanceTakenFromTesting, got.ProvenanceOverride.Automatic.Provenance)
	assert.Equal(t, "sha", got.TagCommit)
	assert.Empty(t, got.Signals)
	assert.Empty(t, got.FixedCVEs)
}

func TestProvenanceOverrideStoreLifetime(t *testing.T) {
	t.Parallel()

	cfg := &config.AppConfig{PkgBuildStoreDir: t.TempDir()}
	store := pkgbuild.NewStore(cfg)
	require.NoError(t, store.Prepare(t.Context()))

	tc, f := loadAnalyzeCase(t, "testdata/overrides/linux")
	_, err := pkgbuild.NewAnalyzer(store, f).Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	require.NoError(t, store.Save(pkgbuild.Analysis{PkgName: "unvisited", Version: "1-1"}))

	marker := filepath.Join(cfg.PkgBuildStoreDir, "version.json")
	require.NoError(t, os.WriteFile(marker, []byte(mismatchedStoreVersionJSON), 0o600))
	require.NoError(t, store.Prepare(t.Context()))

	s := pkgbuild.NewAnalyzerWithOverrides(store, f, linuxOverrides(t, pkgbuild.ProvenanceBuiltFromUpstream))
	got, err := s.Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	require.NotNil(t, got.ProvenanceOverride)

	persisted, err := store.Lookup("linux", tc.Input.Version)
	require.NoError(t, err)
	assert.Equal(t, got, persisted)
	assert.NoFileExists(t, filepath.Join(cfg.PkgBuildStoreDir, "packages", "unvisited.json"))

	store = pkgbuild.NewStore(cfg)
	require.NoError(t, store.Prepare(t.Context()))
	sameVersion, err := pkgbuild.NewAnalyzer(store, f).Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	assert.Equal(t, got, sameVersion)

	require.NoError(t, os.WriteFile(marker, []byte(mismatchedStoreVersionJSON), 0o600))
	require.NoError(t, store.Prepare(t.Context()))
	removed, err := pkgbuild.NewAnalyzer(store, f).Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	assert.Nil(t, removed.ProvenanceOverride)
	assert.Equal(t, pkgbuild.ProvenanceUnknown, removed.Provenance)
	assert.Equal(t, 3, f.fileCalls["package-linux@"+got.TagCommit+":prepare_source"])
}

func TestProvenanceOverrideRegeneratesFlatStoreMetadataOnVersionMismatch(t *testing.T) {
	t.Parallel()

	cfg := &config.AppConfig{PkgBuildStoreDir: t.TempDir()}
	dir := filepath.Join(cfg.PkgBuildStoreDir, "packages")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(
		t,
		os.WriteFile(filepath.Join(cfg.PkgBuildStoreDir, "version.json"), []byte(mismatchedStoreVersionJSON), 0o600),
	)

	tc, f := loadAnalyzeCase(t, "testdata/overrides/linux")
	incompatible := fmt.Sprintf(`{"versions":{%q:{"pkg_name":"linux","version":%q,"provenance":"built-from-upstream",
		"provenance_override":{"detected_provenance":"unknown","reason":"Old policy"}}}}`,
		tc.Input.Version, tc.Input.Version)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "linux.json"), []byte(incompatible), 0o600))

	store := pkgbuild.NewStore(cfg)
	require.NoError(t, store.Prepare(t.Context()))
	s := pkgbuild.NewAnalyzerWithOverrides(store, f, linuxOverrides(t, pkgbuild.ProvenanceBuiltFromUpstream))
	got, err := s.Analyze(t.Context(), "linux", tc.Input.Version)
	require.NoError(t, err)
	require.NotNil(t, got.ProvenanceOverride)

	assert.Equal(t, pkgbuild.ProvenanceUnknown, got.ProvenanceOverride.Automatic.Provenance)
	assert.Equal(t, got.Provenance, got.ProvenanceOverride.Configured.Provenance)
	assert.Equal(t, overrideReason, got.ProvenanceOverride.Configured.Reason)
	assert.Equal(t, "6.18.65", got.Signals.UpstreamVersion)
	assert.Equal(t, 1, f.fileCalls["package-linux@"+got.TagCommit+":prepare_source"])

	data, err := json.Marshal(got.ProvenanceOverride)
	require.NoError(t, err)
	assert.JSONEq(t, `{"automatic":{"provenance":"unknown"},"configured":{
		"provenance":"built-from-upstream","reason":"Use upstream branch evidence."}}`, string(data))
}

type failingOverrideFetcher struct {
	*fakeFetcher

	operation string
	err       error
}

func (f failingOverrideFetcher) CommitForTag(ctx context.Context, repo, tag string) (string, error) {
	if f.operation == "tag" {
		return "", f.err
	}

	return f.fakeFetcher.CommitForTag(ctx, repo, tag)
}

func (f failingOverrideFetcher) File(ctx context.Context, repo, path, ref string) (string, error) {
	if f.operation == path {
		return "", f.err
	}

	return f.fakeFetcher.File(ctx, repo, path, ref)
}

func TestProvenanceOverrideDoesNotHideErrors(t *testing.T) {
	t.Parallel()

	for _, operation := range []string{"tag", "prepare_source", "fixes_debian/series", "persistence", "parse store"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()

			tc, f := loadAnalyzeCase(t, "testdata/overrides/linux")
			cfg := &config.AppConfig{PkgBuildStoreDir: t.TempDir()}
			store := pkgbuild.NewStore(cfg)
			require.NoError(t, store.Prepare(t.Context()))

			require.NoError(t, os.MkdirAll(filepath.Join(cfg.PkgBuildStoreDir, "packages"), 0o700))
			if operation == "persistence" {
				target := filepath.Join(t.TempDir(), "missing", "linux.json")
				require.NoError(t, os.Symlink(target, filepath.Join(cfg.PkgBuildStoreDir, "packages", "linux.json")))
			}

			if operation == "parse store" {
				require.NoError(
					t,
					os.WriteFile(
						filepath.Join(cfg.PkgBuildStoreDir, "packages", "linux.json"),
						[]byte("bad json"),
						0o600,
					),
				)
			}

			failure := errors.New("fetch failed")
			s := pkgbuild.NewAnalyzerWithOverrides(store, failingOverrideFetcher{f, operation, failure},
				linuxOverrides(t, pkgbuild.ProvenanceBuiltFromUpstream))
			_, err := s.Analyze(t.Context(), "linux", tc.Input.Version)
			require.Error(t, err)
			if operation != "persistence" && operation != "parse store" {
				require.ErrorIs(t, err, failure)
			}

			if operation == "persistence" {
				assert.Equal(t, 1, f.fileCalls["package-linux@94cdc8d9b4a5028b9ca70a98ca3ffc528f688c59:prepare_source"])
				_, err = s.Analyze(t.Context(), "linux", tc.Input.Version)
				require.Error(t, err)
				assert.Equal(t, 2, f.fileCalls["package-linux@94cdc8d9b4a5028b9ca70a98ca3ffc528f688c59:prepare_source"])
			}
		})
	}
}
