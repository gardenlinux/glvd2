package sbomanalysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/glrd"
	"github.com/gardenlinux/glvd2/internal/github"
)

const (
	dirPermissions  = 0o755
	filePermissions = 0o644
)

// ErrNotFound means the entire release directory is absent.
var ErrNotFound = errors.New("release analysis not found")

// Reference binds an analysis filename to its contents.
type Reference struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Manifest marks a fully validated snapshot, including an explicit zero-SBOM result.
type Manifest struct {
	Release      string      `json:"release"`
	ReleaseID    int64       `json:"release_id"`
	DiscoveredAt time.Time   `json:"discovered_at"`
	Analyses     []Reference `json:"analyses"`
}

// Store holds committed snapshots. Only an absent release directory permits discovery.
type Store struct{ baseDir string }

// NewStore opens the configured snapshot location without touching the filesystem.
func NewStore(baseDir string) *Store { return &Store{baseDir: baseDir} }

func analysisFilename(flavor string) string { return "analyses/" + flavor + ".json" }

func sortAnalyses(analyses []Analysis) []Analysis {
	result := slices.Clone(analyses)

	slices.SortFunc(result, func(a, b Analysis) int { return strings.Compare(a.Flavor, b.Flavor) })

	return result
}

func encode(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding SBOM analysis: %w", err)
	}

	return append(data, '\n'), nil
}

func checksum(data []byte) string {
	digest := sha256.Sum256(data)

	return hex.EncodeToString(digest[:])
}

// Load checks the snapshot's contents and current thresholds without network access.
func (s *Store) Load(ctx context.Context, release string, thresholds Thresholds) (Manifest, []Analysis, error) {
	var m Manifest

	if err := ctx.Err(); err != nil {
		return m, nil, err
	}

	if err := glrd.ValidateVersion(release); err != nil {
		return m, nil, err
	}

	dir := filepath.Join(s.baseDir, release)
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil, ErrNotFound
	}
	if err != nil {
		return m, nil, fmt.Errorf("checking release analysis: %w", err)
	}
	if !info.IsDir() {
		return m, nil, fmt.Errorf("release analysis %q is not a directory", dir)
	}

	data, err := readRegular(ctx, filepath.Join(dir, "release.json"))
	if err != nil {
		return m, nil, err
	}
	if err = json.Unmarshal(data, &m); err != nil {
		return m, nil, fmt.Errorf("decoding release manifest: %w", err)
	}
	if m.Release != release {
		return m, nil, errors.New("manifest release mismatch")
	}

	if len(m.Analyses) > 0 {
		analysisInfo, statErr := os.Lstat(filepath.Join(dir, "analyses"))
		if statErr != nil {
			return m, nil, fmt.Errorf("checking analyses directory: %w", statErr)
		}
		if !analysisInfo.IsDir() {
			return m, nil, errors.New("analyses path is not a directory")
		}
	}

	analyses := make([]Analysis, 0, len(m.Analyses))
	for _, ref := range m.Analyses {
		a, loadErr := loadAnalysis(ctx, dir, ref)
		if loadErr != nil {
			return m, nil, loadErr
		}

		analyses = append(analyses, a)
	}

	if err = validateRelease(ctx, m, analyses, thresholds); err != nil {
		return m, nil, err
	}

	return m, analyses, nil
}

func loadAnalysis(ctx context.Context, dir string, ref Reference) (Analysis, error) {
	var a Analysis
	flavor := strings.TrimSuffix(strings.TrimPrefix(ref.File, "analyses/"), ".json")
	if err := validateFlavor(flavor); err != nil {
		return a, fmt.Errorf("invalid analysis file reference: %w", err)
	}
	if ref.File != analysisFilename(flavor) {
		return a, errors.New("invalid analysis file reference")
	}

	data, err := readRegular(ctx, filepath.Join(dir, ref.File))
	if err != nil {
		return a, err
	}
	if checksum(data) != ref.SHA256 {
		return a, fmt.Errorf("analysis checksum mismatch for %s", ref.File)
	}
	if err = json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("decoding analysis %s: %w", ref.File, err)
	}

	return a, nil
}

func readRegular(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("checking analysis file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("analysis file %s is not regular", path)
	}

	// The release segment and flavor-based filename are validated by callers with
	// strict regexes that cannot express path traversal, so the read is safe.
	data, err := os.ReadFile(path) //nolint:gosec // The store path and referenced filename have been validated.
	if err != nil {
		return nil, fmt.Errorf("reading analysis file %s: %w", path, err)
	}

	return data, ctx.Err()
}

// Save builds the complete release directory in a temporary staging area and then
// atomically renames it into the committed store. Discovery treats any existing
// release directory as a complete, valid release, so staging keeps a crash or a
// validation failure from leaving a half-written directory behind.
func (s *Store) Save(
	ctx context.Context,
	discovery github.ReleaseAssets,
	analyses []Analysis,
	thresholds Thresholds,
) (Manifest, error) {
	analyses = sortAnalyses(analyses)
	m, err := buildManifest(ctx, discovery, analyses)
	if err != nil {
		return m, err
	}
	if err = validateRelease(ctx, m, analyses, thresholds); err != nil {
		return m, err
	}
	if err = ctx.Err(); err != nil {
		return m, err
	}

	parent := filepath.Dir(filepath.Clean(s.baseDir))
	if err = os.MkdirAll(parent, dirPermissions); err != nil {
		return m, fmt.Errorf("creating staging parent: %w", err)
	}
	stage, err := os.MkdirTemp(parent, ".sbom-analysis-")
	if err != nil {
		return m, fmt.Errorf("creating SBOM staging directory: %w", err)
	}

	err = s.writeStage(ctx, stage, m, analyses)
	if err == nil {
		err = s.commitStage(ctx, stage, m.Release)
	}

	if cleanupErr := os.RemoveAll(stage); cleanupErr != nil {
		return m, errors.Join(err, fmt.Errorf("removing SBOM staging directory: %w", cleanupErr))
	}

	return m, err
}

// writeStage populates the staging directory with the release manifest and one
// record per analysis. It writes nothing into the committed store.
func (s *Store) writeStage(ctx context.Context, stage string, m Manifest, analyses []Analysis) error {
	if err := os.Chmod(stage, dirPermissions); err != nil {
		return fmt.Errorf("setting staging permissions: %w", err)
	}

	if len(analyses) > 0 {
		if err := os.Mkdir(filepath.Join(stage, "analyses"), dirPermissions); err != nil {
			return fmt.Errorf("creating analyses directory: %w", err)
		}
	}

	for _, a := range analyses {
		if err := writeRecord(ctx, filepath.Join(stage, analysisFilename(a.Flavor)), a); err != nil {
			return err
		}
	}

	return writeRecord(ctx, filepath.Join(stage, "release.json"), m)
}

// commitStage atomically renames the fully written staging directory into the store,
// failing if a release directory already exists.
func (s *Store) commitStage(ctx context.Context, stage, release string) error {
	if err := os.MkdirAll(s.baseDir, dirPermissions); err != nil {
		return fmt.Errorf("creating analysis store: %w", err)
	}

	destination := filepath.Join(s.baseDir, release)
	if _, err := os.Lstat(destination); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return fmt.Errorf("checking analysis destination: %w", err)
		}
		return fmt.Errorf("release analysis %s already exists", release)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := os.Rename(stage, destination); err != nil {
		return fmt.Errorf("committing release analysis: %w", err)
	}

	return nil
}

func writeRecord(ctx context.Context, path string, value any) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	data, err := encode(value)
	if err != nil {
		return err
	}

	if err = os.WriteFile(path, data, filePermissions); err != nil {
		return fmt.Errorf("writing SBOM analysis: %w", err)
	}

	return nil
}

func buildManifest(ctx context.Context, discovery github.ReleaseAssets, analyses []Analysis) (Manifest, error) {
	m := Manifest{
		Release: discovery.Tag, ReleaseID: discovery.ReleaseID, DiscoveredAt: discovery.DiscoveredAt,
		Analyses: make([]Reference, 0, len(analyses)),
	}
	if len(discovery.Assets) != len(analyses) {
		return m, errors.New("not every discovered asset was analyzed")
	}

	assets := make(map[int64]github.ReleaseAsset, len(discovery.Assets))
	for _, asset := range discovery.Assets {
		if _, found := assets[asset.ID]; found {
			return m, errors.New("duplicate discovered asset")
		}

		assets[asset.ID] = asset
	}

	for _, a := range analyses {
		if asset, found := assets[a.Asset.ID]; !found || a.Asset != asset {
			return m, errors.New("analysis differs from discovered asset")
		}

		if _, err := validateAnalysis(ctx, a); err != nil {
			return m, err
		}

		data, err := encode(a)
		if err != nil {
			return m, err
		}

		m.Analyses = append(m.Analyses, Reference{File: analysisFilename(a.Flavor), SHA256: checksum(data)})
	}

	return m, nil
}
