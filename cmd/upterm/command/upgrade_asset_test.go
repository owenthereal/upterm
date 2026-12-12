package command

import (
	"encoding/json"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tj/go-update"
	"go.yaml.in/yaml/v3"
)

// loadAssets reads a release's asset names, in the order the API lists them.
func loadAssets(t *testing.T, path string) []*update.Asset {
	t.Helper()

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var names []string
	require.NoError(t, json.Unmarshal(b, &names))

	assets := make([]*update.Asset, 0, len(names))
	for _, n := range names {
		assets = append(assets, &update.Asset{Name: n})
	}

	return assets
}

func TestEveryBuiltPlatformFindsItsOwnArchive(t *testing.T) {
	assets := loadAssets(t, "testdata/release-v0.38.0-assets.json")
	for _, tc := range []struct {
		p    platform
		want string
	}{
		{platform{"linux", "amd64", ""}, "upterm_linux_amd64.tar.gz"},
		{platform{"linux", "arm64", ""}, "upterm_linux_arm64.tar.gz"},
		{platform{"linux", "arm", "6"}, "upterm_linux_armv6.tar.gz"},
		{platform{"linux", "386", ""}, "upterm_linux_386.tar.gz"},
		{platform{"linux", "ppc64le", ""}, "upterm_linux_ppc64le.tar.gz"},
		{platform{"linux", "s390x", ""}, "upterm_linux_s390x.tar.gz"},
		{platform{"darwin", "amd64", ""}, "upterm_darwin_amd64.tar.gz"},
		{platform{"darwin", "arm64", ""}, "upterm_darwin_arm64.tar.gz"},
		{platform{"windows", "386", ""}, "upterm_windows_386.tar.gz"},
		{platform{"windows", "amd64", ""}, "upterm_windows_amd64.tar.gz"},
		{platform{"windows", "arm64", ""}, "upterm_windows_arm64.tar.gz"},
	} {
		a := findAsset(assets, tc.p.assetName())
		require.NotNil(t, a, tc.want)
		require.Equal(t, tc.want, a.Name)
	}
}

func TestNoPartialMatch(t *testing.T) {
	assets := loadAssets(t, "testdata/release-v0.38.0-assets.json")
	require.Nil(t, findAsset(assets, platform{"linux", "amd64", "v3"}.assetName()))
	require.Nil(t, findAsset(assets, platform{"linux", "arm", "7"}.assetName()))
}

func TestPlatformLevelDropsTheFloatSuffix(t *testing.T) {
	require.Equal(t, "6", armLevel("6,softfloat"))
	require.Equal(t, "", amd64Level("v1"))
	require.Equal(t, "v3", amd64Level("v3"))
}

func TestPlatformFromReadsTheBuildSettings(t *testing.T) {
	setting := func(k, v string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: k, Value: v}}
	}

	for _, tc := range []struct {
		name     string
		goos     string
		goarch   string
		settings []debug.BuildSetting
		want     string
	}{
		{"arm GOARM=6", "linux", "arm", setting("GOARM", "6"), "upterm_linux_armv6.tar.gz"},
		{"arm GOARM=7 with a float suffix", "linux", "arm", setting("GOARM", "7,softfloat"), "upterm_linux_armv7.tar.gz"},
		{"arm without settings", "linux", "arm", nil, "upterm_linux_arm.tar.gz"},
		{"amd64 GOAMD64=v1", "linux", "amd64", setting("GOAMD64", "v1"), "upterm_linux_amd64.tar.gz"},
		{"amd64 GOAMD64=v3", "linux", "amd64", setting("GOAMD64", "v3"), "upterm_linux_amd64v3.tar.gz"},
		{"arm64 GOARM64=v8.0", "linux", "arm64", setting("GOARM64", "v8.0"), "upterm_linux_arm64.tar.gz"},
		{"another arch's setting is ignored", "linux", "amd64", setting("GOARM", "6"), "upterm_linux_amd64.tar.gz"},
	} {
		require.Equal(t, tc.want, platformFrom(tc.goos, tc.goarch, tc.settings).assetName(), tc.name)
	}
}

// archiveNameTemplate is the name_template of .goreleaser.yml's upterm
// archive, which assetName reproduces by hand.
const archiveNameTemplate = `{{ .Binary }}_{{ .Os }}_{{ .Arch }}{{ with .Arm }}v{{ . }}{{ end }}{{ with .Mips }}_{{ . }}{{ end }}{{ if not (eq .Amd64 "v1") }}{{ .Amd64 }}{{ end }}`

// Every shipped upterm looks for its upgrade by assetName, so a release
// config that names archives differently strands them all.
func TestAssetNameFollowsTheGoreleaserArchive(t *testing.T) {
	b, err := os.ReadFile("../../../.goreleaser.yml")
	require.NoError(t, err)

	archive := goreleaserArchive(string(b), "upterm")
	require.NotEmpty(t, archive, "no archive with id upterm in .goreleaser.yml")

	var templates []string
	for _, line := range archive {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "name_template:"); ok {
			templates = append(templates, strings.Trim(strings.TrimSpace(v), `'"`))
		}
		// formats:, format: and format_overrides: all leave tar.gz.
		require.False(t, strings.HasPrefix(line, "format"),
			".goreleaser.yml's upterm archive sets %q: assetName (upgrade_asset.go) assumes goreleaser's default tar.gz and must change with it", line)
	}

	require.Equal(t, []string{archiveNameTemplate}, templates,
		".goreleaser.yml's upterm archive name_template changed: assetName (upgrade_asset.go) must change with it, or every installed upterm stops finding its upgrade")
}

// goreleaserFormatOverride is one entry of an archive's format_overrides.
type goreleaserFormatOverride struct {
	Goos    string   `yaml:"goos"`
	Formats []string `yaml:"formats"`
}

// WinGet installs the Windows zip, and upgrade knows a WinGet install by
// where the zip's content lands, so the zip keeps the archive's name,
// holds the binary at its root, and exists for Windows alone.
func TestTheWindowsZipIsTheUptermArchiveForWindowsAlone(t *testing.T) {
	b, err := os.ReadFile("../../../.goreleaser.yml")
	require.NoError(t, err)

	var cfg struct {
		Builds []struct {
			ID   string   `yaml:"id"`
			Goos []string `yaml:"goos"`
		} `yaml:"builds"`
		Archives []struct {
			ID              string                     `yaml:"id"`
			NameTemplate    string                     `yaml:"name_template"`
			WrapInDirectory *bool                      `yaml:"wrap_in_directory"`
			IDs             []string                   `yaml:"ids"`
			Formats         []string                   `yaml:"formats"`
			FormatOverrides []goreleaserFormatOverride `yaml:"format_overrides"`
		} `yaml:"archives"`
	}
	require.NoError(t, yaml.Unmarshal(b, &cfg))

	zip := -1
	for i, a := range cfg.Archives {
		if a.ID == "upterm-windows-zip" {
			zip = i
		}
	}
	require.NotEqual(t, -1, zip, "no archive with id upterm-windows-zip in .goreleaser.yml: WinGet installs that zip")
	a := cfg.Archives[zip]

	require.Equal(t, archiveNameTemplate, a.NameTemplate,
		".goreleaser.yml's upterm-windows-zip name_template differs from the upterm archive's: the zip must be named like the archive")
	require.Equal(t, []string{"upterm"}, a.IDs,
		".goreleaser.yml's upterm-windows-zip must take only the upterm build's binary")
	require.Equal(t, []string{"zip"}, a.Formats,
		".goreleaser.yml's upterm-windows-zip must be a zip: WinGet installs it as one")
	require.NotNil(t, a.WrapInDirectory,
		".goreleaser.yml's upterm-windows-zip must set wrap_in_directory: false: upgrade knows a WinGet install by upterm.exe sitting at the zip's root")
	require.False(t, *a.WrapInDirectory,
		".goreleaser.yml's upterm-windows-zip sets wrap_in_directory: true: upgrade knows a WinGet install by upterm.exe sitting at the zip's root")

	var goos []string
	for _, build := range cfg.Builds {
		if build.ID == "upterm" {
			goos = build.Goos
		}
	}
	require.Contains(t, goos, "windows", ".goreleaser.yml's upterm build doesn't list windows, so there is no Windows zip")

	// GoReleaser takes the first override whose goos prefixes the system,
	// so an extra entry can stop the Windows zip, and a missing one ships a
	// zip for a system nobody meant.
	var want []goreleaserFormatOverride
	for _, g := range goos {
		if g != "windows" {
			want = append(want, goreleaserFormatOverride{Goos: g, Formats: []string{"none"}})
		}
	}
	require.ElementsMatch(t, want, a.FormatOverrides,
		".goreleaser.yml's upterm-windows-zip format_overrides must be exactly one formats: [none] entry for each goos of the upterm build but windows")
}

// goreleaserArchive is the lines of the archives: entry whose id is id, from
// its "- id:" line to the next entry, or nil.
func goreleaserArchive(yml, id string) []string {
	var (
		lines     []string
		inSection bool
		inEntry   bool
	)

	for _, line := range strings.Split(yml, "\n") {
		line = strings.TrimRight(line, "\r")

		switch {
		case line == "archives:":
			inSection = true
		case !inSection:
		case line != "" && line[0] != ' ' && line[0] != '#':
			return lines // the next top-level key
		case strings.HasPrefix(line, "  - id:"):
			inEntry = strings.TrimSpace(strings.TrimPrefix(line, "  - id:")) == id
			if inEntry {
				lines = append(lines, line)
			}
		case inEntry:
			lines = append(lines, line)
		}
	}

	return lines
}
