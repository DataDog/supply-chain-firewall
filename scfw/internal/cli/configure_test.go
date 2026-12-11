// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/ddapi"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// withKeyringSet temporarily replaces ddapi.KeyringSet for the duration of a test.
func withKeyringSet(t *testing.T, fn func(service, account, value string) error) {
	t.Helper()
	original := ddapi.KeyringSet
	ddapi.KeyringSet = fn
	t.Cleanup(func() { ddapi.KeyringSet = original })
}

// withKeyringDelete temporarily replaces ddapi.KeyringDelete for the duration of a test.
func withKeyringDelete(t *testing.T, fn func(service, account string) error) {
	t.Helper()
	original := ddapi.KeyringDelete
	ddapi.KeyringDelete = fn
	t.Cleanup(func() { ddapi.KeyringDelete = original })
}

func TestMergeManagedBlock(t *testing.T) {
	const existingBlock = blockStart + "\n" +
		`alias pip="scfw run -- pip"` + "\n" +
		blockEnd

	tests := []struct {
		name     string
		original string
		content  string
		want     string
		wantErr  bool
	}{
		{
			name:     "no existing block, empty content is a no-op",
			original: "export FOO=1\n",
			content:  "",
			want:     "export FOO=1\n",
		},
		{
			name:     "no existing block, content is appended",
			original: "export FOO=1",
			content:  `alias pip="scfw run -- pip"` + "\n",
			want:     "export FOO=1\n\n" + existingBlock + "\n",
		},
		{
			name:     "no existing block, empty original",
			original: "",
			content:  `alias pip="scfw run -- pip"` + "\n",
			want:     existingBlock + "\n",
		},
		{
			name:     "existing block is replaced",
			original: "export FOO=1\n\n" + existingBlock + "\n",
			content:  `alias pip3="scfw run -- pip3"` + "\n",
			want: "export FOO=1\n\n" + blockStart + "\n" +
				`alias pip3="scfw run -- pip3"` + "\n" + blockEnd + "\n",
		},
		{
			name:     "existing block surrounded by other content is preserved",
			original: "export FOO=1\n\n" + existingBlock + "\n\nexport BAR=2\n",
			content:  `alias pip3="scfw run -- pip3"` + "\n",
			want: "export FOO=1\n\n" + blockStart + "\n" +
				`alias pip3="scfw run -- pip3"` + "\n" + blockEnd + "\n\nexport BAR=2\n",
		},
		{
			name:     "existing block is removed when content is empty",
			original: "export FOO=1\n\n" + existingBlock + "\n\nexport BAR=2\n",
			content:  "",
			want:     "export FOO=1\n\nexport BAR=2\n",
		},
		{
			name:     "removing the only content yields an empty file",
			original: existingBlock + "\n",
			content:  "",
			want:     "",
		},
		{
			name:     "no existing block, content without trailing newline is normalized",
			original: "export FOO=1\n",
			content:  `alias pip="scfw run -- pip"`,
			want:     "export FOO=1\n\n" + existingBlock + "\n",
		},
		{
			name:     "existing block, replacement content without trailing newline is normalized",
			original: existingBlock + "\n",
			content:  `alias pip3="scfw run -- pip3"`,
			want: blockStart + "\n" +
				`alias pip3="scfw run -- pip3"` + "\n" + blockEnd + "\n",
		},
		{
			name:     "missing end marker is an error",
			original: blockStart + "\nalias pip=...\n",
			content:  "anything",
			wantErr:  true,
		},
		{
			name:     "missing start marker is an error",
			original: "alias pip=...\n" + blockEnd + "\n",
			content:  "anything",
			wantErr:  true,
		},
		{
			name:     "multiple blocks is an error",
			original: existingBlock + "\n\n" + existingBlock,
			content:  "anything",
			wantErr:  true,
		},
		{
			name: "nested start marker is an error",
			original: blockStart + "\n" + blockStart + "\n" +
				blockEnd + "\n" + blockEnd + "\n",
			content: "anything",
			wantErr: true,
		},
		{
			name:     "orphaned end before a valid block is an error",
			original: blockEnd + "\n" + existingBlock + "\n",
			content:  "anything",
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mergeManagedBlock(tc.original, tc.content)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("mergeManagedBlock() = %q, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("mergeManagedBlock() returned unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("mergeManagedBlock() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMergeManagedBlock_Idempotent(t *testing.T) {
	original := "export FOO=1\n"
	content := `alias pip="scfw run -- pip"` + "\n"

	once, err := mergeManagedBlock(original, content)
	if err != nil {
		t.Fatalf("first mergeManagedBlock() returned unexpected error: %v", err)
	}
	twice, err := mergeManagedBlock(once, content)
	if err != nil {
		t.Fatalf("second mergeManagedBlock() returned unexpected error: %v", err)
	}
	if once != twice {
		t.Fatalf("mergeManagedBlock() not idempotent: first = %q, second = %q", once, twice)
	}
}

// withAliasNpm temporarily sets the package-level aliasNpm flag for the
// duration of a test.
func withAliasNpm(t *testing.T, value bool) {
	t.Helper()
	original := aliasNpm
	aliasNpm = value
	t.Cleanup(func() { aliasNpm = original })
}

// withAliasPip temporarily sets the package-level aliasPip flag for the
// duration of a test.
func withAliasPip(t *testing.T, value bool) {
	t.Helper()
	original := aliasPip
	aliasPip = value
	t.Cleanup(func() { aliasPip = original })
}

// withAliasPoetry temporarily sets the package-level aliasPoetry flag for
// the duration of a test.
func withAliasPoetry(t *testing.T, value bool) {
	t.Helper()
	original := aliasPoetry
	aliasPoetry = value
	t.Cleanup(func() { aliasPoetry = original })
}

// withRemoveAliasPip temporarily sets the package-level removeAliasPip flag
// for the duration of a test.
func withRemoveAliasPip(t *testing.T, value bool) {
	t.Helper()
	original := removeAliasPip
	removeAliasPip = value
	t.Cleanup(func() { removeAliasPip = original })
}

func TestBuildManagedBlock(t *testing.T) {
	withAliasPip(t, false)
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != "" {
		t.Fatalf("buildManagedBlock() = %q, want empty string", got)
	}

	withAliasPip(t, true)
	want := `alias pip="scfw run -- pip"` + "\n" + `alias pip3="scfw run -- pip3"` + "\n"
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != want {
		t.Fatalf("buildManagedBlock() = %q, want %q", got, want)
	}
}

func TestBuildManagedBlock_AliasNpm(t *testing.T) {
	withAliasNpm(t, false)
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != "" {
		t.Fatalf("buildManagedBlock() = %q, want empty string", got)
	}

	withAliasNpm(t, true)
	want := `alias npm="scfw run -- npm"` + "\n" + `alias npx="scfw run -- npx"` + "\n"
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != want {
		t.Fatalf("buildManagedBlock() = %q, want %q", got, want)
	}
}

func TestBuildManagedBlock_AliasPoetry(t *testing.T) {
	withAliasPoetry(t, false)
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != "" {
		t.Fatalf("buildManagedBlock() = %q, want empty string", got)
	}

	withAliasPoetry(t, true)
	want := `alias poetry="scfw run -- poetry"` + "\n"
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != want {
		t.Fatalf("buildManagedBlock() = %q, want %q", got, want)
	}
}

// withDdSite temporarily sets the package-level ddSite flag for the duration
// of a test.
func withDdSite(t *testing.T, value string) {
	t.Helper()
	original := ddSite
	ddSite = value
	t.Cleanup(func() { ddSite = original })
}

func TestBuildManagedBlock_IncludesDdSite(t *testing.T) {
	withAliasPip(t, true)
	withDdSite(t, "datadoghq.eu")

	want := `alias pip="scfw run -- pip"` + "\n" + `alias pip3="scfw run -- pip3"` + "\n" + `export DD_SITE="datadoghq.eu"` + "\n"
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != want {
		t.Fatalf("buildManagedBlock() = %q, want %q", got, want)
	}
}

// withScfwHome temporarily sets the package-level scfwHome flag for the
// duration of a test.
func withScfwHome(t *testing.T, value string) {
	t.Helper()
	original := scfwHome
	scfwHome = value
	t.Cleanup(func() { scfwHome = original })
}

func TestBuildManagedBlock_IncludesScfwHome(t *testing.T) {
	withAliasPip(t, true)
	withScfwHome(t, "/tmp/scfw-home")

	want := `alias pip="scfw run -- pip"` + "\n" + `alias pip3="scfw run -- pip3"` + "\n" + `export SCFW_HOME="/tmp/scfw-home"` + "\n"
	if got := buildManagedBlock(managedConfiguration{}, false, false); got != want {
		t.Fatalf("buildManagedBlock() = %q, want %q", got, want)
	}
}

func TestUpdateConfigFile_SkipsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bashrc")

	if err := updateConfigFile(path, "alias pip=...\n"); err != nil {
		t.Fatalf("updateConfigFile() returned unexpected error: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("updateConfigFile() created %q, want it left untouched", path)
	}
}

func TestUpdateConfigFile_UpdatesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(path, []byte("export FOO=1\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	content := `alias pip="scfw run -- pip"` + "\n"
	if err := updateConfigFile(path, content); err != nil {
		t.Fatalf("updateConfigFile() returned unexpected error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	want, err := mergeManagedBlock("export FOO=1\n", content)
	if err != nil {
		t.Fatalf("mergeManagedBlock() returned unexpected error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("updateConfigFile() wrote %q, want %q", got, want)
	}
}

func TestUpdateConfigFile_SkipsWriteWhenUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bashrc")
	original := "export FOO=1\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	if err := updateConfigFile(path, ""); err != nil {
		t.Fatalf("updateConfigFile() returned unexpected error: %v", err)
	}

	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("failed to stat %q: %v", path, err)
	}

	if err := updateConfigFile(path, ""); err != nil {
		t.Fatalf("second updateConfigFile() returned unexpected error: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("failed to stat %q: %v", path, err)
	}
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("updateConfigFile() rewrote an unchanged file: mtime %v -> %v", before.ModTime(), after.ModTime())
	}
}

func TestUpdateConfigFile_ReadPermissionDeniedIsError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, which bypasses permission checks")
	}

	path := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(path, []byte("export FOO=1\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("failed to chmod %q: %v", path, err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o644) })

	if err := updateConfigFile(path, "anything"); err == nil {
		t.Fatal("updateConfigFile() = nil error, want error")
	}
}

func TestUpdateConfigFile_MalformedBlockIsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(path, []byte(blockStart+"\nalias pip=...\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	if err := updateConfigFile(path, "anything"); err == nil {
		t.Fatal("updateConfigFile() = nil error, want error")
	}
}

func TestReadManagedBlock(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    map[string]string
		wantErr bool
	}{
		{name: "no managed block", content: "alias user_alias=command\n"},
		{
			name: "returns managed aliases and ignores other settings",
			content: "export BEFORE=1\n" + blockStart + "\n" +
				`alias npm="scfw run -- npm"` + "\n" +
				"export DD_SITE=datadoghq.eu\n" +
				`alias pip="scfw run -- pip"` + "\n" +
				`alias pip3="scfw run -- pip3"` + "\n" + blockEnd + "\n",
			want: map[string]string{
				"npm":  "scfw run -- npm",
				"pip":  "scfw run -- pip",
				"pip3": "scfw run -- pip3",
			},
		},
		{name: "empty managed block", content: blockStart + "\n" + blockEnd + "\n"},
		{name: "missing end marker", content: blockStart + "\nalias npm=command\n", wantErr: true},
		{name: "end marker without start", content: blockEnd + "\n", wantErr: true},
		{
			name: "end marker before valid block",
			content: blockEnd + "\n" + blockStart + "\n" +
				`alias npm="scfw run -- npm"` + "\n" + blockEnd + "\n",
			wantErr: true,
		},
		{
			name: "nested start marker",
			content: blockStart + "\n" + blockStart + "\n" +
				`alias npm="scfw run -- npm"` + "\n" + blockEnd + "\n" + blockEnd + "\n",
			wantErr: true,
		},
		{
			name: "extra end marker after valid block",
			content: blockStart + "\n" + `alias npm="scfw run -- npm"` + "\n" +
				blockEnd + "\n" + blockEnd + "\n",
			wantErr: true,
		},
		{
			name: "multiple blocks",
			content: blockStart + "\n" + blockEnd + "\n" +
				blockStart + "\n" + blockEnd + "\n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".zshrc")
			if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("failed to seed %q: %v", path, err)
			}

			got, err := readManagedBlock(path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("readManagedBlock() = %v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("readManagedBlock() returned unexpected error: %v", err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("readManagedBlock() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReadManagedBlock_MissingFile(t *testing.T) {
	got, err := readManagedBlock(filepath.Join(t.TempDir(), ".bashrc"))
	if err != nil {
		t.Fatalf("readManagedBlock() returned unexpected error: %v", err)
	}
	if got != nil {
		t.Fatalf("readManagedBlock() = %v, want nil", got)
	}
}

func TestRunConfigure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAliasPip(t, true)

	present := []string{".bashrc", ".zshrc"}
	for _, name := range present {
		if err := os.WriteFile(filepath.Join(home, name), nil, 0o644); err != nil {
			t.Fatalf("failed to seed %q: %v", name, err)
		}
	}

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	for _, name := range present {
		got, err := os.ReadFile(filepath.Join(home, name))
		if err != nil {
			t.Fatalf("failed to read %q: %v", name, err)
		}
		if !strings.Contains(string(got), blockStart) {
			t.Fatalf("%s = %q, want it to contain the managed block", name, got)
		}
	}

	for _, name := range []string{".bash_profile", ".zprofile"} {
		if _, err := os.Stat(filepath.Join(home, name)); !os.IsNotExist(err) {
			t.Fatalf("runConfigure() created %q, want it skipped since it didn't already exist", name)
		}
	}
}

func TestRunConfigure_TellsUserToRestartTerminal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAliasPip(t, true)

	if err := os.WriteFile(filepath.Join(home, ".zshrc"), nil, 0o644); err != nil {
		t.Fatalf("failed to seed .zshrc: %v", err)
	}

	var output bytes.Buffer
	cmd := *configureCmd
	cmd.SetOut(&output)
	if err := runConfigure(&cmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}
	if want := "restart your terminal"; !strings.Contains(strings.ToLower(output.String()), want) {
		t.Fatalf("configure output %q does not contain %q", output.String(), want)
	}
}

func TestRunConfigure_WritesDdSiteExport(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withDdSite(t, "datadoghq.eu")

	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if !strings.Contains(string(got), `export DD_SITE="datadoghq.eu"`) {
		t.Fatalf(".bashrc = %q, want it to contain the DD_SITE export", got)
	}
}

func TestRunConfigure_WritesScfwHomeExportWithoutCreatingDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	scfwHomeDir := filepath.Join(t.TempDir(), "scfw-home")
	withScfwHome(t, scfwHomeDir)

	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	if _, err := os.Stat(scfwHomeDir); !os.IsNotExist(err) {
		t.Fatalf("runConfigure() created %q, want it left to SCFW_HOME consumers to create", scfwHomeDir)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if !strings.Contains(string(got), fmt.Sprintf("export SCFW_HOME=%q", scfwHomeDir)) {
		t.Fatalf(".bashrc = %q, want it to contain the SCFW_HOME export", got)
	}
}

func TestRunConfigure_PreservesExistingAliases(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	path := filepath.Join(home, ".bashrc")
	seeded := "export FOO=1\n\n" + blockStart + "\n" + `alias pip="scfw run -- pip"` + "\n" + blockEnd + "\n"
	if err := os.WriteFile(path, []byte(seeded), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	withAliasNpm(t, true)
	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if !strings.Contains(string(got), `alias npm="scfw run -- npm"`) {
		t.Fatalf(".bashrc = %q, want the newly configured npm alias", got)
	}
	if !strings.Contains(string(got), `alias pip="scfw run -- pip"`) {
		t.Fatalf(".bashrc = %q, want the existing pip alias preserved", got)
	}
}

func TestRunConfigure_RemovesOnlyRequestedAlias(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	path := filepath.Join(home, ".bashrc")
	seeded := blockStart + "\n" +
		`alias npm="scfw run -- npm"` + "\n" +
		`alias pip="scfw run -- pip"` + "\n" +
		`alias pip3="scfw run -- pip3"` + "\n" +
		`alias poetry="scfw run -- poetry"` + "\n" +
		`export SCFW_HOME="/tmp/scfw-home"` + "\n" +
		`export DD_SITE="datadoghq.eu"` + "\n" +
		blockEnd + "\n"
	if err := os.WriteFile(path, []byte(seeded), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	withRemoveAliasPip(t, true)
	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if strings.Contains(string(got), `alias pip=`) || strings.Contains(string(got), `alias pip3=`) {
		t.Fatalf(".bashrc = %q, want the pip aliases removed", got)
	}
	for _, want := range []string{`alias npm="scfw run -- npm"`, `alias poetry="scfw run -- poetry"`} {
		if !strings.Contains(string(got), want) {
			t.Fatalf(".bashrc = %q, want it to preserve %q", got, want)
		}
	}
	for _, want := range []string{`export SCFW_HOME="/tmp/scfw-home"`, `export DD_SITE="datadoghq.eu"`} {
		if !strings.Contains(string(got), want) {
			t.Fatalf(".bashrc = %q, want it to preserve %q", got, want)
		}
	}
}

func TestConfigureCmd_ExplicitEmptyExportRemovesExistingValue(t *testing.T) {
	tests := []struct {
		name          string
		flag          string
		removedExport string
		keptExport    string
	}{
		{
			name:          "scfw home",
			flag:          "--scfw-home=",
			removedExport: `export SCFW_HOME="/tmp/scfw-home"`,
			keptExport:    `export DD_SITE="datadoghq.eu"`,
		},
		{
			name:          "Datadog site",
			flag:          "--dd-site=",
			removedExport: `export DD_SITE="datadoghq.eu"`,
			keptExport:    `export SCFW_HOME="/tmp/scfw-home"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resetConfigureCmd(t)
			home := t.TempDir()
			t.Setenv("HOME", home)

			path := filepath.Join(home, ".bashrc")
			seeded := blockStart + "\n" +
				`alias npm="scfw run -- npm"` + "\n" +
				`export SCFW_HOME="/tmp/scfw-home"` + "\n" +
				`export DD_SITE="datadoghq.eu"` + "\n" +
				blockEnd + "\n"
			if err := os.WriteFile(path, []byte(seeded), 0o644); err != nil {
				t.Fatalf("failed to seed %q: %v", path, err)
			}

			configureCmd.SetArgs([]string{tc.flag})
			if err := configureCmd.Execute(); err != nil {
				t.Fatalf("configureCmd.Execute() returned unexpected error: %v", err)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("failed to read %q: %v", path, err)
			}
			if strings.Contains(string(got), tc.removedExport) {
				t.Fatalf(".bashrc = %q, want it to remove %q", got, tc.removedExport)
			}
			if !strings.Contains(string(got), tc.keptExport) {
				t.Fatalf(".bashrc = %q, want it to preserve %q", got, tc.keptExport)
			}
		})
	}
}

// withRemove temporarily sets the package-level remove flag for the
// duration of a test.
func withRemove(t *testing.T, value bool) {
	t.Helper()
	original := remove
	remove = value
	t.Cleanup(func() { remove = original })
}

func TestRunConfigure_RemoveStripsExistingBlockAcrossFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withRemove(t, true)
	withKeyringDelete(t, func(service, account string) error { return nil })

	present := []string{".bashrc", ".zshrc"}
	for _, name := range present {
		seeded := "export FOO=1\n\n" + blockStart + "\n" + `alias pip="scfw run -- pip"` + "\n" + blockEnd + "\n"
		if err := os.WriteFile(filepath.Join(home, name), []byte(seeded), 0o644); err != nil {
			t.Fatalf("failed to seed %q: %v", name, err)
		}
	}

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	for _, name := range present {
		got, err := os.ReadFile(filepath.Join(home, name))
		if err != nil {
			t.Fatalf("failed to read %q: %v", name, err)
		}
		if want := "export FOO=1\n"; string(got) != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

// withDdAPIKey temporarily sets the package-level ddAPIKey flag for the
// duration of a test.
func withDdAPIKey(t *testing.T, value string) {
	t.Helper()
	original := ddAPIKey
	ddAPIKey = value
	t.Cleanup(func() { ddAPIKey = original })
}

// withDdAppKey temporarily sets the package-level ddAppKey flag for the
// duration of a test.
func withDdAppKey(t *testing.T, value string) {
	t.Helper()
	original := ddAppKey
	ddAppKey = value
	t.Cleanup(func() { ddAppKey = original })
}

func TestRunConfigure_StoresAPIKeyInKeychain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withDdAPIKey(t, "new-api-key")

	var gotValue string
	withKeyringSet(t, func(service, account, value string) error {
		gotValue = value
		return nil
	})

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}
	if gotValue != "new-api-key" {
		t.Fatalf("keyringSet called with value %q, want %q", gotValue, "new-api-key")
	}
}

func TestRunConfigure_StoresAppKeyInKeychain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withDdAppKey(t, "new-app-key")

	var gotValue string
	withKeyringSet(t, func(service, account, value string) error {
		gotValue = value
		return nil
	})

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}
	if gotValue != "new-app-key" {
		t.Fatalf("keyringSet called with value %q, want %q", gotValue, "new-app-key")
	}
}

func TestRunConfigure_StoresBothKeysInKeychainIndependently(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withDdAPIKey(t, "new-api-key")
	withDdAppKey(t, "new-app-key")

	gotValues := map[string]string{}
	withKeyringSet(t, func(service, account, value string) error {
		gotValues[account] = value
		return nil
	})

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}
	if gotValues[ddapi.KeychainAPIKeyAccount] != "new-api-key" {
		t.Fatalf("keyringSet(%q) = %q, want %q", ddapi.KeychainAPIKeyAccount, gotValues[ddapi.KeychainAPIKeyAccount], "new-api-key")
	}
	if gotValues[ddapi.KeychainAppKeyAccount] != "new-app-key" {
		t.Fatalf("keyringSet(%q) = %q, want %q", ddapi.KeychainAppKeyAccount, gotValues[ddapi.KeychainAppKeyAccount], "new-app-key")
	}
}

func TestRunConfigure_KeychainStoreFailureIsAggregatedNotFatal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withDdAPIKey(t, "new-api-key")
	withAliasPip(t, true)

	wantErr := "keychain unavailable"
	withKeyringSet(t, func(service, account, value string) error {
		return errors.New(wantErr)
	})

	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	err := runConfigure(configureCmd, nil)
	if err == nil {
		t.Fatal("runConfigure() = nil error, want error")
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("runConfigure() error = %q, want it to mention %q", err, wantErr)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if !strings.Contains(string(got), blockStart) {
		t.Fatalf(".bashrc = %q, want the rc-file update to still proceed despite the keychain failure", got)
	}
}

func TestRunConfigure_RemoveDeletesKeychainEntries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withRemove(t, true)

	var gotAccounts []string
	withKeyringDelete(t, func(service, account string) error {
		if service != ddapi.KeychainService {
			t.Fatalf("keyringDelete called with service %q, want %q", service, ddapi.KeychainService)
		}
		gotAccounts = append(gotAccounts, account)
		return nil
	})

	if err := runConfigure(configureCmd, nil); err != nil {
		t.Fatalf("runConfigure() returned unexpected error: %v", err)
	}

	wantAccounts := []string{ddapi.KeychainAPIKeyAccount, ddapi.KeychainAppKeyAccount}
	for _, want := range wantAccounts {
		if !slices.Contains(gotAccounts, want) {
			t.Fatalf("keyringDelete calls = %v, want it to include %q", gotAccounts, want)
		}
	}
}

func TestRunConfigure_RemoveKeychainFailureIsAggregatedButRcFilesStillCleaned(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withRemove(t, true)

	wantErr := "keychain locked"
	withKeyringDelete(t, func(service, account string) error {
		return errors.New(wantErr)
	})

	path := filepath.Join(home, ".bashrc")
	seeded := "export FOO=1\n\n" + blockStart + "\n" + `alias pip="scfw run -- pip"` + "\n" + blockEnd + "\n"
	if err := os.WriteFile(path, []byte(seeded), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", path, err)
	}

	err := runConfigure(configureCmd, nil)
	if err == nil {
		t.Fatal("runConfigure() = nil error, want error")
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("runConfigure() error = %q, want it to mention %q", err, wantErr)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %q: %v", path, err)
	}
	if want := "export FOO=1\n"; string(got) != want {
		t.Fatalf(".bashrc = %q, want %q (managed block removed despite the keychain failure)", got, want)
	}
}

func TestRunConfigure_AggregatesMultipleErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAliasPip(t, true)

	malformed := blockStart + "\nalias pip=...\n"
	for _, name := range []string{".bashrc", ".zshrc"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(malformed), 0o644); err != nil {
			t.Fatalf("failed to seed %q: %v", name, err)
		}
	}

	err := runConfigure(configureCmd, nil)
	if err == nil {
		t.Fatal("runConfigure() = nil error, want error")
	}
	for _, name := range []string{".bashrc", ".zshrc"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("runConfigure() error = %q, want it to mention %q", err, name)
		}
	}
}

func TestRunConfigure_MissingHomeDirReturnsError(t *testing.T) {
	t.Setenv("HOME", "")

	if err := runConfigure(configureCmd, nil); err == nil {
		t.Fatal("runConfigure() = nil error, want error")
	}
}

func TestRunConfigure_StoreKeychainWorkHappensEvenWhenHomeDirFails(t *testing.T) {
	t.Setenv("HOME", "")
	withDdAPIKey(t, "new-api-key")

	var called bool
	withKeyringSet(t, func(service, account, value string) error {
		called = true
		return nil
	})

	if err := runConfigure(configureCmd, nil); err == nil {
		t.Fatal("runConfigure() = nil error, want error due to missing $HOME")
	}
	if !called {
		t.Fatal("runConfigure() did not store the Datadog API key in the keychain before failing on $HOME resolution")
	}
}

func TestRunConfigure_RemoveKeychainWorkHappensEvenWhenHomeDirFails(t *testing.T) {
	t.Setenv("HOME", "")
	withRemove(t, true)

	var called bool
	withKeyringDelete(t, func(service, account string) error {
		called = true
		return nil
	})

	if err := runConfigure(configureCmd, nil); err == nil {
		t.Fatal("runConfigure() = nil error, want error due to missing $HOME")
	}
	if !called {
		t.Fatal("runConfigure() did not delete the Datadog API key from the keychain before failing on $HOME resolution")
	}
}

// resetConfigureCmd restores configureCmd's flag-parsing state (bound vars,
// pflag's per-flag Changed bit, and silence settings) after a test drives it
// through actual Cobra parsing via Execute, so later tests still see the
// package's normal zero-value defaults.
func resetConfigureCmd(t *testing.T) {
	t.Helper()
	origSilenceUsage, origSilenceErrors := configureCmd.SilenceUsage, configureCmd.SilenceErrors
	configureCmd.SilenceUsage, configureCmd.SilenceErrors = true, true

	t.Cleanup(func() {
		configureCmd.SilenceUsage, configureCmd.SilenceErrors = origSilenceUsage, origSilenceErrors
		aliasNpm, aliasPip, aliasPoetry = false, false, false
		aliasUV, removeAliasUV = false, false
		aliasYarn, removeAliasYarn = false, false
		aliasPnpm, removeAliasPnpm = false, false
		aliasBun, removeAliasBun = false, false
		removeAliasNpm, removeAliasPip, removeAliasPoetry = false, false, false
		ddAPIKey, ddAppKey, ddSite, scfwHome, remove = "", "", "", "", false
		for _, name := range []string{
			"alias-npm", "alias-pip", "alias-poetry",
			"alias-uv", "remove-alias-uv",
			"alias-yarn", "remove-alias-yarn",
			"alias-pnpm", "remove-alias-pnpm",
			"alias-bun", "remove-alias-bun",
			"remove-alias-npm", "remove-alias-pip", "remove-alias-poetry",
			"dd-api-key", "dd-app-key", "dd-site", "scfw-home", "remove",
		} {
			configureCmd.Flags().Lookup(name).Changed = false
		}
	})
}

func aliasVisibilityHome(t *testing.T, alias, target string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/configure/alias-visibility.sh.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	if alias != "" {
		line = fmt.Sprintf("alias %s=%q", alias, target)
	}
	home := t.TempDir()
	// Use a non-default shell file to exercise discovery across all config files.
	if err := os.WriteFile(filepath.Join(home, ".zprofile"), []byte(strings.ReplaceAll(string(data), "{{ALIAS}}", line)), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestConfigureHelpProxyAliasVisibility(t *testing.T) {
	tests := []struct {
		name         string
		proxy        string
		alias        string
		target       string
		args         []string
		visibleGroup string
		wantErr      bool
		missingHome  bool
		unreadable   bool
	}{
		{name: "proxy disabled", args: []string{"configure", "--help"}},
		{name: "proxy explicitly disabled", proxy: "0", args: []string{"configure", "--help"}},
		{name: "only one enables proxy", proxy: "true", args: []string{"configure", "--help"}},
		{name: "proxy enabled", proxy: "1", args: []string{"configure", "--help"}, visibleGroup: "all"},
		{name: "help command", args: []string{"help", "configure"}},
		{name: "missing home", args: []string{"configure", "--help"}, missingHome: true},
		{name: "unreadable shell file", args: []string{"configure", "--help"}, unreadable: true},
		{name: "error usage", args: []string{"configure", "--unknown-option"}, wantErr: true},
		{name: "configured bunx", alias: "bunx", target: expectedAliasTarget("bunx"), args: []string{"configure", "--help"}, visibleGroup: "bun"},
		{name: "configured pn", alias: "pn", target: expectedAliasTarget("pn"), args: []string{"configure", "--help"}, visibleGroup: "pnpm"},
		{name: "configured uvx", alias: "uvx", target: expectedAliasTarget("uvx"), args: []string{"configure", "--help"}, visibleGroup: "uv"},
		{name: "invalid yarn", alias: "yarn", target: "yarn", args: []string{"configure", "--help"}, visibleGroup: "yarn"},
		{name: "explicit add", args: []string{"configure", "--alias-uv", "--help"}, visibleGroup: "uv"},
		{name: "explicit false", args: []string{"configure", "--alias-yarn=false", "--help"}, visibleGroup: "yarn"},
		{name: "explicit removal", args: []string{"configure", "--remove-alias-bun", "--help"}, visibleGroup: "bun"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfigureCmd(t)
			configureCmd.SilenceUsage = false
			t.Setenv(proxyEnabledVar, tt.proxy)
			home := aliasVisibilityHome(t, tt.alias, tt.target)
			if tt.unreadable {
				if err := os.Mkdir(filepath.Join(home, ".bashrc"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tt.missingHome {
				home = ""
			}
			t.Setenv("HOME", home)
			cmd := RootCmd()
			t.Cleanup(func() { cmd.RemoveCommand(configureCmd, doctorCmd, runCmd) })
			// These commands are shared by RootCmd calls, so restore presentation state.
			t.Cleanup(func() {
				configureCmd.SetOut(nil)
				configureCmd.SetErr(nil)
				configureCmd.Flags().VisitAll(func(flag *pflag.Flag) {
					flag.Hidden = false
					if flag.Name == "help" {
						_ = flag.Value.Set("false")
						flag.Changed = false
					}
				})
			})
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			configureCmd.SetOut(nil)
			configureCmd.SetErr(nil)
			cmd.SetArgs(tt.args)
			if err := cmd.Execute(); (err != nil) != tt.wantErr {
				t.Fatalf("Execute() error = %v, want error %v", err, tt.wantErr)
			}
			for _, manager := range []string{"bun", "pnpm", "uv", "yarn"} {
				wantVisible := tt.visibleGroup == "all" || tt.visibleGroup == manager
				for _, prefix := range []string{"--alias-", "--remove-alias-"} {
					flag := prefix + manager
					if strings.Contains(output.String(), flag) != wantVisible {
						t.Errorf("help visibility for %s = %v, want %v: %s", flag, !wantVisible, wantVisible, output.String())
					}
				}
			}
			for _, flag := range []string{"--alias-npm", "--alias-pip", "--alias-poetry", "--dd-api-key", "--dd-app-key", "--dd-site", "--scfw-home", "--remove "} {
				if !strings.Contains(output.String(), flag) {
					t.Errorf("help hides applicable flag %s: %s", flag, output.String())
				}
			}
		})
	}
}

func TestConfigureCmd_MutualExclusivityIsEnforced(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "remove and alias-npm", args: []string{"--remove", "--alias-npm"}},
		{name: "remove and alias-pip", args: []string{"--remove", "--alias-pip"}},
		{name: "remove and alias-poetry", args: []string{"--remove", "--alias-poetry"}},
		{name: "remove and alias-uv", args: []string{"--remove", "--alias-uv"}},
		{name: "remove and remove-alias-uv", args: []string{"--remove", "--remove-alias-uv"}},
		{name: "remove and alias-yarn", args: []string{"--remove", "--alias-yarn"}},
		{name: "remove and remove-alias-yarn", args: []string{"--remove", "--remove-alias-yarn"}},
		{name: "remove and alias-pnpm", args: []string{"--remove", "--alias-pnpm"}},
		{name: "remove and remove-alias-pnpm", args: []string{"--remove", "--remove-alias-pnpm"}},
		{name: "remove and alias-bun", args: []string{"--remove", "--alias-bun"}},
		{name: "remove and remove-alias-bun", args: []string{"--remove", "--remove-alias-bun"}},
		{name: "remove and remove-alias-npm", args: []string{"--remove", "--remove-alias-npm"}},
		{name: "remove and remove-alias-pip", args: []string{"--remove", "--remove-alias-pip"}},
		{name: "remove and remove-alias-poetry", args: []string{"--remove", "--remove-alias-poetry"}},
		{name: "remove and dd-api-key", args: []string{"--remove", "--dd-api-key", "some-key"}},
		{name: "remove and dd-app-key", args: []string{"--remove", "--dd-app-key", "some-key"}},
		{name: "remove and dd-site", args: []string{"--remove", "--dd-site", "some-site"}},
		{name: "remove and scfw-home", args: []string{"--remove", "--scfw-home", "/tmp/scfw-home"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resetConfigureCmd(t)

			configureCmd.SetArgs(tc.args)
			if err := configureCmd.Execute(); err == nil {
				t.Fatalf("configureCmd.Execute(%v) = nil error, want error due to mutually exclusive flags", tc.args)
			}
		})
	}
}

func TestConfigureCmd_AliasAdditionAndRemovalAreMutuallyExclusive(t *testing.T) {
	for _, packageManager := range []string{"npm", "pip", "poetry", "uv", "yarn", "pnpm", "bun"} {
		t.Run(packageManager, func(t *testing.T) {
			resetConfigureCmd(t)

			configureCmd.SetArgs([]string{"--alias-" + packageManager, "--remove-alias-" + packageManager})
			if err := configureCmd.Execute(); err == nil {
				t.Fatalf("configureCmd.Execute() = nil error, want mutually exclusive flags error")
			}
		})
	}
}

func TestConfigureUVAliasLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withKeyringDelete(t, func(string, string) error { return nil })
	for _, name := range configFiles {
		if err := os.WriteFile(filepath.Join(home, name), []byte("export EXISTING=1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	execute := func(args ...string) {
		t.Helper()
		aliasUV, removeAliasUV, remove = false, false, false
		ddSite = ""
		for _, name := range []string{"alias-uv", "remove-alias-uv", "remove", "dd-site"} {
			configureCmd.Flags().Lookup(name).Changed = false
		}
		configureCmd.SetArgs(args)
		if err := configureCmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	resetConfigureCmd(t)
	for _, args := range [][]string{{"--alias-uv"}, {"--alias-uv"}, {"--dd-site", "datadoghq.eu"}} {
		execute(args...)
		for _, name := range configFiles {
			content, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || strings.Count(string(content), `alias uv="scfw run -- uv"`) != 1 || strings.Count(string(content), `alias uvx="scfw run -- uvx"`) != 1 || !strings.Contains(string(content), "export EXISTING=1") {
				t.Fatalf("alias add/preserve failed: %q, %v", content, err)
			}
		}
	}
	execute("--remove-alias-uv")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || (strings.Contains(string(content), "alias uv=") || strings.Contains(string(content), "alias uvx=")) || !strings.Contains(string(content), "datadoghq.eu") {
			t.Fatalf("alias removal failed: %q, %v", content, err)
		}
	}
	// Repair an existing installation that has only one of the two aliases.
	for _, alias := range []string{"uv", "uvx"} {
		for _, name := range configFiles {
			content := blockStart + "\n" + `alias ` + alias + `="scfw run -- ` + alias + `"` + "\n" + blockEnd + "\nexport EXISTING=1\n"
			if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		execute("--dd-site", "datadoghq.eu")
		for _, name := range configFiles {
			content, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || !strings.Contains(string(content), `alias uv="scfw run -- uv"`) || !strings.Contains(string(content), `alias uvx="scfw run -- uvx"`) {
				t.Fatalf("incomplete uv alias repair: %s, %v", content, err)
			}
		}
	}
	execute("--alias-uv")
	execute("--remove")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), blockStart) || !strings.Contains(string(content), "export EXISTING=1") {
			t.Fatalf("remove-all failed: %q, %v", content, err)
		}
	}
}

func TestConfigureYarnAliasLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withKeyringDelete(t, func(string, string) error { return nil })
	for _, name := range configFiles {
		if err := os.WriteFile(filepath.Join(home, name), []byte("export EXISTING=1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	execute := func(args ...string) {
		t.Helper()
		aliasYarn, removeAliasYarn, remove = false, false, false
		ddSite = ""
		for _, name := range []string{"alias-yarn", "remove-alias-yarn", "remove", "dd-site"} {
			configureCmd.Flags().Lookup(name).Changed = false
		}
		configureCmd.SetArgs(args)
		if err := configureCmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	resetConfigureCmd(t)
	var first []byte
	for index, args := range [][]string{{"--alias-yarn"}, {"--alias-yarn"}, {"--dd-site", "datadoghq.eu"}} {
		execute(args...)
		for _, name := range configFiles {
			content, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || strings.Count(string(content), `alias yarn="scfw run -- yarn"`) != 1 || !strings.Contains(string(content), "export EXISTING=1") {
				t.Fatalf("alias add/preserve failed: %q, %v", content, err)
			}
			if name == configFiles[0] {
				if index == 1 && !bytes.Equal(content, first) {
					t.Fatalf("repeating --alias-yarn changed %s: %q -> %q", name, first, content)
				}
				first = content
			}
		}
	}
	execute("--remove-alias-yarn")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), "alias yarn=") || !strings.Contains(string(content), "datadoghq.eu") {
			t.Fatalf("alias removal failed: %q, %v", content, err)
		}
	}
	execute("--alias-yarn")
	execute("--remove")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), blockStart) || !strings.Contains(string(content), "export EXISTING=1") {
			t.Fatalf("remove-all failed: %q, %v", content, err)
		}
	}
}

func TestConfigurePnpmAliasLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withKeyringDelete(t, func(string, string) error { return nil })
	for _, name := range configFiles {
		if err := os.WriteFile(filepath.Join(home, name), []byte("export EXISTING=1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	execute := func(args ...string) {
		t.Helper()
		aliasPnpm, removeAliasPnpm, remove = false, false, false
		ddSite = ""
		for _, name := range []string{"alias-pnpm", "remove-alias-pnpm", "remove", "dd-site"} {
			configureCmd.Flags().Lookup(name).Changed = false
		}
		configureCmd.SetArgs(args)
		if err := configureCmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	resetConfigureCmd(t)
	var first []byte
	for index, args := range [][]string{{"--alias-pnpm"}, {"--alias-pnpm"}, {"--dd-site", "datadoghq.eu"}} {
		execute(args...)
		for _, name := range configFiles {
			content, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || !strings.Contains(string(content), "export EXISTING=1") {
				t.Fatalf("alias add/preserve failed: %q, %v", content, err)
			}
			for _, alias := range []string{"pnpm", "pnpx", "pn", "pnx"} {
				if strings.Count(string(content), `alias `+alias+`="scfw run -- `+alias+`"`) != 1 {
					t.Fatalf("alias %s missing or repeated: %q", alias, content)
				}
			}
			if name == configFiles[0] {
				if index == 1 && !bytes.Equal(content, first) {
					t.Fatalf("repeating --alias-pnpm changed %s: %q -> %q", name, first, content)
				}
				first = content
			}
		}
	}
	execute("--remove-alias-pnpm")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), "alias pn") || !strings.Contains(string(content), "datadoghq.eu") {
			t.Fatalf("alias removal failed: %q, %v", content, err)
		}
	}
	execute("--alias-pnpm")
	execute("--remove")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), blockStart) || !strings.Contains(string(content), "export EXISTING=1") {
			t.Fatalf("remove-all failed: %q, %v", content, err)
		}
	}
}

func TestConfigureNpmAliasLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withKeyringDelete(t, func(string, string) error { return nil })
	for _, name := range configFiles {
		if err := os.WriteFile(filepath.Join(home, name), []byte("export EXISTING=1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	execute := func(args ...string) {
		t.Helper()
		aliasNpm, removeAliasNpm, remove = false, false, false
		ddSite = ""
		for _, name := range []string{"alias-npm", "remove-alias-npm", "remove", "dd-site"} {
			configureCmd.Flags().Lookup(name).Changed = false
		}
		configureCmd.SetArgs(args)
		if err := configureCmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	resetConfigureCmd(t)
	var first []byte
	for index, args := range [][]string{{"--alias-npm"}, {"--alias-npm"}, {"--dd-site", "datadoghq.eu"}} {
		execute(args...)
		for _, name := range configFiles {
			content, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || !strings.Contains(string(content), "export EXISTING=1") {
				t.Fatalf("alias add/preserve failed: %q, %v", content, err)
			}
			for _, alias := range []string{"npm", "npx"} {
				if strings.Count(string(content), `alias `+alias+`="scfw run -- `+alias+`"`) != 1 {
					t.Fatalf("alias %s missing or repeated: %q", alias, content)
				}
			}
			if name == configFiles[0] {
				if index == 1 && !bytes.Equal(content, first) {
					t.Fatalf("repeating --alias-npm changed %s: %q -> %q", name, first, content)
				}
				first = content
			}
		}
	}
	execute("--remove-alias-npm")
	for _, name := range configFiles {
		content, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || strings.Contains(string(content), "alias np") || !strings.Contains(string(content), "datadoghq.eu") {
			t.Fatalf("alias removal failed: %q, %v", content, err)
		}
	}
}

// A block written before npx was aliased gains it on the next configure.
func TestConfigureAddsNpxToExistingNpmAlias(t *testing.T) {
	resetConfigureCmd(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	seeded := blockStart + "\n" + `alias npm="scfw run -- npm"` + "\n" + blockEnd + "\n"
	if err := os.WriteFile(path, []byte(seeded), 0o644); err != nil {
		t.Fatal(err)
	}
	configureCmd.SetArgs([]string{"--dd-site", "datadoghq.eu"})
	if err := configureCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"npm", "npx"} {
		if strings.Count(string(got), `alias `+alias+`="scfw run -- `+alias+`"`) != 1 {
			t.Fatalf(".bashrc = %q, want exactly one %s alias", got, alias)
		}
	}
}

func TestPoetryAliasLifecycle(t *testing.T) {
	resetConfigureCmd(t)
	withKeyringDelete(t, func(string, string) error { return nil })
	home := t.TempDir()
	t.Setenv("HOME", home)
	seed := "export KEEP=unchanged\n"
	for _, name := range configFiles {
		if err := os.WriteFile(filepath.Join(home, name), []byte(seed), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := &cobra.Command{}
	var output bytes.Buffer
	cmd.SetOut(&output)
	// Retain all the other aliases so doctor can validate the full set.
	aliasNpm, aliasPip, aliasPoetry, aliasUV, aliasYarn, aliasPnpm, aliasBun = true, true, true, true, true, true, true
	for iteration := 0; iteration < 2; iteration++ {
		if err := runConfigure(cmd, nil); err != nil {
			t.Fatal(err)
		}
		for _, name := range configFiles {
			data, err := os.ReadFile(filepath.Join(home, name))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(string(data), `alias poetry="scfw run -- poetry"`) != 1 || !strings.HasPrefix(string(data), seed) {
				t.Fatalf("non-idempotent alias in %s: %s", name, data)
			}
		}
		if err := reportAliases(cmd, home); err != nil {
			t.Fatal(err)
		}
	}
	aliasNpm, aliasPip, aliasPoetry, aliasUV, aliasYarn, aliasPnpm, aliasBun = false, false, false, false, false, false, false
	removeAliasPoetry = true
	for iteration := 0; iteration < 2; iteration++ {
		if err := runConfigure(cmd, nil); err != nil {
			t.Fatal(err)
		}
		for _, name := range configFiles {
			data, err := os.ReadFile(filepath.Join(home, name))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "alias poetry=") || !strings.Contains(string(data), `alias pip="scfw run -- pip"`) {
				t.Fatalf("incorrect targeted removal in %s: %s", name, data)
			}
		}
		if err := reportAliases(cmd, home); err == nil || !strings.Contains(err.Error(), "alias poetry is not set") {
			t.Fatalf("doctor missing Poetry: %v", err)
		}
	}
	removeAliasPoetry, aliasPoetry = false, true
	if err := runConfigure(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if err := reportAliases(cmd, home); err != nil {
		t.Fatal(err)
	}
	aliasPoetry, remove = false, true
	for iteration := 0; iteration < 2; iteration++ {
		if err := runConfigure(cmd, nil); err != nil {
			t.Fatal(err)
		}
		for _, name := range configFiles {
			data, err := os.ReadFile(filepath.Join(home, name))
			if err != nil || string(data) != seed {
				t.Fatalf("full removal in %s: %s / %v", name, data, err)
			}
		}
	}
}

func TestConfigureCmd_RejectsFlagLikeValues(t *testing.T) {
	resetConfigureCmd(t)

	// A missing value for --scfw-home lets it swallow --alias-npm as its value.
	configureCmd.SetArgs([]string{"--scfw-home", "--alias-npm"})
	err := configureCmd.Execute()
	if err == nil {
		t.Fatal("configureCmd.Execute() = nil error, want error for --scfw-home swallowing --alias-npm")
	}
	if !strings.Contains(err.Error(), "scfw-home") {
		t.Fatalf("configureCmd.Execute() error = %q, want it to mention scfw-home", err)
	}
	if aliasNpm {
		t.Fatal("aliasNpm = true, want false: --alias-npm should never have been parsed as its own flag")
	}
}

func TestConfigureCmd_RejectionPreventsSideEffects(t *testing.T) {
	resetConfigureCmd(t)

	var called bool
	withKeyringSet(t, func(service, account, value string) error {
		called = true
		return nil
	})

	// --dd-api-key is given a legitimate value, but --scfw-home swallowing
	// --alias-npm should still reject the whole command before runConfigure
	// (and its keychain write) ever runs.
	configureCmd.SetArgs([]string{"--dd-api-key=real-key", "--scfw-home", "--alias-npm"})
	if err := configureCmd.Execute(); err == nil {
		t.Fatal("configureCmd.Execute() = nil error, want error for --scfw-home swallowing --alias-npm")
	}
	if called {
		t.Fatal("keychain write happened despite flag validation failing; PreRunE should run before RunE")
	}
}
