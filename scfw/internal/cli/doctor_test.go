// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/ddapi"
	"github.com/spf13/cobra"
)

func TestDoctorCmdHasHandler(t *testing.T) {
	if doctorCmd.Name() != "doctor" {
		t.Fatalf("doctorCmd.Name() = %q, want doctor", doctorCmd.Name())
	}
	if doctorCmd.RunE == nil {
		t.Fatal("doctor command has no RunE handler")
	}
}

func TestDoctorCmdRejectsArguments(t *testing.T) {
	if err := doctorCmd.Args(doctorCmd, []string{"unexpected"}); err == nil {
		t.Fatal("doctor command accepted an unexpected positional argument")
	}
}

func TestDoctorCmd_DiagnosticFailuresDoNotPrintUsage(t *testing.T) {
	t.Setenv("DD_API_KEY", "api-key")
	t.Setenv("DD_APP_KEY", "app-key")
	t.Setenv("HOME", "")

	origSilenceUsage := doctorCmd.SilenceUsage
	t.Cleanup(func() { doctorCmd.SilenceUsage = origSilenceUsage })

	cmd := RootCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{"doctor"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("Execute() = nil error, want shell-configuration diagnostic error")
	}
	if !strings.Contains(err.Error(), "could not locate shell configuration") {
		t.Fatalf("Execute() error = %q, want shell-configuration diagnostic", err)
	}
	if strings.Contains(output.String(), "Usage:") {
		t.Fatalf("Execute() output contains usage for a diagnostic failure: %q", output.String())
	}
}

func TestReportCredentialDistinguishesCredentialErrors(t *testing.T) {
	var output bytes.Buffer
	apiErr := errors.New("API key lookup failed")
	appErr := errors.New("application key lookup failed")

	if err := reportCredential(&output, "API Key", "", ddapi.CredentialSourceKeychain, apiErr, evaluationModeDatadog); err != nil {
		t.Fatalf("reportCredential() returned unexpected error: %v", err)
	}
	if err := reportCredential(&output, "Application Key", "", ddapi.CredentialSourceKeychain, appErr, evaluationModeDatadog); err != nil {
		t.Fatalf("reportCredential() returned unexpected error: %v", err)
	}

	wantLines := []string{
		"❌ API Key not found: API key lookup failed",
		"❌ Application Key not found: application key lookup failed",
	}
	for _, want := range wantLines {
		if !strings.Contains(output.String(), want+"\n") {
			t.Errorf("reportCredential() output = %q, want line %q", output.String(), want)
		}
	}
}

func TestReportAliases(t *testing.T) {
	home := t.TempDir()
	bashrc := filepath.Join(home, ".bashrc")
	zshrc := filepath.Join(home, ".zshrc")
	if err := os.WriteFile(bashrc, []byte(blockStart+"\n"+
		`alias npm="scfw run -- npm"`+"\n"+
		`alias npx="scfw run -- npx"`+"\n"+
		`alias pip="scfw run -- pip"`+"\n"+
		`alias pip3="scfw run -- pip3"`+"\n"+
		`alias pn="scfw run -- pn"`+"\n"+
		`alias pnpm="scfw run -- pnpm"`+"\n"+
		`alias pnpx="scfw run -- pnpx"`+"\n"+
		`alias pnx="scfw run -- pnx"`+"\n"+blockEnd+"\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", bashrc, err)
	}
	if err := os.WriteFile(zshrc, []byte(blockStart+"\n"+
		`alias bun="scfw run -- bun"`+"\n"+
		`alias bunx="scfw run -- bunx"`+"\n"+
		`alias npm="scfw run -- npm"`+"\n"+
		`alias npx="scfw run -- npx"`+"\n"+
		`alias poetry="scfw run -- poetry"`+"\n"+
		`alias uv="scfw run -- uv"`+"\n"+
		`alias uvx="scfw run -- uvx"`+"\n"+
		`alias yarn="scfw run -- yarn"`+"\n"+blockEnd+"\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", zshrc, err)
	}

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	if err := reportAliases(cmd, home); err != nil {
		t.Fatalf("reportAliases() returned unexpected error: %v", err)
	}

	wantLines := []string{
		"✅ Alias bun is set in " + zshrc,
		"✅ Alias bunx is set in " + zshrc,
		"✅ Alias npm is set in " + bashrc + ", " + zshrc,
		"✅ Alias npx is set in " + bashrc + ", " + zshrc,
		"✅ Alias pip is set in " + bashrc,
		"✅ Alias pip3 is set in " + bashrc,
		"✅ Alias pn is set in " + bashrc,
		"✅ Alias pnpm is set in " + bashrc,
		"✅ Alias pnpx is set in " + bashrc,
		"✅ Alias pnx is set in " + bashrc,
		"✅ Alias poetry is set in " + zshrc,
		"✅ Alias uv is set in " + zshrc,
		"✅ Alias uvx is set in " + zshrc,
		"✅ Alias yarn is set in " + zshrc,
		"ℹ️ Run `alias bun bunx npm npx pip pip3 pn pnpm pnpx pnx poetry uv uvx yarn` to check which aliases are active in the current terminal. If an alias configured above is not found, reload your terminal.",
	}
	for _, want := range wantLines {
		if !strings.Contains(output.String(), want+"\n") {
			t.Errorf("reportAliases() output = %q, want line %q", output.String(), want)
		}
	}
}

func TestReportAliases_RejectsAliasThatBypassesScfw(t *testing.T) {
	home := t.TempDir()
	bashrc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(bashrc, []byte(blockStart+"\n"+
		`alias npm=npm`+"\n"+blockEnd+"\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", bashrc, err)
	}

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	if err := reportAliases(cmd, home); err == nil {
		t.Fatal("reportAliases() = nil error, want invalid-target error")
	}

	want := `❌ Alias npm in ` + bashrc + ` targets "npm"; expected "scfw run -- npm"`
	if !strings.Contains(output.String(), want+"\n") {
		t.Errorf("reportAliases() output = %q, want line %q", output.String(), want)
	}
	if strings.Contains(output.String(), "✅ Alias npm") {
		t.Errorf("reportAliases() marked bypassing npm alias healthy: %q", output.String())
	}
}

func TestReportAliases_ReturnsErrorForMissingAlias(t *testing.T) {
	home := t.TempDir()
	bashrc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(bashrc, []byte(blockStart+"\n"+
		`alias npm="scfw run -- npm"`+"\n"+
		`alias pip="scfw run -- pip"`+"\n"+
		`alias pip3="scfw run -- pip3"`+"\n"+
		`alias pn="scfw run -- pn"`+"\n"+
		`alias pnpm="scfw run -- pnpm"`+"\n"+
		`alias pnpx="scfw run -- pnpx"`+"\n"+
		`alias pnx="scfw run -- pnx"`+"\n"+blockEnd+"\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", bashrc, err)
	}

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	err := reportAliases(cmd, home)
	if err == nil {
		t.Fatal("reportAliases() = nil error, want missing-alias error")
	}
	if !strings.Contains(err.Error(), "alias poetry is not set") {
		t.Fatalf("reportAliases() error = %v, want missing poetry alias", err)
	}
	if !strings.Contains(output.String(), "❌ Alias poetry is not set\n") {
		t.Errorf("reportAliases() output = %q, want missing poetry diagnostic", output.String())
	}
}

func TestReportAliases_ReportsUnreadableConfigAndContinues(t *testing.T) {
	t.Setenv(proxyEnabledVar, "1")
	home := t.TempDir()
	bashrc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(bashrc, []byte(blockStart+"\nalias npm=command\n"), 0o644); err != nil {
		t.Fatalf("failed to seed %q: %v", bashrc, err)
	}

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	if err := reportAliases(cmd, home); err == nil {
		t.Fatal("reportAliases() = nil error, want malformed-block error")
	}
	if !strings.Contains(output.String(), "Could not read aliases from "+bashrc) {
		t.Fatalf("reportAliases() output = %q, want read warning for %q", output.String(), bashrc)
	}
	for _, name := range availableAliases {
		if !strings.Contains(output.String(), "Alias "+name+" is not set") {
			t.Errorf("reportAliases() output = %q, want missing status for %q", output.String(), name)
		}
	}
}

func TestDoctorProxyAliasVisibility(t *testing.T) {
	tests := []struct {
		name       string
		proxy      string
		alias      string
		target     string
		visible    string
		wantErr    bool
		unreadable bool
	}{
		{name: "unconfigured proxy aliases are optional"},
		{name: "explicitly disabled", proxy: "0"},
		{name: "only one enables proxy", proxy: "true"},
		{name: "enabled requires all aliases", proxy: "1", visible: "bun bunx pn pnpm pnpx pnx uv uvx yarn", wantErr: true},
		{name: "partial bun group", alias: "bunx", target: expectedAliasTarget("bunx"), visible: "bun bunx", wantErr: true},
		{name: "partial pnpm group", alias: "pn", target: expectedAliasTarget("pn"), visible: "pn pnpm pnpx pnx", wantErr: true},
		{name: "partial uv group", alias: "uvx", target: expectedAliasTarget("uvx"), visible: "uv uvx", wantErr: true},
		{name: "configured yarn", alias: "yarn", target: expectedAliasTarget("yarn"), visible: "yarn"},
		{name: "invalid yarn remains diagnosed", alias: "yarn", target: "yarn", visible: "yarn", wantErr: true},
		{name: "unreadable configuration remains diagnosed", unreadable: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(proxyEnabledVar, tt.proxy)
			t.Setenv(evaluationModeVar, "datadog")
			t.Setenv("DD_API_KEY", "api-key")
			t.Setenv("DD_APP_KEY", "app-key")
			home := aliasVisibilityHome(t, tt.alias, tt.target)
			if tt.unreadable {
				if err := os.Mkdir(filepath.Join(home, ".bashrc"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HOME", home)
			var output bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&output)
			if err := runDoctor(cmd, nil); (err != nil) != tt.wantErr {
				t.Fatalf("runDoctor() error = %v, want error %v: %s", err, tt.wantErr, output.String())
			}
			if tt.unreadable && !strings.Contains(output.String(), "Could not read aliases from ") {
				t.Errorf("doctor hides unreadable configuration: %s", output.String())
			}
			visible := strings.Fields(tt.visible)
			for _, name := range []string{"bun", "bunx", "pn", "pnpm", "pnpx", "pnx", "uv", "uvx", "yarn"} {
				wantVisible := slices.Contains(visible, name)
				if strings.Contains(output.String(), "Alias "+name+" ") != wantVisible {
					t.Errorf("doctor visibility for %s = %v, want %v: %s", name, !wantVisible, wantVisible, output.String())
				}
			}
			hint := "alias npm npx pip pip3 poetry"
			if tt.visible != "" {
				names := append(strings.Fields("npm npx pip pip3 poetry"), visible...)
				slices.Sort(names)
				hint = "alias " + strings.Join(names, " ")
			}
			if !strings.Contains(output.String(), "`"+hint+"`") {
				t.Errorf("doctor output does not contain matching shell hint %q: %s", hint, output.String())
			}
			if tt.alias != "" {
				want := "✅ Alias " + tt.alias + " is set"
				if tt.target != expectedAliasTarget(tt.alias) {
					want = "❌ Alias " + tt.alias + " in "
				}
				if !strings.Contains(output.String(), want) {
					t.Errorf("doctor output does not contain configured alias diagnostic %q: %s", want, output.String())
				}
			}
		})
	}
}
