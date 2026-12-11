// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/ddapi"
	"github.com/spf13/cobra"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check the Supply Chain Firewall installation and configuration.",
	Args:  cobra.NoArgs,
	RunE:  runDoctor,
}

func runDoctor(cmd *cobra.Command, args []string) error {
	// Diagnostic failures describe an unhealthy installation rather than invalid
	// command usage, so do not append Cobra's usage text when returning them.
	cmd.SilenceUsage = true

	mode, modeErr := resolveEvaluationMode()
	if modeErr != nil {
		_, modeReportErr := fmt.Fprintln(cmd.OutOrStdout(), "❌ Could not determine evaluation mode:", modeErr)
		return errors.Join(modeErr, modeReportErr)
	}
	_, modeReportErr := fmt.Fprintf(cmd.OutOrStdout(), "ℹ️ Evaluation mode: %s\n", mode)

	apiKey, apiKeyCredentialSource, apiKeyErr := ddapi.ResolveDatadogAPIKey()
	appKey, appKeyCredentialSource, appKeyErr := ddapi.ResolveDatadogAppKey()
	apiKeyReportErr := reportCredential(cmd.OutOrStdout(), "API Key", apiKey, apiKeyCredentialSource, apiKeyErr, mode)
	appKeyReportErr := reportCredential(cmd.OutOrStdout(), "Application Key", appKey, appKeyCredentialSource, appKeyErr, mode)
	// Missing credentials are only an error when evaluation requires them.
	var credentialErr error
	if mode == evaluationModeDatadog {
		credentialErr = errors.Join(apiKeyErr, appKeyErr)
	}
	reportErr := errors.Join(modeReportErr, apiKeyReportErr, appKeyReportErr)

	home, err := os.UserHomeDir()
	if err != nil {
		return errors.Join(credentialErr, reportErr, fmt.Errorf("could not locate shell configuration: %w", err))
	}

	if aliasErr := reportAliases(cmd, home); aliasErr != nil {
		return errors.Join(credentialErr, reportErr, aliasErr)
	}

	return errors.Join(credentialErr, reportErr)
}

func reportCredential(out io.Writer, name, value string, source ddapi.CredentialSource, err error, mode evaluationMode) error {
	if mode == evaluationModeLocal {
		if err != nil || value == "" {
			_, writeErr := fmt.Fprintf(out, "ℹ️ %s not found: not required in local evaluation mode\n", name)
			return writeErr
		}
		_, writeErr := fmt.Fprintf(out, "✅ %s found in %s (not required in local evaluation mode)\n", name, source)
		return writeErr
	}
	if err != nil {
		_, writeErr := fmt.Fprintf(out, "❌ %s not found: %v\n", name, err)
		return writeErr
	}
	if value == "" {
		_, writeErr := fmt.Fprintf(out, "❌ %s not found in keychain nor environment\n", name)
		return writeErr
	}
	_, writeErr := fmt.Fprintf(out, "✅ %s found in %s\n", name, source)
	return writeErr
}

var availableAliases = []string{"bun", "bunx", "npm", "npx", "pip", "pip3", "pn", "pnpm", "pnpx", "pnx", "poetry", "uv", "uvx", "yarn"}

type invalidAlias struct {
	path   string
	target string
}

func expectedAliasTarget(name string) string {
	return "scfw run -- " + name
}

// reportAliases checks aliases for the current mode, including any proxy-only
// groups already configured, and lists each shell config that defines them.
func reportAliases(cmd *cobra.Command, home string) error {
	aliasLocations := make(map[string][]string)
	invalidAliases := make(map[string][]invalidAlias)
	configured := make(map[string]bool)
	var errs []error
	out := cmd.OutOrStdout()
	writeReport := func(format string, args ...any) {
		if _, err := fmt.Fprintf(out, format, args...); err != nil {
			errs = append(errs, err)
		}
	}

	for _, configFile := range configFiles {
		path := filepath.Join(home, configFile)
		aliases, err := readManagedBlock(path)
		if err != nil {
			writeReport("⚠️ Could not read aliases from %s: %v\n", path, err)
			errs = append(errs, err)
			continue
		}
		for name, target := range aliases {
			configured[name] = true
			if target != expectedAliasTarget(name) {
				invalidAliases[name] = append(invalidAliases[name], invalidAlias{path: path, target: target})
				continue
			}
			aliasLocations[name] = append(aliasLocations[name], path)
		}
	}

	hidden := hiddenProxyAliases(configured)
	var reportedAliases []string
	for _, name := range availableAliases {
		if hidden[name] {
			continue
		}
		reportedAliases = append(reportedAliases, name)
		locations := aliasLocations[name]
		invalid := invalidAliases[name]
		if len(locations) == 0 && len(invalid) == 0 {
			aliasErr := fmt.Errorf("alias %s is not set", name)
			writeReport("❌ Alias %s is not set\n", name)
			errs = append(errs, aliasErr)
			continue
		}
		if len(locations) > 0 {
			writeReport("✅ Alias %s is set in %s\n", name, strings.Join(locations, ", "))
		}
		for _, alias := range invalid {
			aliasErr := fmt.Errorf(
				"alias %s in %s targets %q; expected %q",
				name,
				alias.path,
				alias.target,
				expectedAliasTarget(name),
			)
			writeReport(
				"❌ Alias %s in %s targets %q; expected %q\n",
				name,
				alias.path,
				alias.target,
				expectedAliasTarget(name),
			)
			errs = append(errs, aliasErr)
		}
	}
	aliasNames := strings.Join(reportedAliases, " ")
	writeReport(
		"ℹ️ Run `alias %s` to check which aliases are active in the current terminal. If an alias configured above is not found, reload your terminal.\n",
		aliasNames,
	)

	return errors.Join(errs...)
}
