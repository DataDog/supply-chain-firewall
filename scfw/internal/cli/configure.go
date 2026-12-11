// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/ddapi"
)

var configureCmd = &cobra.Command{
	Use:     "configure",
	Short:   "Configure the environment for using Supply Chain Firewall.",
	Args:    cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error { return rejectFlagLikeValues(cmd) },
	RunE:    runConfigure,
}

var (
	aliasNpm          bool
	aliasPip          bool
	aliasPoetry       bool
	aliasUV           bool
	aliasYarn         bool
	aliasPnpm         bool
	aliasBun          bool
	removeAliasNpm    bool
	removeAliasPip    bool
	removeAliasPoetry bool
	removeAliasUV     bool
	removeAliasYarn   bool
	removeAliasPnpm   bool
	removeAliasBun    bool
	ddAPIKey          string
	ddAppKey          string
	ddSite            string
	scfwHome          string
	remove            bool
)

// configureArgType is the set of flag value types registerConfigureArg
// supports.
type configureArgType interface {
	~string | ~bool
}

// configureArgNames collects the name of every flag registered via
// registerConfigureArg, plus "remove" (registered separately since it isn't
// itself a configureArgType value), so that init can mark the full set as a
// one-required group in a single place.
var configureArgNames = []string{"remove"}

// registerConfigureArg registers a configureCmd flag named name, of type T,
// with the given default value and help message, writing into ptr, marks it
// mutually exclusive with --remove, and records it in configureArgNames.
func registerConfigureArg[T configureArgType](name string, defaultValue T, help string, ptr *T) {
	switch p := any(ptr).(type) {
	case *string:
		configureCmd.Flags().StringVar(p, name, any(defaultValue).(string), help)
	case *bool:
		configureCmd.Flags().BoolVar(p, name, any(defaultValue).(bool), help)
	}
	configureCmd.MarkFlagsMutuallyExclusive(name, "remove")
	configureArgNames = append(configureArgNames, name)
}

func init() {
	configureCmd.Flags().BoolVar(&remove, "remove", false, "Remove all Supply Chain Firewall managed configuration.")
	registerConfigureArg("alias-npm", false, "Add shell aliases to run npm and npx commands through Supply Chain Firewall.", &aliasNpm)
	registerConfigureArg("remove-alias-npm", false, "Remove Supply Chain Firewall's npm and npx shell aliases.", &removeAliasNpm)
	registerConfigureArg("alias-pip", false, "Add shell aliases to run all pip commands through Supply Chain Firewall.", &aliasPip)
	registerConfigureArg("remove-alias-pip", false, "Remove Supply Chain Firewall's pip shell aliases.", &removeAliasPip)
	registerConfigureArg("alias-poetry", false, "Add shell aliases to run all poetry commands through Supply Chain Firewall.", &aliasPoetry)
	registerConfigureArg("remove-alias-poetry", false, "Remove Supply Chain Firewall's poetry shell alias.", &removeAliasPoetry)
	registerConfigureArg("alias-uv", false, "Add shell aliases to run uv and uvx commands through Supply Chain Firewall.", &aliasUV)
	registerConfigureArg("remove-alias-uv", false, "Remove Supply Chain Firewall's uv and uvx shell aliases.", &removeAliasUV)
	registerConfigureArg("alias-yarn", false, "Add a shell alias to run all yarn commands through Supply Chain Firewall.", &aliasYarn)
	registerConfigureArg("remove-alias-yarn", false, "Remove Supply Chain Firewall's yarn shell alias.", &removeAliasYarn)
	registerConfigureArg("alias-pnpm", false, "Add shell aliases to run pnpm, pnpx, pn, and pnx commands through Supply Chain Firewall.", &aliasPnpm)
	registerConfigureArg("remove-alias-pnpm", false, "Remove Supply Chain Firewall's pnpm, pnpx, pn, and pnx shell aliases.", &removeAliasPnpm)
	registerConfigureArg("alias-bun", false, "Add shell aliases to run bun and bunx commands through Supply Chain Firewall.", &aliasBun)
	registerConfigureArg("remove-alias-bun", false, "Remove Supply Chain Firewall's bun and bunx shell aliases.", &removeAliasBun)
	registerConfigureArg("dd-api-key", "", "Datadog API key used for policy evaluation and reporting (optional).", &ddAPIKey)
	registerConfigureArg("dd-app-key", "", "Datadog application key used for policy evaluation and reporting (optional).", &ddAppKey)
	registerConfigureArg("dd-site", "", "Datadog site parameter used for Datadog evaluation and reporting (optional).", &ddSite)
	registerConfigureArg("scfw-home", "", "Directory that Supply Chain Firewall can use as a local cache.", &scfwHome)
	configureCmd.MarkFlagsMutuallyExclusive("alias-npm", "remove-alias-npm")
	configureCmd.MarkFlagsMutuallyExclusive("alias-pip", "remove-alias-pip")
	configureCmd.MarkFlagsMutuallyExclusive("alias-poetry", "remove-alias-poetry")
	configureCmd.MarkFlagsMutuallyExclusive("alias-uv", "remove-alias-uv")
	configureCmd.MarkFlagsMutuallyExclusive("alias-yarn", "remove-alias-yarn")
	configureCmd.MarkFlagsMutuallyExclusive("alias-pnpm", "remove-alias-pnpm")
	configureCmd.MarkFlagsMutuallyExclusive("alias-bun", "remove-alias-bun")
	configureCmd.MarkFlagsOneRequired(configureArgNames...)
}

// configFiles lists the shell rc files, relative to the user's home
// directory, that SCFW's managed block is written to. A file is skipped
// entirely if it does not already exist.
var configFiles = []string{".bashrc", ".bash_profile", ".zshrc", ".zprofile"}

// Each configure option manages a whole group, including executable aliases.
var proxyAliasGroups = map[string][]string{
	"bun":  {"bun", "bunx"},
	"pnpm": {"pn", "pnpm", "pnpx", "pnx"},
	"uv":   {"uv", "uvx"},
	"yarn": {"yarn"},
}

// Keep partially configured and invalid groups visible so users can repair or
// remove them even after disabling proxy mode.
func hiddenProxyAliases(configured map[string]bool) map[string]bool {
	hidden := make(map[string]bool)
	if proxyEnabled() {
		return hidden
	}
	for _, names := range proxyAliasGroups {
		groupConfigured := false
		for _, name := range names {
			groupConfigured = groupConfigured || configured[name]
		}
		if !groupConfigured {
			for _, name := range names {
				hidden[name] = true
			}
		}
	}
	return hidden
}

func updateConfigureFlagVisibility(cmd *cobra.Command) {
	configured := make(map[string]bool)
	if home, err := os.UserHomeDir(); err == nil {
		for _, configFile := range configFiles {
			aliases, err := readManagedBlock(filepath.Join(home, configFile))
			if err != nil {
				continue // Help remains available when shell configuration is unreadable.
			}
			for name := range aliases {
				configured[name] = true
			}
		}
	}
	hidden := hiddenProxyAliases(configured)
	for manager, names := range proxyAliasGroups {
		addFlag := cmd.Flags().Lookup("alias-" + manager)
		removeFlag := cmd.Flags().Lookup("remove-alias-" + manager)
		hide := hidden[names[0]] && !addFlag.Changed && !removeFlag.Changed
		addFlag.Hidden, removeFlag.Hidden = hide, hide
	}
}

func runConfigure(cmd *cobra.Command, args []string) error {
	var errs []error

	if remove {
		if err := ddapi.RemoveDatadogAPIKey(); err != nil {
			errs = append(errs, err)
		}
		if err := ddapi.RemoveDatadogAppKey(); err != nil {
			errs = append(errs, err)
		}
	} else {
		if ddAPIKey != "" {
			if err := ddapi.StoreDatadogAPIKey(ddAPIKey); err != nil {
				errs = append(errs, err)
			}
		}
		if ddAppKey != "" {
			if err := ddapi.StoreDatadogAppKey(ddAppKey); err != nil {
				errs = append(errs, err)
			}
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		errs = append(errs, fmt.Errorf("scfw configure: %w", err))
		return errors.Join(errs...)
	}

	for _, name := range configFiles {
		path := filepath.Join(home, name)
		var content string
		if !remove {
			existingConfig, err := readManagedConfiguration(path)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			content = buildManagedBlock(
				existingConfig,
				cmd.Flags().Changed("scfw-home"),
				cmd.Flags().Changed("dd-site"),
			)
		}
		if err := updateConfigFile(path, content); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Configuration updated. Restart your terminal for the changes to take effect."); err != nil {
		return fmt.Errorf("scfw configure: write restart notice: %w", err)
	}
	return nil
}

// buildManagedBlock formats the currently selected configuration options
// into the content of SCFW's managed block. Previously configured aliases
// remain enabled when their corresponding flags are omitted.
func buildManagedBlock(existingConfig managedConfiguration, scfwHomeChanged, ddSiteChanged bool) string {
	var b strings.Builder
	if !removeAliasNpm && (aliasNpm || hasConfiguredAlias(existingConfig.aliases, "npm", "npx")) {
		b.WriteString(`alias npm="scfw run -- npm"` + "\n")
		b.WriteString(`alias npx="scfw run -- npx"` + "\n")
	}
	if !removeAliasPip && (aliasPip || hasConfiguredAlias(existingConfig.aliases, "pip", "pip3")) {
		b.WriteString(`alias pip="scfw run -- pip"` + "\n")
		b.WriteString(`alias pip3="scfw run -- pip3"` + "\n")
	}
	if !removeAliasPoetry && (aliasPoetry || hasConfiguredAlias(existingConfig.aliases, "poetry")) {
		b.WriteString(`alias poetry="scfw run -- poetry"` + "\n")
	}
	if !removeAliasUV && (aliasUV || hasConfiguredAlias(existingConfig.aliases, "uv", "uvx")) {
		b.WriteString(`alias uv="scfw run -- uv"` + "\n")
		b.WriteString(`alias uvx="scfw run -- uvx"` + "\n")
	}
	if !removeAliasYarn && (aliasYarn || hasConfiguredAlias(existingConfig.aliases, "yarn")) {
		b.WriteString(`alias yarn="scfw run -- yarn"` + "\n")
	}
	if !removeAliasPnpm && (aliasPnpm || hasConfiguredAlias(existingConfig.aliases, "pnpm", "pnpx", "pn", "pnx")) {
		b.WriteString(`alias pnpm="scfw run -- pnpm"` + "\n")
		b.WriteString(`alias pnpx="scfw run -- pnpx"` + "\n")
		b.WriteString(`alias pn="scfw run -- pn"` + "\n")
		b.WriteString(`alias pnx="scfw run -- pnx"` + "\n")
	}
	if !removeAliasBun && (aliasBun || hasConfiguredAlias(existingConfig.aliases, "bun", "bunx")) {
		b.WriteString(`alias bun="scfw run -- bun"` + "\n")
		b.WriteString(`alias bunx="scfw run -- bunx"` + "\n")
	}
	configuredScfwHome := existingConfig.scfwHome
	if scfwHomeChanged || scfwHome != "" {
		configuredScfwHome = scfwHome
	}
	if configuredScfwHome != "" {
		fmt.Fprintf(&b, "export SCFW_HOME=%q\n", configuredScfwHome)
	}
	configuredDdSite := existingConfig.ddSite
	if ddSiteChanged || ddSite != "" {
		configuredDdSite = ddSite
	}
	if configuredDdSite != "" {
		fmt.Fprintf(&b, "export DD_SITE=%q\n", configuredDdSite)
	}
	return b.String()
}

func hasConfiguredAlias(existingAliases map[string]string, names ...string) bool {
	for _, name := range names {
		if existingAliases[name] == expectedAliasTarget(name) {
			return true
		}
	}
	return false
}

// updateConfigFile merges content into path's managed block and writes the
// result back, if path already exists and the merge actually changes it.
func updateConfigFile(path, content string) error {
	original, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%s: %w", path, err)
	}

	updated, err := mergeManagedBlock(string(original), content)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if updated == string(original) {
		return nil
	}

	if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

type managedConfiguration struct {
	aliases  map[string]string
	scfwHome string
	ddSite   string
}

// readManagedConfiguration returns the aliases and exports defined in SCFW's managed
// block in path. Files without a managed block (including missing files)
// contain no managed configuration.
func readManagedConfiguration(path string) (managedConfiguration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return managedConfiguration{}, nil
		}
		return managedConfiguration{}, fmt.Errorf("%s: %w", path, err)
	}

	content := string(data)
	block, err := parseManagedBlock(content)
	if err != nil {
		return managedConfiguration{}, fmt.Errorf("%s: %w", path, err)
	}
	if !block.found {
		return managedConfiguration{}, nil
	}

	config := managedConfiguration{aliases: make(map[string]string)}
	for line := range strings.Lines(content[block.contentStart:block.contentEnd]) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "alias ") {
			name, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "alias ")), "=")
			if name = strings.TrimSpace(name); ok && name != "" {
				config.aliases[name] = unquoteConfigValue(value)
			}
			continue
		}
		if strings.HasPrefix(line, "export ") {
			name, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "export ")), "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(name) {
			case "SCFW_HOME":
				config.scfwHome = unquoteConfigValue(value)
			case "DD_SITE":
				config.ddSite = unquoteConfigValue(value)
			}
		}
	}
	return config, nil
}

// readManagedBlock returns the aliases defined in SCFW's managed block in path.
func readManagedBlock(path string) (map[string]string, error) {
	config, err := readManagedConfiguration(path)
	return config.aliases, err
}

func unquoteConfigValue(value string) string {
	value = strings.TrimSpace(value)
	if unquoted, err := strconv.Unquote(value); err == nil {
		return unquoted
	}
	return value
}

const (
	// Markers delimiting the block of shell configuration that SCFW manages
	// within a user's rc file. Content outside the block is left untouched.
	blockStart = "# BEGIN SCFW MANAGED BLOCK"
	blockEnd   = "# END SCFW MANAGED BLOCK"
)

type managedBlock struct {
	found                    bool
	start, end               int
	contentStart, contentEnd int
}

// parseManagedBlock validates marker ordering and returns the byte boundaries
// of the single managed block, if present. Markers must occupy their own line.
func parseManagedBlock(content string) (managedBlock, error) {
	var block managedBlock
	inside := false

	for offset := 0; offset < len(content); {
		lineStart := offset
		lineEnd := len(content)
		if newline := strings.IndexByte(content[offset:], '\n'); newline >= 0 {
			lineEnd = offset + newline
			offset = lineEnd + 1
		} else {
			offset = len(content)
		}

		marker := strings.TrimSpace(content[lineStart:lineEnd])
		switch marker {
		case blockStart:
			if inside {
				return managedBlock{}, fmt.Errorf("malformed SCFW managed block: nested start marker")
			}
			if block.found {
				return managedBlock{}, fmt.Errorf("multiple SCFW managed blocks found")
			}
			block.found = true
			block.start = lineStart
			block.contentStart = offset
			inside = true
		case blockEnd:
			if !inside {
				return managedBlock{}, fmt.Errorf("malformed SCFW managed block: end marker without a start marker")
			}
			block.contentEnd = lineStart
			block.end = offset
			inside = false
		}
	}

	if inside {
		return managedBlock{}, fmt.Errorf("malformed SCFW managed block: missing end marker")
	}
	return block, nil
}

// mergeManagedBlock returns the contents of a shell rc file with SCFW's
// managed block set to content. An empty content removes the block
// entirely. original is left untouched outside the managed block.
func mergeManagedBlock(original, content string) (string, error) {
	if content != "" {
		// Ensure the end marker always lands on its own line, regardless of
		// whether content already ends in a newline.
		content = strings.TrimRight(content, "\n") + "\n"
	}

	block, err := parseManagedBlock(original)
	if err != nil {
		return "", err
	}
	if !block.found {
		if content == "" {
			return original, nil
		}
		// No existing block to replace; append a new one to the end.
		return joinNonEmpty(original, blockStart+"\n"+content+blockEnd), nil
	}

	before, after := original[:block.start], original[block.end:]

	if content == "" {
		return joinNonEmpty(before, after), nil
	}
	return joinNonEmpty(before, blockStart+"\n"+content+blockEnd, after), nil
}

// joinNonEmpty joins the non-empty parts with a blank line between each,
// normalizing surrounding newlines so repeated merges stay byte-identical.
func joinNonEmpty(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p := strings.Trim(p, "\n"); p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	return strings.Join(nonEmpty, "\n\n") + "\n"
}
