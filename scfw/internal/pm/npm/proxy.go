// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package npm

import (
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/http/httpproxy"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm/internal/gitproxy"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm/internal/nodeproxy"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/proxy"
)

var _ pm.ProxyRunner = Npm{}

func upstreamSettings(result npmDiscoveryResult) httpproxy.Config {
	return httpproxy.Config{HTTPProxy: result.HTTP, HTTPSProxy: result.HTTPS, NoProxy: result.NoProxy}
}

func (npm Npm) UpstreamProxy(command []string) (httpproxy.Config, error) {
	settings, err := npm.settings(command)
	if err != nil {
		return httpproxy.Config{}, err
	}
	return upstreamSettings(settings), validateUpstream(settings)
}

// ProxyOptions transfers npm's effective routing and registry trust to the core.
func (npm Npm) ProxyOptions(command []string) (proxy.Options, error) {
	settings, err := npm.settings(command)
	if err != nil {
		return proxy.Options{}, err
	}
	if err := validateUpstream(settings); err != nil {
		return proxy.Options{}, err
	}
	options := proxy.Options{
		Upstream:    upstreamSettings(settings),
		ProxyForURL: npmProxyForURL(settings),
		TrustURL:    npmTrustURL(settings.StrictSSL),
	}
	// npm trusts a readable, non-empty cafile, else ca, instead of the default
	// roots, and Node then ignores NODE_EXTRA_CA_CERTS. Git requires
	// GIT_SSL_CAINFO, so a missing bundle fails, and it is always added. An
	// empty ca is unset, as in npm.
	tlsOptions := proxy.TLSConfigOptions{CABundlePaths: []string{os.Getenv("GIT_SSL_CAINFO")}}
	var inlineCA [][]byte
	for _, ca := range settings.CA {
		if ca != "" {
			inlineCA = append(inlineCA, []byte(ca))
		}
	}
	if data, err := os.ReadFile(settings.CAFile); err == nil && len(data) > 0 {
		tlsOptions.RootCAs = x509.NewCertPool()
		tlsOptions.CABundlePaths = append(tlsOptions.CABundlePaths, settings.CAFile)
	} else if len(inlineCA) > 0 {
		tlsOptions.RootCAs = x509.NewCertPool()
		tlsOptions.CABundlePEM = inlineCA
	} else if extra := os.Getenv("NODE_EXTRA_CA_CERTS"); extra != "" {
		// Node ignores an unreadable bundle.
		if _, err := os.Stat(extra); err == nil {
			tlsOptions.CABundlePaths = append(tlsOptions.CABundlePaths, extra)
		}
	}
	options.UpstreamTLS, err = proxy.NewTLSConfig(tlsOptions)
	if err != nil {
		return proxy.Options{}, err
	}
	git, err := npm.gitSettings(command)
	if err != nil {
		return proxy.Options{}, err
	}
	options.AdditionalClients = git.AdditionalClients()
	options.AdditionalClients["git"] = proxy.Options{RouteForRequest: git.Route}
	return options, nil
}

var _ pm.ProxyOptionsProvider = Npm{}

// npmProxyForURL applies npm's proxy and noproxy rules, which differ from the
// matching of a flattened httpproxy configuration.
func npmProxyForURL(result npmDiscoveryResult) func(*url.URL) (*url.URL, error) {
	return func(target *url.URL) (*url.URL, error) {
		value := result.HTTP
		if target.Scheme == "https" {
			value = result.HTTPS
		}
		if value == "" || nodeproxy.Bypasses(target, result.NoProxy) {
			return nil, nil
		}
		parsed, err := url.Parse(value)
		if err != nil {
			return nil, errors.New("invalid npm upstream proxy URL")
		}
		return parsed, nil
	}
}

// validateUpstream checks the proxies npm selects; npm never parses the
// variables it does not select. npm parses proxies with the WHATWG URL
// parser, which rejects a value without a scheme.
func validateUpstream(result npmDiscoveryResult) error {
	for _, value := range []string{result.HTTPS, result.HTTP} {
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || !strings.Contains(value, "://") || parsed.Hostname() == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			return errors.New("unsupported or invalid npm upstream proxy URL")
		}
	}
	return nil
}

// npmNoProxySentinel replaces npm's noproxy setting with a host that matches
// nothing. npm ignores empty npm_config_* values, so an empty override would
// let a noproxy entry from an .npmrc send registry traffic around SCFW.
const npmNoProxySentinel = "scfw.invalid"

// ProxyCommand supplies npm-specific arguments and environment overrides. The
// core proxy owns process execution, signals, streams, and invocation cleanup.
func (npm Npm) ProxyCommand(_ context.Context, command []string, config proxy.ClientConfig) (proxy.CommandSpec, error) {
	pem, err := os.ReadFile(config.CACertificatePath)
	if err != nil {
		return proxy.CommandSpec{}, errors.New("read proxy CA certificate")
	}
	// npx hands everything after its own options to the command it runs.
	head, tail := command, []string(nil)
	if npm.npx {
		end := npxOptionsEnd(command)
		head, tail = command[:end], command[end:]
	}
	args := withoutNoproxyOptions(head)
	// npm applies the last occurrence of an option, and command-line options
	// take precedence over environment and .npmrc settings. The PEM uses the
	// "=" form because, as a separate argument, it would start with dashes.
	index := slices.Index(args, "--")
	if index < 0 {
		index = len(args)
	}
	args = slices.Insert(args, index,
		"--https-proxy="+config.URL, "--proxy="+config.URL, "--noproxy="+npmNoProxySentinel,
		"--cafile="+config.CACertificatePath, "--ca="+string(pem),
	)
	args = append(args, tail...)
	settings, err := npm.settings(command)
	if err != nil {
		return proxy.CommandSpec{}, err
	}
	overrides := proxyEnvironmentOverrides(os.Environ(), config, string(pem))
	// Lifecycle scripts ignore the proxy variables unless NODE_USE_ENV_PROXY is
	// set, so they may still connect directly and need the user's own CAs.
	if overrides["NODE_EXTRA_CA_CERTS"], err = nodeproxy.NodeExtraCACerts(config.CACertificatePath, pem); err != nil {
		return proxy.CommandSpec{}, err
	}
	gitConfig := config
	if git, exists := config.AdditionalClients["git"]; exists {
		gitConfig = git
		gitConfig.AdditionalClients = config.AdditionalClients
	}
	git, err := npm.gitSettings(command)
	if err != nil {
		return proxy.CommandSpec{}, err
	}
	if err := git.ChildOverrides(overrides, gitConfig); err != nil {
		return proxy.CommandSpec{}, err
	}
	return proxy.CommandSpec{
		Executable: npm.Executable(), Args: args, EnvOverrides: overrides, EnvRemovals: []string{"GIT_SSL_NO_VERIFY"},
		EnvRestoreOverrides: settings.RestoreEnv,
	}, nil
}

// The same snapshot configures outbound Git requests and the child process.
type npmProxyState struct {
	mutex   sync.Mutex
	command []string
	git     *gitproxy.Settings
}

func (npm Npm) gitSettings(command []string) (*gitproxy.Settings, error) {
	if npm.proxyState != nil {
		npm.proxyState.mutex.Lock()
		defer npm.proxyState.mutex.Unlock()
		if npm.proxyState.git != nil && slices.Equal(command, npm.proxyState.command) {
			return npm.proxyState.git, nil
		}
	}
	directory, err := npm.ProjectDirectory(command)
	if err != nil {
		return nil, err
	}
	settings, err := gitproxy.Read(directory)
	if err != nil {
		return nil, err
	}
	if npm.proxyState != nil {
		npm.proxyState.command, npm.proxyState.git = slices.Clone(command), settings
	}
	return settings, nil
}

// withoutNoproxyOptions removes the user's --noproxy options before "--".
// npm accumulates repeated --noproxy values instead of keeping the last one,
// so SCFW's sentinel cannot replace them, and a listed host would bypass the
// proxy. npm also accepts any number of leading dashes ("-noproxy",
// "---noproxy") and expands unambiguous abbreviations, from "nop" onwards.
// The user's entries still apply to SCFW's own upstream connections.
func withoutNoproxyOptions(command []string) []string {
	args := make([]string, 0, len(command))
	for index := 0; index < len(command); index++ {
		argument := command[index]
		if argument == "--" {
			return append(args, command[index:]...)
		}
		name, _, assigned := strings.Cut(strings.TrimLeft(argument, "-"), "=")
		if !strings.HasPrefix(argument, "-") || len(name) < len("nop") || !strings.HasPrefix("noproxy", name) {
			args = append(args, argument)
			continue
		}
		if !assigned {
			index++
		}
	}
	return args
}

// proxyEnvironmentOverrides routes npm and its lifecycle scripts through the
// proxy; Git receives its own client through gitproxy. npm reads npm_config_* names case-insensitively and accepts dashes
// for underscores, and npm 7-10 prefer a non-lowercase variant over the
// lowercase one. The core replaces exact keys only, so every variant already
// present in environ receives the same value as its canonical key.
func proxyEnvironmentOverrides(environ []string, config proxy.ClientConfig, caPEM string) map[string]string {
	canonical := config.EnvironmentOverrides()
	maps.Copy(canonical, map[string]string{
		// npm's URL-typed config adds a trailing slash in lifecycle exports.
		"npm_config_proxy": config.URL + "/", "npm_config_https_proxy": config.URL + "/",
		"npm_config_noproxy": npmNoProxySentinel,
		// npm trims PEM whitespace when it exports config to lifecycle scripts.
		// Use that same representation so nested SCFW recognizes its own CA.
		"npm_config_cafile": config.CACertificatePath, "npm_config_ca": strings.TrimSpace(caPEM),
		"NODE_EXTRA_CA_CERTS": config.CACertificatePath,
	})
	overrides := maps.Clone(canonical)
	for _, item := range environ {
		key, _, _ := strings.Cut(item, "=")
		name := strings.ToLower(key)
		if strings.HasPrefix(name, "npm_config_") {
			name = strings.ReplaceAll(name, "-", "_")
		} else if !strings.HasSuffix(name, "_proxy") {
			continue
		}
		if value, found := canonical[name]; found {
			overrides[key] = value
		}
	}
	return overrides
}
