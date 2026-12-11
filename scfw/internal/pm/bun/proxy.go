// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package bun

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

	"golang.org/x/net/http/httpproxy"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm/internal/nodeproxy"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/proxy"
)

func (b Bun) UpstreamProxy(command []string) (httpproxy.Config, error) {
	settings, _, err := b.settings(command)
	if err != nil {
		return httpproxy.Config{}, err
	}
	return httpproxy.Config{HTTPSProxy: settings.HTTPS, HTTPProxy: settings.HTTP, NoProxy: settings.NoProxy}, validateUpstream(settings)
}

// ProxyOptions transfers Bun's upstream routing and registry trust to the core.
func (b Bun) ProxyOptions(command []string) (proxy.Options, error) {
	settings, _, err := b.settings(command)
	if err != nil {
		return proxy.Options{}, err
	}
	if err := validateUpstream(settings); err != nil {
		return proxy.Options{}, err
	}
	options := proxy.Options{
		Upstream:    httpproxy.Config{HTTPSProxy: settings.HTTPS, HTTPProxy: settings.HTTP, NoProxy: settings.NoProxy},
		ProxyForURL: bunProxyForURL(settings, b.installed.Minor >= 4),
	}
	pems := make([][]byte, 0, len(settings.CA))
	for _, ca := range settings.CA {
		pems = append(pems, []byte(ca))
	}
	// Bun ignores a CA file it cannot read; Git requires GIT_SSL_CAINFO, so a
	// missing bundle fails.
	var paths []string
	for _, path := range append(settings.CAFiles, os.Getenv("NODE_EXTRA_CA_CERTS")) {
		if _, err := os.Stat(path); path != "" && err == nil {
			paths = append(paths, path)
		}
	}
	options.UpstreamTLS, err = proxy.NewTLSConfig(proxy.TLSConfigOptions{
		CABundlePaths: append(paths, os.Getenv("GIT_SSL_CAINFO")),
		CABundlePEM:   pems,
	})
	return options, err
}

var _ pm.ProxyOptionsProvider = Bun{}

// noProxySentinel replaces NO_PROXY with a host that matches nothing, so a
// value from a project .env that Bun loads cannot fill in an empty one.
const noProxySentinel = "scfw.invalid"

// ProxyCommand points Bun at the proxy through its environment and, for
// package commands and, from Bun 1.4, bunx and bun x, --cafile after the
// subcommand: Bun 1.4 lets a configured cafile replace NODE_EXTRA_CA_CERTS,
// and Bun 1.2 and 1.3 ignore --cafile through a proxy, so both are set. Before the subcommand, --cafile would make
// Bun run the next argument as a script. The core proxy owns process
// execution, signals, streams, and invocation cleanup.
func (b Bun) ProxyCommand(_ context.Context, command []string, config proxy.ClientConfig) (proxy.CommandSpec, error) {
	if err := b.checkVersion(); err != nil {
		return proxy.CommandSpec{}, err
	}
	settings, parsed, err := b.settings(command)
	if err != nil {
		return proxy.CommandSpec{}, err
	}
	if err := validateUpstream(settings); err != nil {
		return proxy.CommandSpec{}, err
	}
	// From Bun 1.4, a configured CA replaces NODE_EXTRA_CA_CERTS for bun create,
	// which takes no --cafile, so it could not trust SCFW.
	if b.installed.Minor >= bunxMinor && (parsed.name == "create" || parsed.name == "c") && settings.Configured {
		return proxy.CommandSpec{}, errors.New("bun create is not supported through SCFW on Bun 1.4 and later while bunfig.toml or .npmrc configures ca or cafile")
	}
	ca := config.CACertificatePath
	args := command
	if parsed.insert >= 0 {
		args = slices.Concat(parsed.args[:parsed.insert], []string{"--cafile=" + ca}, parsed.args[parsed.insert:])
	}
	canonical := config.EnvironmentOverrides()
	canonical["NO_PROXY"], canonical["no_proxy"] = noProxySentinel, noProxySentinel
	// All Bun traffic goes through SCFW, which applies the user's CAs upstream,
	// so Bun only needs SCFW's CA. Bun 1.2 reads only the first certificate of
	// NODE_EXTRA_CA_CERTS, so the user's bundle is not prepended.
	canonical["NODE_EXTRA_CA_CERTS"], canonical["GIT_SSL_CAINFO"] = ca, ca
	return proxy.CommandSpec{Executable: b.executable, Args: args, EnvOverrides: nodeproxy.OverrideVariants(os.Environ(), canonical)}, nil
}

var _ pm.ProxyRunner = Bun{}

// bunProxyForURL selects the upstream proxy by scheme with Bun's NO_PROXY
// matching, where "*" bypasses every host.
func bunProxyForURL(settings bunSettings, bun14 bool) func(*url.URL) (*url.URL, error) {
	return func(target *url.URL) (*url.URL, error) {
		value := settings.HTTP
		if target.Scheme == "https" {
			value = settings.HTTPS
		}
		if value == "" || strings.TrimSpace(settings.NoProxy) == "*" || bunBypasses(target, settings.NoProxy, bun14) {
			return nil, nil
		}
		return proxy.ParseUpstreamProxyURL(value)
	}
}

// validateUpstream rejects proxies the core cannot use without echoing a URL
// that may carry credentials.
func validateUpstream(settings bunSettings) error {
	for _, value := range []string{settings.HTTPS, settings.HTTP} {
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || !strings.Contains(value, "://") || parsed.Hostname() == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			return errors.New("unsupported or invalid bun upstream proxy URL")
		}
	}
	return nil
}

// bunBypasses applies npm-style suffix matching to host names. Bun 1.4 also
// matches an entry with a port for that port only, and an IPv6 address with or
// without brackets; Bun 1.2 and 1.3 never match an entry with a port, and
// match an IPv6 address only in brackets.
func bunBypasses(target *url.URL, noProxy string, bun14 bool) bool {
	port := target.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[target.Scheme]
	}
	for entry := range strings.SplitSeq(noProxy, ",") {
		entry = strings.TrimSpace(entry)
		host, entryPort, err := net.SplitHostPort(entry)
		if err != nil {
			host, entryPort = strings.TrimSuffix(strings.TrimPrefix(entry, "["), "]"), ""
		}
		if entryPort != "" && (!bun14 || entryPort != port) {
			continue
		}
		if strings.Contains(host, ":") {
			if (bun14 || strings.HasPrefix(entry, "[")) && host == target.Hostname() {
				return true
			}
			continue
		}
		if host != "" && nodeproxy.Bypasses(&url.URL{Host: target.Hostname()}, host) {
			return true
		}
	}
	return false
}
