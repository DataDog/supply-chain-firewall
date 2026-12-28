// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The test executable stands in for the released CLI, including process
// replacement when nested. Only the API address and its trust anchor are fake.
func TestNestedInvocationCLIHelper(t *testing.T) {
	if os.Getenv("SCFW_NESTED_TEST") != "1" {
		t.Skip("subprocess only")
	}
	root, err := os.ReadFile(os.Getenv("SCFW_NESTED_API_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		t.Fatal("invalid test API CA")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "api.nested.test:443" {
			address = os.Getenv("SCFW_NESTED_API_ADDR")
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
	}
	http.DefaultTransport = transport
	index := slices.Index(os.Args, "--")
	if index < 0 {
		t.Fatal("missing CLI arguments")
	}
	command := RootCmd()
	command.SetArgs(os.Args[index+1:])
	if err := command.Execute(); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestNestedNpmInvocationsEvaluateAndReportIndependently(t *testing.T) {
	wrapper := readProxyFixture(t, "nested/npm-wrapper.sh")
	checkProxy := readProxyFixture(t, "nested/check-proxy.js")
	realNpm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm required")
	}
	for _, test := range []struct {
		name, outcome, caOption                                  string
		depth                                                    int
		upstream, proxyOption, bypass, conflictingEnv, untrusted bool
	}{
		{name: "preinstall through npm run", outcome: "ALLOW", depth: 2},
		{name: "three levels", outcome: "ALLOW", depth: 3},
		{name: "nested policy block", outcome: "BLOCK", depth: 2},
		{name: "corporate upstream preserved", outcome: "ALLOW", depth: 2, upstream: true},
		{name: "outer CLI proxy preserved", outcome: "ALLOW", depth: 2, upstream: true, proxyOption: true},
		{name: "outer CLI proxy bypass list preserved", outcome: "ALLOW", depth: 2, upstream: true, proxyOption: true, bypass: true},
		{name: "outer CLI cafile preserved", outcome: "ALLOW", depth: 2, caOption: "cafile"},
		{name: "outer CLI inline CA through three levels", outcome: "ALLOW", depth: 3, caOption: "ca"},
		{name: "outer CLI settings override environment", outcome: "ALLOW", depth: 2, upstream: true, proxyOption: true, caOption: "cafile", conflictingEnv: true},
		{name: "untrusted API remains rejected", outcome: "ALLOW", depth: 2, untrusted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry := startNpmRegistry(t)
			dir := newNpmTestProject(t, registry, "")
			npmrc := "registry=" + registry.URL + "/\n"
			args := []string{"install"}
			switch test.caOption {
			case "cafile":
				args = append(args, "--cafile="+registry.CAPath)
			case "ca":
				args = append(args, "--ca="+registry.CAPEM)
			default:
				npmrc += "cafile=" + registry.CAPath + "\n"
			}
			if test.bypass {
				args = append(args, "--noproxy=unrelated.test", "--noproxy=localhost")
			}
			if test.conflictingEnv {
				_, unrelatedCA, _ := proxyTLSIdentity(t)
				t.Setenv("npm_config_cafile", writeProxyTLSFile(t, unrelatedCA))
				t.Setenv("npm_config_https_proxy", "http://127.0.0.1:1")
			}
			writeNpmProject(t, dir, `{"name":"outer","version":"1.0.0","scripts":{"preinstall":"npm run nested","nested":"node check-proxy.js && npm install --prefix child"}}`, npmrc)
			if err := os.WriteFile(filepath.Join(dir, "check-proxy.js"), []byte(checkProxy), 0600); err != nil {
				t.Fatal(err)
			}
			if test.depth == 3 {
				writeNpmProject(t, filepath.Join(dir, "child"), `{"name":"middle","version":"1.0.0","scripts":{"preinstall":"npm install --prefix grandchild"}}`, npmrc)
			}
			leaf := filepath.Join(dir, "child")
			if test.depth == 3 {
				leaf = filepath.Join(leaf, "grandchild")
			}
			writeNpmProject(t, leaf, `{"name":"leaf","version":"1.0.0","dependencies":{"lab-pkg":"1.0.0"}}`, npmrc)
			var evaluations, reports atomic.Int32
			api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v2/static-analysis-sca/scfw/policy/evaluate":
					evaluations.Add(1)
					_, _ = fmt.Fprintf(w, `{"data":{"attributes":{"outcome":%q,"results":[]}}}`, test.outcome)
				case "/api/v2/static-analysis-sca/scfw/report":
					reports.Add(1)
					var body struct {
						Data struct {
							Attributes struct{ Outcome, Command string }
						}
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body.Data.Attributes.Outcome != test.outcome || !strings.Contains(body.Data.Attributes.Command, "install") {
						t.Errorf("unexpected nested report: %+v", body)
					}
					_, _ = w.Write([]byte(`{}`))
				default:
					http.NotFound(w, r)
				}
			}))
			certificate, ca, _ := proxyTLSIdentity(t, "api.nested.test")
			api.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			api.StartTLS()
			defer api.Close()
			if test.untrusted {
				_, ca, _ = proxyTLSIdentity(t)
			}
			var upstreamHits, apiTunnels atomic.Int32
			if test.upstream {
				upstream := proxyTestUpstream(t, upstreamProxyOptions{
					credentials: "user:password", hits: &upstreamHits,
					resolveAddress: func(address string) string {
						if address == "api.nested.test:443" {
							apiTunnels.Add(1)
							return api.Listener.Addr().String()
						}
						return address
					},
				})
				upstreamURL := strings.Replace(upstream.URL, "http://", "http://user:password@", 1)
				if test.proxyOption {
					args = append(args, "--https-proxy="+upstreamURL)
				} else {
					t.Setenv("HTTPS_PROXY", upstreamURL)
				}
			}
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(wrapper), 0700); err != nil {
				t.Fatal(err)
			}
			temp, err := os.MkdirTemp("", "scfw-nested-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(temp) })
			for key, value := range map[string]string{
				"PATH":             bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"SCFW_NESTED_TEST": "1", "SCFW_NESTED_TEST_BINARY": os.Args[0], "SCFW_NESTED_REAL_NPM": realNpm,
				"SCFW_NESTED_API_ADDR": api.Listener.Addr().String(), "SCFW_NESTED_API_CA": writeProxyTLSFile(t, ca),
				"DD_API_KEY": "test-api-key", "DD_APP_KEY": "test-app-key", "DD_SITE": "nested.test",
				"SCFW_MODE": "datadog", "SCFW_PROXY_ENABLED": "1", "SCFW_HOME": t.TempDir(),
				"SCFW_VERBOSE": "1", "TMPDIR": temp,
			} {
				t.Setenv(key, value)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, filepath.Join(bin, "npm"), args...)
			output, err := command.CombinedOutput()
			if (err != nil) != (test.outcome == "BLOCK") {
				t.Fatalf("npm: %v\n%s", err, output)
			}
			wantRequests := int32(1)
			if test.untrusted {
				wantRequests = 0
			}
			if evaluations.Load() != wantRequests || reports.Load() != wantRequests {
				t.Fatalf("evaluations=%d reports=%d; expected one independent evaluation and report\n%s", evaluations.Load(), reports.Load(), output)
			}
			if strings.Contains(string(output), "certificate signed by unknown authority") != test.untrusted {
				t.Fatalf("unexpected TLS verification result:\n%s", output)
			}
			if test.upstream && !test.bypass && upstreamHits.Load() == 0 {
				t.Fatalf("nested registry requests bypassed the original corporate proxy:\n%s", output)
			}
			if test.bypass && upstreamHits.Load() != 0 {
				t.Fatal("nested registry requests ignored the outer CLI bypass list")
			}
			if test.proxyOption && apiTunnels.Load() != 0 {
				t.Fatal("npm's CLI proxy setting changed Datadog API routing")
			}
			if test.upstream && !test.proxyOption && apiTunnels.Load() == 0 {
				t.Fatalf("Datadog API bypassed original corporate proxy:\n%s", output)
			}
			if test.outcome == "BLOCK" && registry.TarballHits.Load() != 0 {
				t.Fatal("blocked package was downloaded")
			}
			if test.outcome == "ALLOW" && registry.TarballHits.Load() != 1 {
				t.Fatal("allowed package was not downloaded exactly once")
			}
			leftovers, err := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "scfw-*"))
			if err != nil || len(leftovers) != 0 {
				t.Fatalf("invocation state not cleaned: %v / %v", leftovers, err)
			}
		})
	}
}
