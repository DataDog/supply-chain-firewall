// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRestoreEnvironmentPreservesUserConfigurationAndScriptChanges(t *testing.T) {
	original := []string{
		"HTTPS_PROXY=http://user:password@corporate:3128", "NO_PROXY=internal.example",
		"NODE_EXTRA_CA_CERTS=/user/ca.pem", "npm_config_cafile=/registry/ca.pem",
		"EMPTY=", "REMOVED=restore-me", "CHANGED=original", "UNSET_BY_SCRIPT=original",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=user-header",
	}
	spec := CommandSpec{
		EnvOverrides: map[string]string{
			"HTTPS_PROXY": "http://127.0.0.1:12345", "NO_PROXY": "", "NODE_EXTRA_CA_CERTS": "/scfw/ca.pem",
			"npm_config_cafile": "/scfw/ca.pem", "EMPTY": "injected", "ABSENT": "injected",
			"CHANGED": "injected", "UNSET_BY_SCRIPT": "injected",
			"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "http.proxy", "GIT_CONFIG_VALUE_0": "scfw",
			"GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/scfw/hooks",
		},
		EnvRemovals: []string{"REMOVED"},
	}
	config := ClientConfig{CACertificatePath: filepath.Join(t.TempDir(), "ca.pem")}
	child, err := childEnvironment(original, spec, config)
	if err != nil {
		t.Fatal(err)
	}
	values := environmentValues(child)
	path := values[invocationEnvironmentVar]
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("context permissions: %v / %v", info, err)
	}
	values["CHANGED"] = "script-value"
	delete(values, "UNSET_BY_SCRIPT")
	values["SCRIPT_ADDITION"] = "keep-me"
	restored, err := RestoreEnvironment(environmentList(values))
	if err != nil {
		t.Fatal(err)
	}
	want := environmentValues(original)
	want["CHANGED"] = "script-value"
	delete(want, "UNSET_BY_SCRIPT")
	want["SCRIPT_ADDITION"] = "keep-me"
	if got := environmentValues(restored); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v; want %v", got, want)
	}
}

func TestRestoreEnvironmentUnwindsMultipleInvocations(t *testing.T) {
	original := []string{"HTTPS_PROXY=http://corporate", "USER_CA=/user/ca.pem"}
	child := original
	for _, value := range []string{"http://parent", "http://child", "http://grandchild"} {
		var err error
		child, err = childEnvironment(child, CommandSpec{EnvOverrides: map[string]string{"HTTPS_PROXY": value}}, ClientConfig{CACertificatePath: filepath.Join(t.TempDir(), "ca.pem")})
		if err != nil {
			t.Fatal(err)
		}
	}
	restored, err := RestoreEnvironment(child)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(environmentValues(restored), environmentValues(original)) {
		t.Fatal("did not restore original upstream")
	}
	if again, err := RestoreEnvironment(restored); err != nil || again != nil {
		t.Fatalf("restoration was not idempotent: %v", err)
	}
}

func TestRestoreEnvironmentRejectsInvalidOrStaleContext(t *testing.T) {
	for _, test := range []struct {
		name, content string
		missing       bool
	}{
		{name: "stale", missing: true},
		{name: "malformed", content: "invalid secret content"},
		{name: "version", content: `{"version":2}`},
		{name: "missing reference", content: `{"version":1,"changes":{}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "credential-secret")
			if !test.missing {
				if err := os.WriteFile(path, []byte(test.content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := RestoreEnvironment([]string{invocationEnvironmentVar + "=" + path})
			if err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("expected error without input details: %v", err)
			}
		})
	}
	t.Run("cycle", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "context")
		value := environmentValue{Set: true, Value: path}
		data, err := json.Marshal(invocationEnvironment{Version: 1, Changes: map[string]environmentChange{invocationEnvironmentVar: {Before: value, After: value}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := RestoreEnvironment([]string{invocationEnvironmentVar + "=" + path}); err == nil {
			t.Fatal("accepted cycle")
		}
	})
}

func TestRestoreEnvironmentUsesCommandBaseline(t *testing.T) {
	for _, original := range [][]string{nil, {"SETTING=environment"}, {"SETTING=injected"}, {"SETTING="}} {
		config := ClientConfig{CACertificatePath: filepath.Join(t.TempDir(), "ca.pem")}
		spec := CommandSpec{
			EnvOverrides:        map[string]string{"SETTING": "injected"},
			EnvRestoreOverrides: map[string]string{"SETTING": "command-option"},
		}
		child, err := childEnvironment(original, spec, config)
		if err != nil {
			t.Fatal(err)
		}
		values := environmentValues(child)
		if values["SETTING"] != "injected" {
			t.Fatal("restoration baseline changed the proxied command environment")
		}
		restored, err := RestoreEnvironment(child)
		if err != nil {
			t.Fatal(err)
		}
		if got := environmentValues(restored); !reflect.DeepEqual(got, spec.EnvRestoreOverrides) {
			t.Fatalf("restored %v, want command baseline", got)
		}
		values["SETTING"] = "script-change"
		restored, err = RestoreEnvironment(environmentList(values))
		if err != nil {
			t.Fatal(err)
		}
		if environmentValues(restored)["SETTING"] != "script-change" {
			t.Fatal("command baseline overwrote a lifecycle script's change")
		}
	}
}
