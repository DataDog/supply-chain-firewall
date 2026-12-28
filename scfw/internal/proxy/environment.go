// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
)

const invocationEnvironmentVar = "SCFW_INVOCATION_ENV"

type environmentValue struct {
	Value string `json:"value,omitempty"`
	Set   bool   `json:"set"`
}

type environmentChange struct {
	Before environmentValue `json:"before"`
	After  environmentValue `json:"after"`
}

// Values can contain proxy credentials. Keep this delta beside the CA in the
// private invocation directory; never log it or put it in command arguments.
type invocationEnvironment struct {
	Version int                          `json:"version"`
	Changes map[string]environmentChange `json:"changes"`
}

func environmentValues(environ []string) map[string]string {
	values := make(map[string]string, len(environ))
	for _, entry := range environ {
		key, value, _ := strings.Cut(entry, "=")
		values[key] = value
	}
	return values
}

func lookupEnvironment(values map[string]string, key string) environmentValue {
	value, set := values[key]
	return environmentValue{Value: value, Set: set}
}

func environmentList(values map[string]string) []string {
	return applyEnvironmentOverrides(nil, values)
}

func childEnvironment(environ []string, spec CommandSpec, config ClientConfig) ([]string, error) {
	before := environmentValues(environ)
	after := maps.Clone(before)
	for _, key := range spec.EnvRemovals {
		delete(after, key)
	}
	maps.Copy(after, spec.EnvOverrides)
	path := filepath.Join(filepath.Dir(config.CACertificatePath), "environment.json")
	after[invocationEnvironmentVar] = path
	// The adapter may know settings the command would export from its flags
	// or configuration files, even though they were absent from environ.
	maps.Copy(before, spec.EnvRestoreOverrides)
	record := invocationEnvironment{Version: 1, Changes: map[string]environmentChange{}}
	for key := range before {
		if old, newValue := lookupEnvironment(before, key), lookupEnvironment(after, key); old != newValue {
			record.Changes[key] = environmentChange{Before: old, After: newValue}
		}
	}
	for key := range after {
		if _, present := before[key]; !present {
			record.Changes[key] = environmentChange{After: lookupEnvironment(after, key)}
		}
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, errors.New("could not encode invocation environment")
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, errors.New("could not save invocation environment")
	}
	return environmentList(after), nil
}

// RestoreEnvironment removes inherited SCFW overrides before a nested CLI
// configures its own clients. A script's changes remain: only values that still
// equal SCFW's injected values are restored. Nil means there was no context.
// The process environment is untouched; the CLI starts a fresh process with
// the result so Go's cached HTTP proxy and CA discovery cannot retain state.
func RestoreEnvironment(environ []string) ([]string, error) {
	values := environmentValues(environ)
	if values[invocationEnvironmentVar] == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	for values[invocationEnvironmentVar] != "" {
		path := values[invocationEnvironmentVar]
		if seen[path] || len(seen) >= 32 {
			return nil, errors.New("invalid nested invocation environment chain")
		}
		seen[path] = true
		record, err := readInvocationEnvironment(path)
		if err != nil {
			return nil, err
		}
		change, ok := record.Changes[invocationEnvironmentVar]
		if !ok || change.After != lookupEnvironment(values, invocationEnvironmentVar) {
			return nil, errors.New("invalid invocation environment reference")
		}
		for key, change := range record.Changes {
			if lookupEnvironment(values, key) != change.After {
				continue
			}
			if change.Before.Set {
				values[key] = change.Before.Value
			} else {
				delete(values, key)
			}
		}
	}
	return environmentList(values), nil
}

func readInvocationEnvironment(path string) (invocationEnvironment, error) {
	var record invocationEnvironment
	file, err := os.Open(path)
	if err != nil {
		return record, errors.New("could not read parent SCFW invocation environment")
	}
	defer file.Close() //nolint:errcheck
	if err := json.NewDecoder(io.LimitReader(file, 8<<20)).Decode(&record); err != nil {
		return record, errors.New("could not decode parent SCFW invocation environment")
	}
	if record.Version != 1 {
		return record, errors.New("unsupported parent SCFW invocation environment version")
	}
	return record, nil
}
