// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package cli

import (
	"context"
	"os"
	"path/filepath"
	"syscall"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/proxy"
)

func restoreNestedInvocation(ctx context.Context, args []string) error {
	environment, err := proxy.RestoreEnvironment(os.Environ())
	if err != nil || environment == nil {
		return err
	}
	// Script-only commands retain the parent's inspection environment. Their
	// eventual install commands enter here again and get independent proxies.
	// Stripping the proxy for `npm run` would also strip inspection from HTTP
	// clients launched directly by the script.
	if factory, ok := findPackageManagerFactory(filepath.Base(args[0])); ok {
		manager, err := factory.New(ctx, args[0], executable)
		if err != nil {
			return err
		}
		if selector, ok := manager.(pm.ProxyCommandSelector); ok && !selector.ProxyCommandSupported(args[1:]) {
			return nil
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, environment)
}
