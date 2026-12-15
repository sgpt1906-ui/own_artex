//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// Hermes may keep model-provider credentials in its process environment. MCP
// child processes inherit that environment by default, so replace this adapter
// process with a strict allowlist before it handles any stdio input.
func reexecWithCleanEnvironment(apiURL, token string) error {
	if cleanEnvironmentPresent(apiURL, token) {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for clean re-exec: %w", err)
	}
	args := append([]string{executable}, os.Args[1:]...)
	env := []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"ARTEX_HERMES_API_URL=" + apiURL,
		"ARTEX_HERMES_API_TOKEN=" + token,
		cleanEnvMarker + "=1",
	}
	return syscall.Exec(executable, args, env)
}
