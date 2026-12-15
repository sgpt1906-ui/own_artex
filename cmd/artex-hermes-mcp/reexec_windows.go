//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Windows has no execve equivalent. The parent stops handling protocol input
// while an identically configured child owns the stdio streams, then exits with
// the child's status.
func reexecWithCleanEnvironment(apiURL, token string) error {
	if cleanEnvironmentPresent(apiURL, token) {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for clean re-exec: %w", err)
	}
	cmd := exec.Command(executable, os.Args[1:]...)
	cmd.Env = []string{
		"PATH=C:\\Windows\\System32",
		"LANG=C.UTF-8",
		"ARTEX_HERMES_API_URL=" + apiURL,
		"ARTEX_HERMES_API_TOKEN=" + token,
		cleanEnvMarker + "=1",
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start clean adapter process: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		return fmt.Errorf("wait for clean adapter process: %w", err)
	}
	os.Exit(0)
	return nil
}
