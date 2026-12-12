package main

import (
	"os/exec"
	"strings"
)

func lookPath(name string) (string, error) { return exec.LookPath(name) }

func runWithInput(path string, args []string, input string) error {
	cmd := exec.Command(path, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, _ = stdin.Write([]byte(input))
	_ = stdin.Close()
	return cmd.Wait()
}

var _ = strings.TrimSpace
