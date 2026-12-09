package main

import (
	"errors"
	"fmt"
	"os/exec"
	"testing"

	"mvdan.cc/sh/v3/interp"
)

func TestGuestShellStatusKeepsTheCommandStatus(t *testing.T) {
	if got := guestShellStatus(nil); got != 0 {
		t.Fatalf("nil = %d", got)
	}
	if got := guestShellStatus(interp.ExitStatus(3)); got != 3 {
		t.Fatalf("exit 3 = %d", got)
	}
	if got := guestShellStatus(fmt.Errorf("shell: %w", errors.New("broken"))); got != 1 {
		t.Fatalf("failure = %d", got)
	}
}

func TestChildStatusPassesTheGuestStatusOn(t *testing.T) {
	var ge guestExit
	err := childStatus(exec.Command("sh", "-c", "exit 4").Run())
	if !errors.As(err, &ge) || int(ge) != 4 {
		t.Fatalf("exit 4 = %v", err)
	}
	err = childStatus(exec.Command("sh", "-c", "kill -TERM $$").Run())
	if !errors.As(err, &ge) || int(ge) != 143 {
		t.Fatalf("SIGTERM = %v", err)
	}
	if err := childStatus(exec.Command("true").Run()); err != nil {
		t.Fatalf("success = %v", err)
	}
}
