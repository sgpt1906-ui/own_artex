//go:build linux

package server

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// TestReapAdoptedZombiesOnce checks the age guard of the adopted-zombie
// sweep: a fresh zombie is left for its owner, one unclaimed past the grace
// period is reaped. The child here is a direct child started without Wait();
// by /proc it is indistinguishable from an adopted orphan, which is exactly
// the ambiguity the age guard exists for.
func TestReapAdoptedZombiesOnce(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start child: %v", err)
	}
	pid := cmd.Process.Pid
	self := os.Getpid()
	deadline := time.Now().Add(10 * time.Second)
	for {
		found := false
		for _, p := range readProcTable() {
			if p.pid == pid && p.ppid == self && p.isZombie() {
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child %d never became a zombie of %d", pid, self)
		}
		time.Sleep(20 * time.Millisecond)
	}

	seen := map[int]time.Time{}
	now := time.Now()
	if n := reapAdoptedZombiesOnce(seen, now, time.Hour); n != 0 {
		t.Fatalf("young zombie reaped early: n=%d", n)
	}
	if n := reapAdoptedZombiesOnce(seen, now.Add(2*time.Hour), time.Hour); n == 0 {
		t.Fatalf("aged zombie was not reaped")
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err == nil {
		t.Fatalf("reaped child %d still present in /proc", pid)
	}
	// cmd.Wait is deliberately not called: the sweep already reaped the
	// child, which is the documented trade-off for owners that wait longer
	// than the grace period.
}
