//go:build linux

package server

import (
	"log"
	"os"
	"sync"
	"syscall"
	"time"
)

var subreaperOnce sync.Once

// enableLocalKillSubreaper marks the panel process as a Linux child subreaper
// (PR_SET_CHILD_SUBREAPER) so orphaned descendants created via setsid, nohup, or
// double-fork are reparented to this process instead of PID 1 and remain visible
// for deterministic termination on Pause/Stop.
func enableLocalKillSubreaper() {
	subreaperOnce.Do(func() {
		const prSetChildSubreaper = 36
		_, _, _ = syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
		go reapAdoptedZombiesLoop()
	})
}

// Adopted orphaned descendants (reparented to this process by the subreaper
// setting above) are never Wait()ed by anyone: their original parent is gone.
// Left alone they accumulate as zombies for the life of the process (observed:
// 101 chrome-headless zombies in a single 6h session, growing with agent
// activity). reapDirectChildren stays a no-op because os/exec owns Wait4 on
// direct children, so this sweep only reaps a zombie whose parent is this
// process AND that has stayed a zombie across the whole grace period: a
// direct child is waited by its owner within milliseconds of exiting, so
// anything still unclaimed after the grace period is an adopted orphan (or a
// Start() whose owner leaked the Wait, which would otherwise error anyway).
const (
	adoptedZombieSweepInterval = 15 * time.Second
	adoptedZombieMinAge        = 30 * time.Second
)

func reapAdoptedZombiesLoop() {
	seen := map[int]time.Time{}
	t := time.NewTicker(adoptedZombieSweepInterval)
	defer t.Stop()
	for now := range t.C {
		if n := reapAdoptedZombiesOnce(seen, now, adoptedZombieMinAge); n > 0 {
			log.Printf("[killswitch] reaped %d adopted zombie process(es)", n)
		}
	}
}

// reapAdoptedZombiesOnce reaps this process's zombie children first observed
// at least minAge ago. seen tracks first observation across sweeps; entries
// for processes that vanish (waited by their owner) or stop being zombies are
// dropped. Returns the number reaped.
func reapAdoptedZombiesOnce(seen map[int]time.Time, now time.Time, minAge time.Duration) int {
	self := os.Getpid()
	alive := make(map[int]bool, len(seen))
	reaped := 0
	for _, p := range readProcTable() {
		if p.ppid != self || !p.isZombie() || p.pid <= 1 {
			continue
		}
		alive[p.pid] = true
		first, ok := seen[p.pid]
		if !ok {
			seen[p.pid] = now
			first = now
		}
		if now.Sub(first) < minAge {
			continue
		}
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(p.pid, &ws, syscall.WNOHANG, nil)
		if err == nil && pid == p.pid {
			reaped++
			delete(seen, p.pid)
			delete(alive, p.pid)
		}
	}
	for pid := range seen {
		if !alive[pid] {
			delete(seen, pid)
		}
	}
	return reaped
}
