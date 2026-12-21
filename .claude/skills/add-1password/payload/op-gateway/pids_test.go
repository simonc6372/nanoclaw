// Ticket 15: an op call that times out must not leave anything it forked
// running, and op's children must never pile up under op-gateway.
package main_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// childPids lists the direct children of pid, from /proc (none without it).
func childPids(pid int) []int {
	entries, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range entries {
		child, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, _ := procField(child, 1); ppid == strconv.Itoa(pid) {
			out = append(out, child)
		}
	}
	return out
}

// procField returns field n (0 = state) after the command name in /proc/<pid>/stat.
func procField(pid, n int) (string, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", false
	}
	s := string(raw)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if n >= len(fields) {
		return "", false
	}
	return fields[n], true
}

// running is true while pid exists and is not a zombie.
func running(pid int) bool {
	state, ok := procField(pid, 0)
	return ok && state != "Z"
}

func needProc(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs /proc")
	}
}

func TestATimedOutOpTakesItsChildrenWithIt(t *testing.T) {
	needProc(t)
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "helper.pid")
	// op forks a helper, as the real CLI can, then hangs past the timeout.
	writeFile(t, filepath.Join(dir, "op"), "#!/usr/bin/env bash\nsleep 30 &\necho $! > "+pidFile+"\nsleep 30\n")
	os.Chmod(filepath.Join(dir, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(dir, "op"), "OP_GATEWAY_OP_TIMEOUT=300ms")
	if code, _ := get(t, readURL(g, "op://"+vaultUUID+"/"+itemUUID+"/password"), alphaBearer); code != 502 {
		t.Fatalf("got %d", code)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	helper, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	for deadline := time.Now().Add(3 * time.Second); running(helper); {
		if time.Now().After(deadline) {
			syscall.Kill(helper, syscall.SIGKILL)
			t.Fatalf("op's helper %d outlived the timed-out call", helper)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRepeatedTimeoutsLeaveNoProcessesBehind(t *testing.T) {
	needProc(t)
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pids")
	// Every call: op itself and the helper it forks both record their pids.
	writeFile(t, filepath.Join(dir, "op"), "#!/usr/bin/env bash\necho $$ >> "+pidFile+"\nsleep 30 &\necho $! >> "+pidFile+"\nsleep 30\n")
	os.Chmod(filepath.Join(dir, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(dir, "op"), "OP_GATEWAY_OP_TIMEOUT=300ms")
	for i := 0; i < 10; i++ {
		if code, _ := get(t, readURL(g, "op://"+vaultUUID+"/"+itemUUID+"/password"), alphaBearer); code != 502 {
			t.Fatalf("read %d: got %d", i, code)
		}
	}
	raw, _ := os.ReadFile(pidFile)
	pids := strings.Fields(string(raw))
	if len(pids) < 10 { // op may be killed before it records its helper
		t.Fatalf("expected at least 10 recorded pids, got %d", len(pids))
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var left []string
		for _, p := range pids {
			if pid, _ := strconv.Atoi(p); running(pid) {
				left = append(left, p)
			}
		}
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, p := range left {
				pid, _ := strconv.Atoi(p)
				syscall.Kill(pid, syscall.SIGKILL)
			}
			t.Fatalf("still running after 10 timed-out reads: %v", left)
		}
	}
}
