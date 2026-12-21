// Seam 1 tests for tickets 08 (field-level grants) and 09 (drift: a granted
// item renamed, or deleted and recreated).
package main_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureGrant(p map[string]any) map[string]any {
	return p["groups"].(map[string]any)["ag-alpha"].(map[string]any)["grants"].([]any)[0].(map[string]any)
}

func addUsername(t *testing.T, g *gate) {
	writeFile(t, filepath.Join(g.fakeOpDir, "read", vaultUUID, itemUUID, "username"), "pg-user")
}

func TestAFieldGrantAllowsOnlyThatField(t *testing.T) {
	p := fixturePolicy(t)
	fixtureGrant(p)["field"] = "password"
	g := startGate(t, p)
	addUsername(t, g)
	for _, ref := range []string{pgRef, "op://" + vaultUUID + "/" + itemUUID + "/password"} {
		if c, b := get(t, readURL(g, ref), alphaBearer); c != 200 || b != secretValue {
			t.Errorf("%s: %d %q", ref, c, b)
		}
	}
	for _, ref := range []string{"op://team-vault/postgres/username", "op://" + vaultUUID + "/" + itemUUID + "/username"} {
		if c, b := get(t, readURL(g, ref), alphaBearer); c != 403 || b != "not granted: "+ref+"\n" {
			t.Errorf("%s: %d %q", ref, c, b)
		}
	}
}

func TestAnItemGrantAllowsEveryField(t *testing.T) {
	g := startGate(t, fixturePolicy(t)) // the fixture grant is an item grant
	addUsername(t, g)
	if c, b := get(t, readURL(g, "op://team-vault/postgres/no-such-field"), alphaBearer); c != 403 || b != "not granted: op://team-vault/postgres/no-such-field\n" {
		t.Errorf("missing field: %d %q", c, b)
	}
	for ref, want := range map[string]string{
		pgRef:                               secretValue,
		"op://team-vault/postgres/username": "pg-user",
		"op://" + vaultUUID + "/" + itemUUID + "/username": "pg-user",
	} {
		if c, b := get(t, readURL(g, ref), alphaBearer); c != 200 || b != want {
			t.Errorf("%s: %d %q", ref, c, b)
		}
	}
}

func eventAudit(g *gate, reason string) []map[string]any {
	var out []map[string]any
	for _, a := range g.auditLines() {
		if a["result"] == "event" && a["reason"] == reason {
			out = append(out, a)
		}
	}
	return out
}

func stateIs(t *testing.T, g *gate, id, state string) func() bool {
	return func() bool { s := grantStatus(t, g, id); return s != nil && s["state"] == state }
}

const recheck = "OP_GATEWAY_RECHECK_INTERVAL=200ms"

// Renaming a granted item keeps it readable under the name it was granted as,
// reports name_changed with the new names, and audits one event.
func TestARenamedItemStaysReadableAndIsReportedOnce(t *testing.T) {
	g := startGate(t, fixturePolicy(t), recheck)
	eventually(t, 5*time.Second, "active", stateIs(t, g, "gr-alpha-db", "active"))
	renamed := `{"id":"` + itemUUID + `","title":"postgres-main","vault":{"id":"` + vaultUUID + `","name":"team-vault"}}`
	writeFile(t, filepath.Join(g.fakeOpDir, "item", vaultUUID, itemUUID+".json"), renamed)
	os.Remove(filepath.Join(g.fakeOpDir, "item", "team-vault", "postgres.json"))
	eventually(t, 5*time.Second, "name_changed", stateIs(t, g, "gr-alpha-db", "name_changed"))
	if s := grantStatus(t, g, "gr-alpha-db"); s["item_title"] != "postgres-main" || s["item_uuid"] != itemUUID {
		t.Fatalf("status: %v", s)
	}
	if c, b := get(t, readURL(g, pgRef), alphaBearer); c != 200 || b != secretValue {
		t.Fatalf("read after rename: %d %q", c, b)
	}
	if a := lastAudit(t, g); a["result"] != "allowed" || a["reason"] != "name_changed" {
		t.Fatalf("read audit: %v", a)
	}
	time.Sleep(600 * time.Millisecond) // several more rechecks
	ev := eventAudit(g, "name_changed")
	if len(ev) != 1 || ev[0]["group"] != "ag-alpha" || ev[0]["item_uuid"] != itemUUID || ev[0]["ref"] != "op://team-vault/postgres" {
		t.Fatalf("name_changed events: %v", ev)
	}
}

// Deleting a granted item and creating one with the same name gives a new
// UUID: the grant is not silently moved to it; reads say re-grant needed.
func TestADeletedAndRecreatedItemNeedsARegrant(t *testing.T) {
	g := startGate(t, fixturePolicy(t), recheck)
	eventually(t, 5*time.Second, "active", stateIs(t, g, "gr-alpha-db", "active"))
	os.RemoveAll(filepath.Join(g.fakeOpDir, "read", vaultUUID, itemUUID))
	os.Remove(filepath.Join(g.fakeOpDir, "item", vaultUUID, itemUUID+".json"))
	newItem := "iiiiiiiiiiiiiiiiiiiiiiiii9"
	recreated := `{"id":"` + newItem + `","title":"postgres","vault":{"id":"` + vaultUUID + `","name":"team-vault"}}`
	for _, f := range []string{"team-vault/postgres.json", vaultUUID + "/postgres.json", vaultUUID + "/" + newItem + ".json"} {
		writeFile(t, filepath.Join(g.fakeOpDir, "item", f), recreated)
	}
	writeFile(t, filepath.Join(g.fakeOpDir, "read", vaultUUID, newItem, "password"), "new-value")

	for _, ref := range []string{pgRef, "op://" + vaultUUID + "/" + itemUUID + "/password"} {
		c, b := get(t, readURL(g, ref), alphaBearer)
		if c != 403 || b != "re-grant needed: "+ref+"\n" {
			t.Errorf("%s: %d %q", ref, c, b)
		}
	}
	if a := lastAudit(t, g); a["result"] != "denied" || a["reason"] != "needs_regrant" {
		t.Fatalf("audit: %v", a)
	}
	eventually(t, 5*time.Second, "needs_regrant", stateIs(t, g, "gr-alpha-db", "needs_regrant"))
	if s := grantStatus(t, g, "gr-alpha-db"); s["item_uuid"] != itemUUID {
		t.Fatalf("grant moved to the new item: %v", s)
	}
	time.Sleep(600 * time.Millisecond)
	if ev := eventAudit(g, "needs_regrant"); len(ev) != 1 {
		t.Fatalf("needs_regrant events: %v", ev)
	}
	if strings.Contains(g.stdout(), "new-value") {
		t.Fatal("value leaked")
	}
}

// A pinned grant is pending until op-gateway has seen its item once.
func TestAPinnedGrantIsPendingUntilVerified(t *testing.T) {
	slow := t.TempDir()
	fakeOp, _ := filepath.Abs("testdata/fakeop/op")
	writeFile(t, filepath.Join(slow, "op"), "#!/usr/bin/env bash\n[ \"$1\" = item ] && sleep 2\nexec "+fakeOp+" \"$@\"\n")
	os.Chmod(filepath.Join(slow, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(slow, "op"))
	if s := grantStatus(t, g, "gr-alpha-db"); s == nil || s["state"] != "pending" {
		t.Fatalf("status: %v", s)
	}
	eventually(t, 5*time.Second, "active", stateIs(t, g, "gr-alpha-db", "active"))
}

// The shim passes op-gateway's "re-grant needed" through instead of reporting
// every 403 as "not granted", so the agent knows a re-grant will fix it.
func TestShimReportsRegrantNeeded(t *testing.T) {
	g := startGate(t, fixturePolicy(t), recheck)
	eventually(t, 5*time.Second, "active", stateIs(t, g, "gr-alpha-db", "active"))
	os.RemoveAll(filepath.Join(g.fakeOpDir, "read", vaultUUID, itemUUID))
	os.Remove(filepath.Join(g.fakeOpDir, "item", vaultUUID, itemUUID+".json"))
	newItem := "iiiiiiiiiiiiiiiiiiiiiiiii9"
	recreated := `{"id":"` + newItem + `","title":"postgres","vault":{"id":"` + vaultUUID + `","name":"team-vault"}}`
	for _, f := range []string{"team-vault/postgres.json", vaultUUID + "/postgres.json", vaultUUID + "/" + newItem + ".json"} {
		writeFile(t, filepath.Join(g.fakeOpDir, "item", f), recreated)
	}
	gw, ca := fakeGateway(t, g, alphaBearer)
	out, errOut, code := runShim(t, gw, ca, "read", pgRef)
	if code == 0 || out != "" || strings.TrimSpace(errOut) != "re-grant needed: "+pgRef {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
}
