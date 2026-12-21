// Seam 1 tests for ticket 07: op-gateway on its own is safe against misuse.
package main_test

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// raw sends bytes over a fresh TLS connection and returns the response, so
// tests control the exact request line and headers (no client-side cleaning).
func raw(t *testing.T, g *gate, request string) *http.Response {
	t.Helper()
	conn, err := tls.Dial("tcp", strings.TrimPrefix(g.url, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return res
}

func body(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return string(b)
}

func opCalls(g *gate) string {
	b, _ := os.ReadFile(filepath.Join(g.fakeOpDir, "calls.log"))
	return string(b)
}

const alphaAuth = "Authorization: Bearer " + alphaBearer + "\r\n"

// dumpDenial is the full response a denial produces, minus the Date header.
func dumpDenial(t *testing.T, g *gate, ref string) string {
	t.Helper()
	res := raw(t, g, "GET /v1/read?ref="+strings.ReplaceAll(ref, "/", "%2F")+" HTTP/1.1\r\nHost: op-gateway\r\n"+alphaAuth+"Connection: close\r\n\r\n")
	var b strings.Builder
	res.Header.Del("Date")
	b.WriteString(res.Status + "\n")
	res.Header.Write(&b)
	b.WriteString("\n" + body(res))
	return b.String()
}

func TestADeniedRefThatExistsAndOneThatDoesNotAreByteIdentical(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	ref := "op://other-vault/redis/password"
	exists := dumpDenial(t, g, ref)
	os.RemoveAll(filepath.Join(g.fakeOpDir, "item", "other-vault"))
	os.RemoveAll(filepath.Join(g.fakeOpDir, "read", "vvvvvvvvvvvvvvvvvvvvvvvvv2"))
	gone := dumpDenial(t, g, ref)
	if exists != gone {
		t.Fatalf("responses differ:\n--- exists\n%s\n--- gone\n%s", exists, gone)
	}
	if !strings.HasPrefix(exists, "403 ") {
		t.Fatalf("not a 403:\n%s", exists)
	}
}

func TestOnlyTheReadOnlyAPIIsServed(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	eventually(t, 5*time.Second, "pinned grant verified", func() bool { return grantStatus(t, g, "gr-alpha-db")["state"] == "active" })
	os.Remove(filepath.Join(g.fakeOpDir, "calls.log"))
	q := "?ref=op%3A%2F%2Fteam-vault%2Fpostgres%2Fpassword"
	for _, line := range []string{
		"GET /v1/read/../read" + q,
		"GET /v1/allowed/../read" + q,
		"GET /v1/%72ead" + q,
		"GET /v1%2Fread" + q,
		"GET //v1/read" + q,
		"GET /v1//read" + q,
		"GET /v1/read/" + q,
		"GET /v1/read;x" + q,
		"GET /v1/vaults",
		"GET /v1/vaults/vvvvvvvvvvvvvvvvvvvvvvvvv1/items",
		"GET https://op-connect:8443/v1/vaults",
		"PUT /v1/read" + q,
		"DELETE /v1/read" + q,
		"PATCH /v1/read" + q,
		"OPTIONS /v1/read" + q,
		"CONNECT op-connect:8443",
		"TRACE /v1/read" + q,
	} {
		res := raw(t, g, line+" HTTP/1.1\r\nHost: op-gateway\r\n"+alphaAuth+"Connection: close\r\n\r\n")
		if b := body(res); res.StatusCode != 403 && res.StatusCode != 400 || strings.Contains(b, "s3cr3t") {
			t.Errorf("%s: got %d %q", line, res.StatusCode, b)
		}
	}
	for name, extra := range map[string]string{
		"upgrade":  "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
		"h2c":      "Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n",
		"body":     "Content-Length: 4\r\nConnection: close\r\n\r\nabcd",
		"chunked":  "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n0\r\n",
		"two refs": "Connection: close\r\n",
		"head":     "Connection: close\r\n",
	} {
		line, path := "GET", "/v1/read"+q
		switch name {
		case "two refs":
			path += "&ref=op%3A%2F%2Fother-vault%2Fredis%2Fpassword"
		case "head":
			line = "HEAD"
		}
		req := line + " " + path + " HTTP/1.1\r\nHost: op-gateway\r\n" + alphaAuth + extra
		if !strings.Contains(extra, "\r\n\r\n") {
			req += "\r\n"
		}
		res := raw(t, g, req)
		if b := body(res); res.StatusCode != 403 || strings.Contains(b, "s3cr3t") {
			t.Errorf("%s: got %d %q", name, res.StatusCode, b)
		}
		if res.Header.Get("Upgrade") != "" {
			t.Errorf("%s: response upgrades", name)
		}
	}
	if calls := opCalls(g); calls != "" {
		t.Fatalf("op ran for a request outside the API:\n%s", calls)
	}
}

func TestMalformedBearersAreRejected(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	path := "/v1/read?ref=op%3A%2F%2Fteam-vault%2Fpostgres%2Fpassword"
	for name, auth := range map[string]string{
		"basic":             "Authorization: Basic " + alphaBearer + "\r\n",
		"lowercase scheme":  "Authorization: bearer " + alphaBearer + "\r\n",
		"no token":          "Authorization: Bearer\r\n",
		"empty token":       "Authorization: Bearer \r\n",
		"extra space":       "Authorization: Bearer  " + alphaBearer + "\r\n",
		"trailing junk":     "Authorization: Bearer " + alphaBearer + " x\r\n",
		"two headers":       alphaAuth + "Authorization: Bearer someone-else\r\n",
		"same header twice": alphaAuth + alphaAuth,
	} {
		res := raw(t, g, "GET "+path+" HTTP/1.1\r\nHost: op-gateway\r\n"+auth+"Connection: close\r\n\r\n")
		if b := body(res); res.StatusCode != 401 || strings.Contains(b, "s3cr3t") {
			t.Errorf("%s: got %d %q", name, res.StatusCode, b)
		}
	}
}

const (
	betaBearer = "test-bearer-beta"
	redisRef   = "op://other-vault/redis/password"
	pgRef      = "op://team-vault/postgres/password"
)

// twoGroups grants ag-alpha postgres (the fixture) and ag-beta redis.
func twoGroups(t *testing.T) map[string]any {
	p := fixturePolicy(t)
	p["groups"].(map[string]any)["ag-beta"] = map[string]any{
		"bearer_sha256": sha(betaBearer),
		"grants": []any{map[string]any{
			"id": "gr-beta-redis", "ref": "op://other-vault/redis",
			"vault_uuid": "vvvvvvvvvvvvvvvvvvvvvvvvv2", "item_uuid": "iiiiiiiiiiiiiiiiiiiiiiiii2", "field": nil,
		}},
	}
	return p
}

func TestOneGroupCannotReadAnothersGrants(t *testing.T) {
	g := startGate(t, twoGroups(t))
	if c, b := get(t, readURL(g, redisRef), betaBearer); c != 200 || b != "other-value" {
		t.Fatalf("beta reads its own grant: %d %q", c, b)
	}
	for _, c := range []struct{ bearer, ref string }{
		{alphaBearer, redisRef},
		{alphaBearer, "op://vvvvvvvvvvvvvvvvvvvvvvvvv2/iiiiiiiiiiiiiiiiiiiiiiiii2/password"},
		{betaBearer, pgRef},
		{betaBearer, "op://" + vaultUUID + "/" + itemUUID + "/password"},
	} {
		if code, b := get(t, readURL(g, c.ref), c.bearer); code != 403 || b != "not granted: "+c.ref+"\n" {
			t.Errorf("%s reading %s: %d %q", c.bearer, c.ref, code, b)
		}
	}
	_, allowed := get(t, g.url+"/v1/allowed", alphaBearer)
	if strings.Contains(allowed, "redis") || strings.Contains(allowed, "ag-beta") {
		t.Fatalf("alpha sees beta's grants: %s", allowed)
	}
}

func TestEachGroupIsRateLimited(t *testing.T) {
	g := startGate(t, twoGroups(t), "OP_GATEWAY_RATE_LIMIT=5")
	for i := 0; i < 5; i++ {
		if c := code(t, g, pgRef); c != 200 {
			t.Fatalf("read %d: got %d", i+1, c)
		}
	}
	req, _ := http.NewRequest("GET", readURL(g, pgRef), nil)
	req.Header.Set("Authorization", "Bearer "+alphaBearer)
	res, err := insecure.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if b := body(res); res.StatusCode != 429 || strings.Contains(b, "s3cr3t") || res.Header.Get("Retry-After") == "" {
		t.Fatalf("6th read: %d %q Retry-After=%q", res.StatusCode, b, res.Header.Get("Retry-After"))
	}
	if a := lastAudit(t, g); a["result"] != "denied" || a["reason"] != "rate_limited" || a["group"] != "ag-alpha" {
		t.Fatalf("audit: %v", a)
	}
	if c, _ := get(t, readURL(g, redisRef), betaBearer); c != 200 {
		t.Fatalf("beta limited by alpha's reads: %d", c)
	}
}

func TestRequestSizeLimits(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	long := "GET /v1/read?ref=op%3A%2F%2F" + strings.Repeat("a", 5000) + " HTTP/1.1\r\nHost: op-gateway\r\n" + alphaAuth + "Connection: close\r\n\r\n"
	if res := raw(t, g, long); res.StatusCode != 414 {
		t.Errorf("long URI: %d", res.StatusCode)
	}
	big := "GET /healthz HTTP/1.1\r\nHost: op-gateway\r\nX-Pad: " + strings.Repeat("a", 64<<10) + "\r\nConnection: close\r\n\r\n"
	if res := raw(t, g, big); res.StatusCode != 431 {
		t.Errorf("big header: %d", res.StatusCode)
	}
}

func TestSlowClientsAreCutOff(t *testing.T) {
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_READ_TIMEOUT=300ms")
	conn, err := tls.Dial("tcp", strings.TrimPrefix(g.url, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /v1/read HTTP/1.1\r\nHost: op-gateway\r\n") // headers never finish
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, err = io.ReadAll(conn)
	if err != nil || time.Since(start) > 3*time.Second {
		t.Fatalf("connection held open %v (err %v)", time.Since(start), err)
	}
}

// op-gateway is not a proxy, so there is nothing to forward hop-by-hop headers
// to; its own responses carry none.
func TestResponsesCarryNoHopByHopHeaders(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	for _, path := range []string{"/v1/read?ref=op%3A%2F%2Fteam-vault%2Fpostgres%2Fpassword", "/v1/read?ref=op%3A%2F%2Fx%2Fy%2Fz", "/v1/allowed", "/nope"} {
		res := raw(t, g, "GET "+path+" HTTP/1.1\r\nHost: op-gateway\r\n"+alphaAuth+"Connection: keep-alive, X-Hop\r\nKeep-Alive: timeout=5\r\nX-Hop: 1\r\nTE: trailers\r\n\r\n")
		body(res)
		for _, h := range []string{"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "X-Hop"} {
			if v := res.Header.Get(h); v != "" {
				t.Errorf("%s: response has %s: %s", path, h, v)
			}
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", path)
		}
	}
}

func TestUnsafePolicyPermissionsOnReloadKeepTheLastGoodPolicy(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	p := alphaGrants(fixturePolicy(t))
	writePolicy(t, g, p) // would revoke the grant…
	os.Chmod(g.policyPath, 0o666)
	eventually(t, 5*time.Second, "unsafe permissions reported", func() bool {
		load := readStatus(t, g)["load"].(map[string]any)
		e, _ := load["error"].(string)
		return load["ok"] == false && strings.Contains(e, "permissions")
	})
	if c := code(t, g, pgRef); c != 200 { // …but is not applied
		t.Fatalf("unsafe policy applied: got %d", c)
	}
}

// startExpectingExit runs op-gateway and returns its exit code and stderr; it
// fails the test if op-gateway starts listening.
func startExpectingExit(t *testing.T, policyPath, statusPath string) (int, string) {
	t.Helper()
	cmd := exec.Command(gateBin)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"FAKE_OP_DIR=" + t.TempDir(),
		"OP_GATEWAY_LISTEN=127.0.0.1:0",
		"OP_GATEWAY_POLICY=" + policyPath,
		"OP_GATEWAY_STATUS=" + statusPath,
		"OP_GATEWAY_OP_BIN=/bin/false",
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatalf("op-gateway kept running: %s", stderr.String())
	}
	if regexp.MustCompile(`listening on`).MatchString(stderr.String()) {
		t.Fatalf("op-gateway listened before exiting: %s", stderr.String())
	}
	return cmd.ProcessState.ExitCode(), stderr.String()
}

func TestRefusesToStartOnAnUnparseablePolicy(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	writeFile(t, policy, "{not json")
	status := filepath.Join(state, "status.json")
	if exit, _ := startExpectingExit(t, policy, status); exit == 0 {
		t.Fatal("exit 0")
	}
	raw, err := os.ReadFile(status)
	if err != nil || !strings.Contains(string(raw), `"ok":false`) && !strings.Contains(string(raw), `"ok": false`) {
		t.Fatalf("status not reported: %v %s", err, raw)
	}
}

func TestRefusesToStartOnUnsafePolicyPermissions(t *testing.T) {
	raw, _ := os.ReadFile("testdata/fixtures/policy.json")
	for name, perms := range map[string][2]os.FileMode{
		"world-writable file": {0o755, 0o666},
		"group-writable file": {0o755, 0o664},
		"world-writable dir":  {0o777, 0o644},
		"group-writable dir":  {0o775, 0o644},
	} {
		dir := filepath.Join(t.TempDir(), "policy")
		os.Mkdir(dir, 0o755)
		policy := filepath.Join(dir, "policy.json")
		writeFile(t, policy, string(raw))
		os.Chmod(policy, perms[1])
		os.Chmod(dir, perms[0])
		exit, stderr := startExpectingExit(t, policy, filepath.Join(t.TempDir(), "status.json"))
		if exit == 0 || !strings.Contains(stderr, "permissions") {
			t.Errorf("%s: exit %d, stderr %q", name, exit, stderr)
		}
	}
}

// A missing policy is not unsafe: NanoClaw writes it on the first attach.
// Until then op-gateway runs and denies everything.
func TestStartsDenyingEverythingWithoutAPolicyFile(t *testing.T) {
	g := startGate(t, nil)
	if c, _ := get(t, readURL(g, pgRef), alphaBearer); c != 401 {
		t.Fatalf("got %d", c)
	}
	if load := readStatus(t, g)["load"].(map[string]any); load["ok"] != false {
		t.Fatalf("status: %v", load)
	}
}

func TestRequestsOutsideTheAPIAreAudited(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	for _, tc := range []struct{ line, auth, group, request string }{
		{"GET /v1/vaults", alphaAuth, "ag-alpha", "GET /v1/vaults"},
		{"GET /v1/read/../allowed?ref=op%3A%2F%2Fx%2Fy%2Fz", alphaAuth, "ag-alpha", "GET /v1/read/../allowed"},
		{"DELETE /v1/read", alphaAuth, "ag-alpha", "DELETE /v1/read"},
		{"GET /v1/items", "", "", "GET /v1/items"},
	} {
		res := raw(t, g, tc.line+" HTTP/1.1\r\nHost: op-gateway\r\n"+tc.auth+"Connection: close\r\n\r\n")
		if res.StatusCode != 403 {
			t.Fatalf("%s: got %d", tc.line, res.StatusCode)
		}
		a := lastAudit(t, g)
		if a["result"] != "denied" || a["reason"] != "forbidden" || a["group"] != tc.group || a["request"] != tc.request {
			t.Fatalf("%s: audit %v", tc.line, a)
		}
		if _, ok := a["ref"]; ok {
			t.Fatalf("%s: forbidden request audited a ref: %v", tc.line, a)
		}
	}
}
