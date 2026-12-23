// Black-box tests for op-gateway (seam 1): the real binary runs against a fake
// `op` on PATH and a temp policy directory, and the agent-side shim is tested
// against that running op-gateway through a fake gateway that injects the bearer.
package main_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	alphaBearer = "test-bearer-alpha"
	vaultUUID   = "vvvvvvvvvvvvvvvvvvvvvvvvv1"
	itemUUID    = "iiiiiiiiiiiiiiiiiiiiiiiii1"
	secretValue = "s3cr3t-value\n" // trailing newline is part of the value
)

var gateBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "op-gateway-bin")
	if err != nil {
		panic(err)
	}
	gateBin = filepath.Join(dir, "op-gateway")
	build := exec.Command("go", "build", "-o", gateBin, ".")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		panic("build op-gateway: " + err.Error())
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fixturePolicy loads the shared policy fixture and points ag-alpha at a known bearer.
func fixturePolicy(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/fixtures/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p["groups"].(map[string]any)["ag-alpha"].(map[string]any)["bearer_sha256"] = sha(alphaBearer)
	return p
}

type gate struct {
	url        string
	policyPath string
	stateDir   string
	fakeOpDir  string
	mu         sync.Mutex
	audit      []map[string]any
	rawOut     bytes.Buffer
}

func (g *gate) auditLines() []map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]any(nil), g.audit...)
}

func (g *gate) stdout() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rawOut.String()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// startGate runs op-gateway with the given policy and canned 1Password data.
func startGate(t *testing.T, policy any, extraEnv ...string) *gate {
	t.Helper()
	g := &gate{stateDir: t.TempDir(), fakeOpDir: t.TempDir()}
	g.policyPath = filepath.Join(t.TempDir(), "policy.json")
	if policy != nil { // nil: no policy file yet
		raw, _ := json.Marshal(policy)
		writeFile(t, g.policyPath, string(raw))
	}

	writeFile(t, filepath.Join(g.fakeOpDir, "read", vaultUUID, itemUUID, "password"), secretValue)
	writeFile(t, filepath.Join(g.fakeOpDir, "read", "vvvvvvvvvvvvvvvvvvvvvvvvv2", "iiiiiiiiiiiiiiiiiiiiiiiii2", "password"), "other-value")
	itemJSON := `{"id":"` + itemUUID + `","title":"postgres","vault":{"id":"` + vaultUUID + `","name":"team-vault"},"fields":[{"label":"password","value":"` + strings.TrimSpace(secretValue) + `"}]}`
	writeFile(t, filepath.Join(g.fakeOpDir, "item", "team-vault", "postgres.json"), itemJSON)
	writeFile(t, filepath.Join(g.fakeOpDir, "item", vaultUUID, "postgres.json"), itemJSON)
	writeFile(t, filepath.Join(g.fakeOpDir, "item", vaultUUID, itemUUID+".json"), itemJSON)
	otherJSON := `{"id":"iiiiiiiiiiiiiiiiiiiiiiiii2","title":"redis","vault":{"id":"vvvvvvvvvvvvvvvvvvvvvvvvv2","name":"other-vault"}}`
	writeFile(t, filepath.Join(g.fakeOpDir, "item", "other-vault", "redis.json"), otherJSON)
	writeFile(t, filepath.Join(g.fakeOpDir, "item", "vvvvvvvvvvvvvvvvvvvvvvvvv2", "iiiiiiiiiiiiiiiiiiiiiiiii2.json"), otherJSON)

	fakeOpBin, _ := filepath.Abs("testdata/fakeop")
	cmd := exec.Command(gateBin)
	cmd.Env = append([]string{
		"PATH=" + fakeOpBin + ":" + os.Getenv("PATH"),
		"FAKE_OP_DIR=" + g.fakeOpDir,
		"OP_GATEWAY_LISTEN=127.0.0.1:0",
		"OP_GATEWAY_POLICY=" + g.policyPath,
		"OP_GATEWAY_POLL_INTERVAL=100ms",
		"OP_GATEWAY_STATUS=" + filepath.Join(g.stateDir, "status.json"),
	}, extraEnv...)
	// Own process group, so cleanup stops the gateway and anything left in its
	// group. Each op call has a process group of its own, so cleanup also kills
	// those (a background lookup) before the temp dirs they write to are removed.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pgid := cmd.Process.Pid
		for _, child := range childPids(pgid) {
			syscall.Kill(-child, syscall.SIGKILL)
		}
		syscall.Kill(-pgid, syscall.SIGKILL)
		cmd.Wait()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if syscall.Kill(-pgid, 0) != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			g.mu.Lock()
			g.rawOut.WriteString(line + "\n")
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				g.audit = append(g.audit, m)
			}
			g.mu.Unlock()
		}
	}()
	addr := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if a, ok := strings.CutPrefix(sc.Text(), "op-gateway listening on "); ok {
				addr <- a
			}
		}
	}()
	select {
	case a := <-addr:
		g.url = "https://" + a
	case <-time.After(10 * time.Second):
		t.Fatal("op-gateway did not start")
	}
	return g
}

var insecure = &http.Client{
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	Timeout:   10 * time.Second,
}

func get(t *testing.T, rawURL, bearer string, headers ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", rawURL, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := insecure.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func readURL(g *gate, ref string) string {
	return g.url + "/v1/read?ref=" + url.QueryEscape(ref)
}

// lastAudit returns the newest audit line, once stdout has gone quiet. The
// scanner goroutine picks a line up a moment after the response reaches the
// client, so a test whose earlier requests already wrote lines must not take a
// snapshot the instant its last request returns: on a slow machine it would get
// the line before. Waiting for the count to stop growing costs the quiet window
// and is right whether the expected line is the first or the sixth.
func lastAudit(t *testing.T, g *gate) map[string]any {
	t.Helper()
	const quiet = 150 * time.Millisecond
	deadline := time.Now().Add(3 * time.Second)
	seen, stableSince := -1, time.Now()
	for time.Now().Before(deadline) {
		a := g.auditLines()
		switch {
		case len(a) != seen:
			seen, stableSince = len(a), time.Now()
		case seen > 0 && time.Since(stableSince) >= quiet:
			return a[len(a)-1]
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a := g.auditLines(); len(a) > 0 {
		return a[len(a)-1]
	}
	t.Fatal("no audit line written")
	return nil
}

func TestGrantedUUIDRefReturnsValueAndAudits(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	ref := "op://" + vaultUUID + "/" + itemUUID + "/password"

	code, body := get(t, readURL(g, ref), alphaBearer)
	if code != 200 || body != secretValue {
		t.Fatalf("got %d %q", code, body)
	}
	a := lastAudit(t, g)
	if a["group"] != "ag-alpha" || a["ref"] != ref || a["item_uuid"] != itemUUID || a["result"] != "allowed" {
		t.Fatalf("audit: %v", a)
	}
	if _, err := time.Parse(time.RFC3339Nano, a["time"].(string)); err != nil {
		t.Fatalf("audit time: %v", err)
	}
	if strings.Contains(g.stdout(), "s3cr3t") {
		t.Fatal("value leaked into stdout")
	}
}

func TestGrantedNameRefIsResolvedToPinnedUUIDs(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	code, body := get(t, readURL(g, "op://team-vault/postgres/password"), alphaBearer)
	if code != 200 || body != secretValue {
		t.Fatalf("got %d %q", code, body)
	}
	calls, _ := os.ReadFile(filepath.Join(g.fakeOpDir, "calls.log"))
	if !strings.Contains(string(calls), "read --no-newline op://"+vaultUUID+"/"+itemUUID+"/password") {
		t.Fatalf("value was not read by pinned UUIDs; calls:\n%s", calls)
	}
}

func TestUngrantedAndNonexistentRefsGetTheSame403(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	for _, ref := range []string{
		"op://other-vault/redis/password",                                     // exists, not granted
		"op://vvvvvvvvvvvvvvvvvvvvvvvvv2/iiiiiiiiiiiiiiiiiiiiiiiii2/password", // exists by UUID, not granted
		"op://team-vault/nope/password",                                       // does not exist
		"op://team-vault/../password",                                         // malformed
		"op://team-vault/postgres/--help",                                     // flag injection
	} {
		code, body := get(t, readURL(g, ref), alphaBearer)
		if code != 403 || body != "not granted: "+ref+"\n" {
			t.Errorf("%s: got %d %q", ref, code, body)
		}
	}
	if a := lastAudit(t, g); a["result"] != "denied" || a["group"] != "ag-alpha" {
		t.Fatalf("audit: %v", a)
	}
	if strings.Contains(g.stdout(), "other-value") {
		t.Fatal("value leaked")
	}
}

func TestGrantPinnedToAFieldDeniesOtherFields(t *testing.T) {
	p := fixturePolicy(t)
	grant := p["groups"].(map[string]any)["ag-alpha"].(map[string]any)["grants"].([]any)[0].(map[string]any)
	grant["field"] = "username"
	g := startGate(t, p)
	code, _ := get(t, readURL(g, "op://team-vault/postgres/password"), alphaBearer)
	if code != 403 {
		t.Fatalf("got %d", code)
	}
}

func TestOnlyTheBearerHashAuthenticates(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	ref := "op://" + vaultUUID + "/" + itemUUID + "/password"
	for name, c := range map[string]struct {
		bearer  string
		headers []string
	}{
		"no bearer":                {"", nil},
		"wrong bearer":             {"not-the-bearer", nil},
		"the hash itself":          {sha(alphaBearer), nil},
		"identity headers ignored": {"", []string{"X-Agent-Group", "ag-alpha", "X-Group-Id", "ag-alpha"}},
	} {
		code, body := get(t, readURL(g, ref), c.bearer, c.headers...)
		if code != 401 || strings.Contains(body, "s3cr3t") {
			t.Errorf("%s: got %d %q", name, code, body)
		}
	}
	if a := lastAudit(t, g); a["result"] != "denied" || a["reason"] != "unauthenticated" {
		t.Fatalf("audit: %v", a)
	}
}

func TestAllowedListsTheCallersGrants(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	code, body := get(t, g.url+"/v1/allowed", alphaBearer)
	if code != 200 {
		t.Fatalf("got %d %q", code, body)
	}
	var out struct {
		Group  string `json:"group"`
		Grants []struct {
			ID, Ref string
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.Group != "ag-alpha" || len(out.Grants) != 1 || out.Grants[0].Ref != "op://team-vault/postgres" {
		t.Fatalf("allowed: %s", body)
	}
	if strings.Contains(body, "bearer") {
		t.Fatal("allowed exposes bearer material")
	}
}

func TestHealthzAndEverythingElse(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	if code, _ := get(t, g.url+"/healthz", ""); code != 200 {
		t.Fatalf("healthz %d", code)
	}
	if code, _ := get(t, g.url+"/v1/other", alphaBearer); code != 403 {
		t.Fatalf("unknown path %d", code)
	}
	req, _ := http.NewRequest("POST", readURL(g, "op://team-vault/postgres/password"), nil)
	req.Header.Set("Authorization", "Bearer "+alphaBearer)
	res, err := insecure.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("POST %d", res.StatusCode)
	}
}

func TestOpFailureIs502(t *testing.T) {
	wrap := t.TempDir()
	fakeOp, _ := filepath.Abs("testdata/fakeop/op")
	writeFile(t, filepath.Join(wrap, "op"), "#!/usr/bin/env bash\n"+
		"if [ \"$1\" = read ]; then echo '[ERROR] 2026/12/14 18:00:00 connection reset by peer' >&2; exit 1; fi\n"+
		"exec "+fakeOp+" \"$@\"\n")
	os.Chmod(filepath.Join(wrap, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(wrap, "op"))
	code, _ := get(t, readURL(g, "op://"+vaultUUID+"/"+itemUUID+"/password"), alphaBearer)
	if code != 502 {
		t.Fatalf("got %d", code)
	}
	if a := lastAudit(t, g); a["result"] != "error" || a["reason"] != "op_error" {
		t.Fatalf("audit: %v", a)
	}
}

func TestOpTimeoutIs502(t *testing.T) {
	slow := t.TempDir()
	writeFile(t, filepath.Join(slow, "op"), "#!/usr/bin/env bash\nsleep 5\n")
	os.Chmod(filepath.Join(slow, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(slow, "op"), "OP_GATEWAY_OP_TIMEOUT=200ms")
	start := time.Now()
	code, _ := get(t, readURL(g, "op://"+vaultUUID+"/"+itemUUID+"/password"), alphaBearer)
	if code != 502 || time.Since(start) > 3*time.Second {
		t.Fatalf("got %d after %v", code, time.Since(start))
	}
}

func readStatus(t *testing.T, g *gate) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(g.stateDir, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStatusFileMatchesFixtureShape(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	s := readStatus(t, g)
	raw, _ := os.ReadFile("testdata/fixtures/status.json")
	var fixture map[string]any
	json.Unmarshal(raw, &fixture)
	for k := range fixture {
		if _, ok := s[k]; !ok {
			t.Errorf("status.json missing %q", k)
		}
	}
	if s["instance"] != "main" || s["load"].(map[string]any)["ok"] != true {
		t.Fatalf("status: %v", s)
	}
	if _, err := time.Parse(time.RFC3339Nano, s["loaded_at"].(string)); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(fixture["grants"].(map[string]any)["gr-alpha-db"])
	eventually(t, 5*time.Second, "gr-alpha-db status to match the fixture", func() bool {
		got, _ := json.Marshal(grantStatus(t, g, "gr-alpha-db"))
		return string(got) == string(want)
	})
}

func statusVaults(t *testing.T, g *gate) []any {
	t.Helper()
	v, _ := readStatus(t, g)["vaults"].([]any)
	return v
}

// fakeConnect answers GET /v1/vaults from vaults.json, and 500 while it is absent.
func fakeConnect(t *testing.T) (host, vaultsPath string) {
	t.Helper()
	vaultsPath = filepath.Join(t.TempDir(), "vaults.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/vaults" || r.Header.Get("Authorization") != "Bearer gateway-managed" {
			t.Errorf("unexpected request to Connect: %s %s", r.Method, r.URL.Path)
		}
		raw, err := os.ReadFile(vaultsPath)
		if err != nil {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, vaultsPath
}

// The token is the source of truth for which vaults an instance serves: the
// gateway reports what Connect's vault list returns, sorted by id, and keeps the
// previous answer when a listing fails.
func TestStatusReportsTheVaultsTheTokenCanRead(t *testing.T) {
	host, vaultsPath := fakeConnect(t)
	gt := startGate(t, fixturePolicy(t), "OP_GATEWAY_VAULT_INTERVAL=100ms", "OP_CONNECT_HOST="+host, "OP_CONNECT_TOKEN=gateway-managed")
	writeFile(t, vaultsPath, `[{"id":"vvvvvvvvvvvvvvvvvvvvvvvvv2","name":"other-vault"},{"id":"vvvvvvvvvvvvvvvvvvvvvvvvv1","name":"team-vault"}]`)
	eventually(t, 5*time.Second, "vaults in status", func() bool { return len(statusVaults(t, gt)) == 2 })
	got := statusVaults(t, gt)
	first := got[0].(map[string]any)
	if first["id"] != "vvvvvvvvvvvvvvvvvvvvvvvvv1" || first["name"] != "team-vault" {
		t.Fatalf("vaults not sorted by id: %v", got)
	}

	// A token narrowed to one vault is reported as soon as the next listing runs.
	writeFile(t, vaultsPath, `[{"id":"vvvvvvvvvvvvvvvvvvvvvvvvv1","name":"team-vault"}]`)
	eventually(t, 5*time.Second, "vault removal in status", func() bool { return len(statusVaults(t, gt)) == 1 })

	// A failed listing keeps the last answer.
	if err := os.Remove(vaultsPath); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if v := statusVaults(t, gt); len(v) != 1 {
		t.Fatalf("a failed listing changed the report: %v", v)
	}

	// So does an answer that is not a list.
	for _, bad := range []string{`null`, `{"message":"no"}`} {
		writeFile(t, vaultsPath, bad)
		time.Sleep(300 * time.Millisecond)
		if v := statusVaults(t, gt); len(v) != 1 {
			t.Fatalf("answer %s changed the report: %v", bad, v)
		}
	}

	// A token that reads nothing is reported as an empty list, not as silence.
	writeFile(t, vaultsPath, `[]`)
	eventually(t, 5*time.Second, "empty list in status", func() bool {
		v, ok := readStatus(t, gt)["vaults"].([]any)
		return ok && len(v) == 0
	})
}

// A gateway that cannot list vaults omits the key rather than reporting [].
func TestStatusOmitsVaultsUntilAListingSucceeds(t *testing.T) {
	host, _ := fakeConnect(t)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_VAULT_INTERVAL=100ms", "OP_CONNECT_HOST="+host, "OP_CONNECT_TOKEN=gateway-managed")
	time.Sleep(400 * time.Millisecond)
	if _, ok := readStatus(t, g)["vaults"]; ok {
		t.Fatal("status reported vaults although every listing failed")
	}
}

// The host user that reads status.json is not op-gateway's uid; it holds no secrets.
func TestStatusFileIsWorldReadable(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	fi, err := os.Stat(filepath.Join(g.stateDir, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o644 {
		t.Fatalf("status.json mode %o, want 644", mode)
	}
}

// --- shim, through a fake gateway that injects the bearer like OneCLI does ---

func fakeGateway(t *testing.T, g *gate, bearer string) (gwURL, caFile string) {
	t.Helper()
	target, _ := url.Parse(g.url)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // GATEWAY_SKIP_VERIFY_HOSTS
	inner := proxy.Director
	proxy.Director = func(r *http.Request) {
		inner(r)
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	srv := httptest.NewTLSServer(proxy)
	t.Cleanup(srv.Close)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	return srv.URL, caFile
}

func runShim(t *testing.T, gwURL, caFile string, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	cmd := exec.Command("shim/op", args...)
	cmd.Env = append(os.Environ(), "OP_GATEWAY_URL="+gwURL, "CURL_CA_BUNDLE="+caFile,
		"NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1") // bypass any proxy in the test environment
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), exit
}

func TestShimReadPrintsValueWithNewline(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	gw, ca := fakeGateway(t, g, alphaBearer)
	out, errOut, code := runShim(t, gw, ca, "read", "op://team-vault/postgres/password")
	if code != 0 || out != secretValue+"\n" {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
}

func TestShimReadNoNewline(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	gw, ca := fakeGateway(t, g, alphaBearer)
	for _, flag := range []string{"-n", "--no-newline"} {
		out, errOut, code := runShim(t, gw, ca, "read", flag, "op://team-vault/postgres/password")
		if code != 0 || out != secretValue {
			t.Fatalf("%s: exit %d out %q err %q", flag, code, out, errOut)
		}
	}
}

func TestShimNotGranted(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	gw, ca := fakeGateway(t, g, alphaBearer)
	out, errOut, code := runShim(t, gw, ca, "read", "op://other-vault/redis/password")
	if code == 0 || out != "" || strings.TrimSpace(errOut) != "not granted: op://other-vault/redis/password" {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
}

func TestShimRejectsOtherSubcommands(t *testing.T) {
	for _, args := range [][]string{{"item", "list"}, {"inject"}, {}, {"read"}, {"read", "--no-masking", "op://a/b/c"}} {
		out, errOut, code := runShim(t, "https://127.0.0.1:1", "/dev/null", args...)
		if code == 0 || out != "" || !strings.Contains(errOut, "only op read") {
			t.Errorf("%v: exit %d out %q err %q", args, code, out, errOut)
		}
	}
}

// In an agent container NanoClaw sets NODE_EXTRA_CA_CERTS to the OneCLI CA but
// sets SSL_CERT_FILE only when it finds the host's CA bundle, so the shim must
// trust the gateway CA without it.
func TestShimTrustsGatewayCAFromNodeExtraCACerts(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	gw, ca := fakeGateway(t, g, alphaBearer)
	cmd := exec.Command("shim/op", "read", "op://team-vault/postgres/password")
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); k != "CURL_CA_BUNDLE" && k != "SSL_CERT_FILE" && k != "NODE_EXTRA_CA_CERTS" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "OP_GATEWAY_URL="+gw, "NODE_EXTRA_CA_CERTS="+ca, "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1")
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil || o.String() != secretValue+"\n" {
		t.Fatalf("err %v out %q stderr %q", err, o.String(), e.String())
	}
}

func TestUngrantedNamesAreDeniedWithoutTouching1Password(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	// Let the background check of the pinned grant finish, then watch only reads.
	eventually(t, 5*time.Second, "pinned grant verified", func() bool { return grantStatus(t, g, "gr-alpha-db")["item_title"] == "postgres" })
	os.Remove(filepath.Join(g.fakeOpDir, "calls.log"))
	for _, ref := range []string{"op://other-vault/redis/password", "op://team-vault/redis/password", "op://other-vault/postgres/password"} {
		if code, _ := get(t, readURL(g, ref), alphaBearer); code != 403 {
			t.Fatalf("%s: got %d", ref, code)
		}
	}
	if calls, err := os.ReadFile(filepath.Join(g.fakeOpDir, "calls.log")); err == nil {
		t.Fatalf("op was called for ungranted names, so existence is observable:\n%s", calls)
	}
}

// --- policy reload and name resolution ---

func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", within, what)
}

// grantStatus returns status.json's entry for a grant, or nil.
func grantStatus(t *testing.T, g *gate, id string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(g.stateDir, "status.json"))
	if err != nil {
		return nil
	}
	var s struct {
		Grants map[string]map[string]any `json:"grants"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	return s.Grants[id]
}

// writePolicy replaces the policy file the way NanoClaw does: temp file + rename.
func writePolicy(t *testing.T, g *gate, policy any) {
	t.Helper()
	raw, ok := policy.(string)
	if !ok {
		b, _ := json.Marshal(policy)
		raw = string(b)
	}
	tmp := g.policyPath + ".tmp"
	writeFile(t, tmp, raw)
	if err := os.Rename(tmp, g.policyPath); err != nil {
		t.Fatal(err)
	}
}

func alphaGrants(p map[string]any, grants ...any) map[string]any {
	if grants == nil {
		grants = []any{}
	}
	p["groups"].(map[string]any)["ag-alpha"].(map[string]any)["grants"] = grants
	return p
}

func nameGrant(id, ref string) map[string]any {
	return map[string]any{"id": id, "ref": ref, "vault_uuid": nil, "item_uuid": nil, "field": nil}
}

func code(t *testing.T, g *gate, ref string) int {
	c, _ := get(t, readURL(g, ref), alphaBearer)
	return c
}

func TestPolicyChangesApplyWithin5sWithoutASignal(t *testing.T) {
	g := startGate(t, alphaGrants(fixturePolicy(t)))
	ref := "op://" + vaultUUID + "/" + itemUUID + "/password"
	if c := code(t, g, ref); c != 403 {
		t.Fatalf("before grant: got %d", c)
	}
	writePolicy(t, g, fixturePolicy(t))
	eventually(t, 5*time.Second, "grant to become readable", func() bool { return code(t, g, ref) == 200 })
	writePolicy(t, g, alphaGrants(fixturePolicy(t)))
	eventually(t, 5*time.Second, "revoked grant to be denied", func() bool { return code(t, g, ref) == 403 })
}

func TestBadPolicyAfterAGoodOneKeepsTheLastGoodPolicy(t *testing.T) {
	g := startGate(t, fixturePolicy(t))
	writePolicy(t, g, "{not json")
	eventually(t, 5*time.Second, "load error in status", func() bool {
		s := readStatus(t, g)
		load := s["load"].(map[string]any)
		return load["ok"] == false && load["error"] != nil
	})
	if c := code(t, g, "op://"+vaultUUID+"/"+itemUUID+"/password"); c != 200 {
		t.Fatalf("last good policy dropped: got %d", c)
	}
	if grantStatus(t, g, "gr-alpha-db") == nil {
		t.Fatal("grant statuses dropped on a bad load")
	}
}

func TestNameGrantResolvesToPinnedUUIDsAndBecomesReadable(t *testing.T) {
	g := startGate(t, alphaGrants(fixturePolicy(t), nameGrant("gr-redis", "op://other-vault/redis")))
	eventually(t, 5*time.Second, "gr-redis active", func() bool {
		s := grantStatus(t, g, "gr-redis")
		return s != nil && s["state"] == "active"
	})
	s := grantStatus(t, g, "gr-redis")
	if s["vault_uuid"] != "vvvvvvvvvvvvvvvvvvvvvvvvv2" || s["item_uuid"] != "iiiiiiiiiiiiiiiiiiiiiiiii2" ||
		s["vault_name"] != "other-vault" || s["item_title"] != "redis" {
		t.Fatalf("status: %v", s)
	}
	if c, body := get(t, readURL(g, "op://other-vault/redis/password"), alphaBearer); c != 200 || body != "other-value" {
		t.Fatalf("got %d %q", c, body)
	}
	raw, _ := os.ReadFile(g.policyPath)
	if !strings.Contains(string(raw), `"vault_uuid":null`) {
		t.Fatal("op-gateway rewrote the policy file")
	}
}

func TestPendingGrantStaysPendingAndUnreadableUntilResolved(t *testing.T) {
	// op hangs, so resolution has not finished: the grant is pending and matches nothing.
	slow := t.TempDir()
	writeFile(t, filepath.Join(slow, "op"), "#!/usr/bin/env bash\nsleep 2\nexit 1\n")
	os.Chmod(filepath.Join(slow, "op"), 0o755)
	g2 := startGate(t, alphaGrants(fixturePolicy(t), nameGrant("gr-redis", "op://other-vault/redis")), "OP_GATEWAY_OP_BIN="+filepath.Join(slow, "op"))
	if s := grantStatus(t, g2, "gr-redis"); s == nil || s["state"] != "pending" {
		t.Fatalf("status: %v", s)
	}
	if c := code(t, g2, "op://vvvvvvvvvvvvvvvvvvvvvvvvv2/iiiiiiiiiiiiiiiiiiiiiiiii2/password"); c != 403 {
		t.Fatalf("pending grant read: got %d", c)
	}
}

func TestUnknownNameIsNotFound(t *testing.T) {
	g := startGate(t, alphaGrants(fixturePolicy(t), nameGrant("gr-nope", "op://other-vault/nope")))
	eventually(t, 5*time.Second, "gr-nope not_found", func() bool {
		s := grantStatus(t, g, "gr-nope")
		return s != nil && s["state"] == "not_found"
	})
	if c := code(t, g, "op://other-vault/nope/password"); c != 403 {
		t.Fatalf("got %d", c)
	}
}

func TestDuplicateTitlesAreAmbiguousAndUnreadable(t *testing.T) {
	wrap := t.TempDir()
	fakeOp, _ := filepath.Abs("testdata/fakeop/op")
	writeFile(t, filepath.Join(wrap, "op"), "#!/usr/bin/env bash\n"+
		"if [ \"$1 $2 $3\" = \"item get dup\" ]; then echo '[ERROR] More than one item matches \"dup\". Try again and specify the item by its ID' >&2; exit 1; fi\n"+
		"exec "+fakeOp+" \"$@\"\n")
	os.Chmod(filepath.Join(wrap, "op"), 0o755)
	g := startGate(t, alphaGrants(fixturePolicy(t), nameGrant("gr-dup", "op://team-vault/dup")), "OP_GATEWAY_OP_BIN="+filepath.Join(wrap, "op"))
	eventually(t, 5*time.Second, "gr-dup ambiguous", func() bool {
		s := grantStatus(t, g, "gr-dup")
		return s != nil && s["state"] == "ambiguous"
	})
	if c := code(t, g, "op://team-vault/dup/password"); c != 403 {
		t.Fatalf("got %d", c)
	}
}

// A name-form read whose item lookup fails for a reason other than "no such
// item" (here a rejected Connect token) is an upstream failure, not a denial.
func TestNameResolutionOpFailureIs502(t *testing.T) {
	bad := t.TempDir()
	writeFile(t, filepath.Join(bad, "op"), "#!/usr/bin/env bash\necho '[ERROR] 2026/12/14 18:00:00 (401) Unauthorized: Invalid bearer token' >&2\nexit 1\n")
	os.Chmod(filepath.Join(bad, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(bad, "op"))
	code, body := get(t, readURL(g, "op://team-vault/postgres/password"), alphaBearer)
	if code != 502 || strings.Contains(body, "Invalid bearer") {
		t.Fatalf("got %d %q", code, body)
	}
	if a := lastAudit(t, g); a["result"] != "error" || a["reason"] != "op_error" {
		t.Fatalf("audit: %v", a)
	}
}

// Connect reports a missing item as "Found 0 …": a granted item that is gone
// is a denial that says the grant needs renewing.
func TestNameResolutionConnectNotFoundIs403(t *testing.T) {
	nf := t.TempDir()
	writeFile(t, filepath.Join(nf, "op"), "#!/usr/bin/env bash\necho \"[ERROR] 2026/12/14 18:00:00 could not retrieve item 'team-vault/postgres': Found 0 item(s) in vault \\\"x\\\" with title \\\"postgres\\\"\" >&2\nexit 1\n")
	os.Chmod(filepath.Join(nf, "op"), 0o755)
	g := startGate(t, fixturePolicy(t), "OP_GATEWAY_OP_BIN="+filepath.Join(nf, "op"))
	ref := "op://team-vault/postgres/password"
	if code, body := get(t, readURL(g, ref), alphaBearer); code != 403 || body != "re-grant needed: "+ref+"\n" {
		t.Fatalf("got %d %q", code, body)
	}
}
