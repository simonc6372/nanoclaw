// op-gateway serves per-secret 1Password reads to NanoClaw agent groups.
//
// Each group authenticates with a bearer that the OneCLI gateway injects; op-gateway
// stores only its SHA-256. A read is allowed only when the reference resolves to
// a vault and item UUID pinned by one of the group's grants. Values are read with
// the real `op` CLI on every request (no cache), and are never logged.
//
// Configuration (environment):
//
//	OP_GATEWAY_LISTEN      listen address (default :8443)
//	OP_GATEWAY_POLICY      policy file written by NanoClaw (default /policy/policy.json)
//	OP_GATEWAY_STATUS      status file written by op-gateway (default /state/status.json)
//	OP_GATEWAY_TLS_CERT    TLS cert and key files; if unset, a self-signed cert
//	OP_GATEWAY_TLS_KEY     for OP_GATEWAY_HOSTNAME (default op-gateway) is generated in memory
//	OP_GATEWAY_OP_BIN      path to op (default op, from PATH)
//	OP_GATEWAY_OP_TIMEOUT  per-call timeout for op (default 15s)
//	OP_GATEWAY_POLL_INTERVAL   how often the policy file is checked for changes (default 1s)
//	OP_GATEWAY_RETRY_INTERVAL  how long a grant whose lookup failed waits before a retry (default 30s)
//	OP_GATEWAY_RECHECK_INTERVAL how often a resolved grant's item is looked up again for drift (default 30s)
//	OP_GATEWAY_VAULT_INTERVAL   how often Connect is asked for the vaults reported in the status file (default 10s)
//	OP_GATEWAY_RATE_LIMIT  authenticated requests per group per minute (default 60)
//	OP_GATEWAY_READ_TIMEOUT time allowed to read a request's headers (default 5s)
//
// op-gateway refuses to start on a policy file it cannot parse, or on one (or a
// directory) that is group- or world-writable. A missing file starts with
// nothing granted, since NanoClaw writes it on the first attach.
//
// op-gateway watches the policy file and applies changes without a restart. A file
// that fails to load leaves the last good policy in force and is reported in the
// status file. Grants that name their vault and item by name are resolved in the
// background and pinned in memory (never by rewriting the policy). Every
// resolved grant's item is then looked up again by UUID, so a renamed item
// (name_changed, still readable) or a deleted one (needs_regrant) is noticed.
// Each grant's state is written to the status file for NanoClaw.
//
// The child `op` inherits the rest of the environment (OP_CONNECT_HOST,
// OP_CONNECT_TOKEN=gateway-managed, HTTPS_PROXY, SSL_CERT_FILE). op-gateway holds no
// Connect token: OneCLI injects it on the way to Connect.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Grant struct {
	ID        string  `json:"id"`
	Ref       string  `json:"ref"`
	VaultUUID string  `json:"vault_uuid"`
	ItemUUID  string  `json:"item_uuid"`
	Field     *string `json:"field"`
	// The names the item had when it was granted, if NanoClaw knows them. A
	// reference may use them, and a lookup that finds other names reports the
	// grant as name_changed.
	VaultName *string `json:"vault_name,omitempty"`
	ItemTitle *string `json:"item_title,omitempty"`
}

// pinned reports whether the grant names a vault and item UUID.
func (g Grant) pinned() bool {
	return uuidRe.MatchString(g.VaultUUID) && uuidRe.MatchString(g.ItemUUID)
}

type Group struct {
	BearerSHA256 string  `json:"bearer_sha256"`
	Grants       []Grant `json:"grants"`
}

type Policy struct {
	Version  int              `json:"version"`
	Instance string           `json:"instance"`
	Groups   map[string]Group `json:"groups"`
}

type GrantStatus struct {
	State     string `json:"state"`
	VaultUUID string `json:"vault_uuid"`
	ItemUUID  string `json:"item_uuid"`
	VaultName string `json:"vault_name,omitempty"`
	ItemTitle string `json:"item_title,omitempty"`
}

// VaultStatus is one vault the instance's Connect token can read. It is how
// NanoClaw learns which vaults the token covers: the token is the source of
// truth, so the host asks rather than keeping a copy that can drift.
type VaultStatus struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Status struct {
	Version  int    `json:"version"`
	Instance string `json:"instance"`
	LoadedAt string `json:"loaded_at"`
	Load     struct {
		OK    bool    `json:"ok"`
		Error *string `json:"error"`
	} `json:"load"`
	Grants map[string]GrantStatus `json:"grants"`
	// Vaults is what Connect's vault list last returned, sorted by id. nil (the key
	// absent) means no listing has succeeded yet, which is not the same as a
	// token that reads no vault: an empty list is reported as [].
	Vaults *[]VaultStatus `json:"vaults,omitempty"`
}

func parsePolicy(raw []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	for gid, g := range p.Groups {
		if len(g.BearerSHA256) != 64 {
			return nil, fmt.Errorf("group %s: bearer_sha256 must be 64 hex chars", gid)
		}
		if _, err := hex.DecodeString(g.BearerSHA256); err != nil {
			return nil, fmt.Errorf("group %s: bearer_sha256 is not hex", gid)
		}
		for _, gr := range g.Grants {
			if gr.ID == "" {
				return nil, fmt.Errorf("group %s: grant without an id", gid)
			}
			if _, ok := parseItemRef(gr.Ref); !ok {
				return nil, fmt.Errorf("group %s grant %s: invalid ref", gid, gr.ID)
			}
			// A grant not yet pinned (both UUIDs empty) loads, and matches only
			// once op-gateway has resolved it.
			if gr.pinned() || (gr.VaultUUID == "" && gr.ItemUUID == "") {
				continue
			}
			return nil, fmt.Errorf("group %s grant %s: vault_uuid and item_uuid must both be 1Password UUIDs or both be empty", gid, gr.ID)
		}
	}
	return &p, nil
}

// writeJSONAtomic writes v to path via a temp file and rename.
func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// World-readable: the NanoClaw host reads it as a different uid, and it holds no secrets.
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// nowISO matches JavaScript toISOString(), which NanoClaw uses for timestamps.
func nowISO() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

var (
	uuidRe = regexp.MustCompile(`^[a-z0-9]{26}$`)
)

type parsedRef struct {
	vault, item, rest string // rest is [section/]field
}

// parseRef accepts op://<vault>/<item>/[<section>/]<field> and rejects anything
// that could be read by `op` as something other than one secret reference.
func parseRef(ref string) (parsedRef, bool) { return parseRefSegs(ref, 3) }

// parseItemRef accepts a grant's reference: op://<vault>/<item>, optionally
// followed by a field path.
func parseItemRef(ref string) (parsedRef, bool) { return parseRefSegs(ref, 2) }

func parseRefSegs(ref string, minSegs int) (parsedRef, bool) {
	body, ok := strings.CutPrefix(ref, "op://")
	if !ok || len(ref) > 1024 {
		return parsedRef{}, false
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return parsedRef{}, false
		}
	}
	segs := strings.Split(body, "/")
	if len(segs) < minSegs || len(segs) > 4 {
		return parsedRef{}, false
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || strings.HasPrefix(s, "-") {
			return parsedRef{}, false
		}
	}
	return parsedRef{vault: segs[0], item: segs[1], rest: strings.Join(segs[2:], "/")}, true
}

type server struct {
	mu        sync.RWMutex
	policy    *Policy // effective: name grants carry their resolved UUIDs
	opBin     string
	opTimeout time.Duration
	audit     *json.Encoder
	auditMu   sync.Mutex
	logger    *log.Logger
	states    map[string]string // grant id -> state, for the read path

	rateLimit float64 // requests per minute per group
	rateMu    sync.Mutex
	buckets   map[string]*bucket

	// Watcher state, touched only by the watcher goroutine.
	policyPath, statusPath string
	retryInterval          time.Duration
	recheckInterval        time.Duration
	vaultInterval          time.Duration
	connectHost            string
	connectToken           string // a placeholder; OneCLI injects the real one
	nextVaults             time.Time
	raw                    []byte
	loadErr                error
	readErr                string
	base                   *Policy
	status                 Status
	resolved               map[string]*resolution
	lastStatus             []byte
}

// resolution is what op-gateway learned about one grant. key records the grant's
// ref and UUIDs, so a changed grant with the same id is looked up again.
type resolution struct {
	key string
	GrantStatus
	done      bool
	retryAt   time.Time
	recheckAt time.Time
	// The names a lookup is expected to find: the policy's, else the first seen.
	wantVault, wantTitle string
}

func grantKey(gr Grant) string { return gr.Ref + "\x00" + gr.VaultUUID + "\x00" + gr.ItemUUID }

// checkPolicy reloads the policy file if it changed. A file that cannot be read
// or parsed is reported and the last good policy stays in force.
func (s *server) checkPolicy() bool {
	raw, err := readPolicyFile(s.policyPath)
	if err != nil {
		if err.Error() == s.readErr {
			return false
		}
		s.readErr, s.raw = err.Error(), nil
		s.loadFailed(err)
		return true
	}
	if s.readErr == "" && s.raw != nil && bytes.Equal(raw, s.raw) {
		return false
	}
	s.readErr, s.raw = "", raw
	p, err := parsePolicy(raw)
	if err != nil {
		s.loadFailed(err)
		return true
	}
	s.base, s.loadErr = p, nil
	s.status.Instance = p.Instance
	s.status.Load.OK, s.status.Load.Error = true, nil
	s.status.LoadedAt = nowISO()
	return true
}

// readPolicyFile reads the policy, refusing one that anyone but its owner could
// have written: a group- or world-writable file, or such a directory.
func readPolicyFile(path string) ([]byte, error) {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if perm := fi.Mode().Perm(); perm&0o022 != 0 {
			return nil, fmt.Errorf("unsafe permissions on %s: mode %o is group- or world-writable", p, perm)
		}
	}
	return os.ReadFile(path)
}

func (s *server) loadFailed(err error) {
	s.loadErr = err
	msg := err.Error()
	s.status.Load.OK, s.status.Load.Error = false, &msg
	s.status.LoadedAt = nowISO()
	s.logger.Printf("policy load failed: %v", err)
}

// resolveGrants looks up every grant that is new, changed or due for a retry,
// and every resolved grant that is due for a recheck. With lookups disabled it
// only records new grants.
func (s *server) resolveGrants(ctx context.Context, lookup bool) {
	seen := map[string]bool{}
	if s.base == nil {
		return
	}
	now := time.Now()
	for gid, g := range s.base.Groups {
		for _, gr := range g.Grants {
			seen[gr.ID] = true
			r := s.resolved[gr.ID]
			if r == nil || r.key != grantKey(gr) {
				r = &resolution{key: grantKey(gr), GrantStatus: GrantStatus{State: "pending"}}
				if gr.pinned() {
					// Readable at once, but pending until op-gateway has seen the item.
					r.VaultUUID, r.ItemUUID = gr.VaultUUID, gr.ItemUUID
				}
				if gr.VaultName != nil && gr.ItemTitle != nil {
					r.wantVault, r.wantTitle = *gr.VaultName, *gr.ItemTitle
				}
				s.resolved[gr.ID] = r
			}
			due := !r.done && !now.Before(r.retryAt) ||
				r.done && r.ItemUUID != "" && !now.Before(r.recheckAt)
			if lookup && due {
				s.lookup(ctx, gid, gr, r)
			}
		}
	}
	for id := range s.resolved {
		if !seen[id] {
			delete(s.resolved, id)
		}
	}
}

// lookup asks 1Password about a grant's item: by name until it is resolved,
// then always by UUID, so a rename or a delete-and-recreate is never followed
// to a different item.
func (s *server) lookup(ctx context.Context, gid string, gr Grant, r *resolution) {
	byUUID := r.ItemUUID != ""
	vault, item := r.VaultUUID, r.ItemUUID
	if !byUUID {
		p, _ := parseItemRef(gr.Ref) // validated at load
		vault, item = p.vault, p.item
	}
	found, err := s.itemInfo(ctx, vault, item)
	prev := r.State
	switch {
	case byUUID && (errors.Is(err, errNotFound) || err == nil && (found.ID != item || found.Vault.ID != vault)):
		r.State, r.done = "needs_regrant", true
	case errors.Is(err, errNotFound):
		r.State, r.done = "not_found", true
	case errors.Is(err, errAmbiguous):
		r.State, r.done = "ambiguous", true
	case err == nil:
		if r.wantVault == "" && r.wantTitle == "" {
			r.wantVault, r.wantTitle = found.Vault.Name, found.Title
		}
		state := "active"
		if found.Vault.Name != r.wantVault || found.Title != r.wantTitle {
			state = "name_changed"
		}
		r.GrantStatus = GrantStatus{State: state, VaultUUID: found.Vault.ID, ItemUUID: found.ID, VaultName: found.Vault.Name, ItemTitle: found.Title}
		r.done = true
	default:
		// Upstream trouble: keep the current state and try again later.
		r.retryAt = time.Now().Add(s.retryInterval)
		r.recheckAt = r.retryAt
		s.logger.Printf("grant %s: lookup failed, retrying in %s", gr.ID, s.retryInterval)
		return
	}
	r.recheckAt = time.Now().Add(s.recheckInterval)
	if r.State != prev && (r.State == "name_changed" || r.State == "needs_regrant") {
		s.logAudit(auditLine{Group: gid, Ref: gr.Ref, ItemUUID: r.ItemUUID, Result: "event", Reason: r.State})
	}
}

// refreshVaults asks Connect which vaults the token can read and keeps the
// answer for the status file. It runs at most every vaultInterval; a failed
// listing keeps the previous answer, so a Connect blip does not make the host
// think the token lost its vaults.
func (s *server) refreshVaults(ctx context.Context) {
	if s.vaultInterval <= 0 || time.Now().Before(s.nextVaults) {
		return
	}
	s.nextVaults = time.Now().Add(s.vaultInterval)
	vaults, err := s.listVaults(ctx)
	if err != nil {
		s.logger.Printf("vault list failed: %v", err)
		return
	}
	s.status.Vaults = &vaults
}

// listVaults calls Connect's own API, because `op vault list` refuses to run
// against a Connect server. The request takes the same route as op's: the
// default transport reads HTTPS_PROXY and SSL_CERT_FILE, and OneCLI replaces
// the placeholder token on the way.
func (s *server) listVaults(ctx context.Context) ([]VaultStatus, error) {
	if s.connectHost == "" {
		return nil, errors.New("OP_CONNECT_HOST is not set")
	}
	ctx, cancel := context.WithTimeout(ctx, s.opTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.connectHost, "/")+"/v1/vaults", nil)
	if err != nil {
		return nil, errors.New("OP_CONNECT_HOST is not a URL")
	}
	req.Header.Set("Authorization", "Bearer "+s.connectToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Connect answered %d", resp.StatusCode)
	}
	var listed []VaultStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&listed); err != nil || listed == nil {
		return nil, errors.New("unreadable answer from Connect")
	}
	vaults := make([]VaultStatus, 0, len(listed))
	for _, v := range listed {
		if v.ID != "" {
			vaults = append(vaults, v)
		}
	}
	sort.Slice(vaults, func(i, j int) bool { return vaults[i].ID < vaults[j].ID })
	return vaults, nil
}

// publish installs the effective policy and writes the status file if it changed.
func (s *server) publish() {
	states := map[string]string{}
	for id, r := range s.resolved {
		states[id] = r.State
	}
	if s.base != nil {
		eff := &Policy{Version: s.base.Version, Instance: s.base.Instance, Groups: map[string]Group{}}
		for gid, g := range s.base.Groups {
			grants := make([]Grant, 0, len(g.Grants))
			for _, gr := range g.Grants {
				if r := s.resolved[gr.ID]; !gr.pinned() && r != nil && r.ItemUUID != "" {
					gr.VaultUUID, gr.ItemUUID = r.VaultUUID, r.ItemUUID
				}
				grants = append(grants, gr)
			}
			eff.Groups[gid] = Group{BearerSHA256: g.BearerSHA256, Grants: grants}
		}
		s.mu.Lock()
		s.policy, s.states = eff, states
		s.mu.Unlock()
	}
	s.status.Version = 1
	s.status.Grants = map[string]GrantStatus{}
	for id, r := range s.resolved {
		s.status.Grants[id] = r.GrantStatus
	}
	raw, _ := json.Marshal(s.status)
	if bytes.Equal(raw, s.lastStatus) {
		return
	}
	if err := writeJSONAtomic(s.statusPath, s.status); err != nil {
		s.logger.Printf("status write failed: %v", err)
		return
	}
	s.lastStatus = raw
}

// watch polls the policy file and retries pending lookups until ctx ends.
func (s *server) watch(ctx context.Context, every time.Duration) {
	for {
		s.checkPolicy()
		s.resolveGrants(ctx, true)
		s.refreshVaults(ctx)
		s.publish()
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

type auditLine struct {
	Time     string `json:"time"`
	Group    string `json:"group"`
	Ref      string `json:"ref,omitempty"`
	ItemUUID string `json:"item_uuid,omitempty"`
	Request  string `json:"request,omitempty"` // forbidden requests only: method and path, never the query
	Result   string `json:"result"`
	Reason   string `json:"reason,omitempty"`
}

func (s *server) logAudit(a auditLine) {
	a.Time = nowISO()
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_ = s.audit.Encode(a)
}

// authenticate maps the bearer to a group by constant-time comparison of its
// SHA-256 against every group's hash. Client-supplied identity headers are ignored.
func (s *server) authenticate(r *http.Request) (string, Group, bool) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return "", Group{}, false
	}
	token, ok := strings.CutPrefix(auth[0], "Bearer ")
	if !ok || token == "" || strings.ContainsFunc(token, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return "", Group{}, false
	}
	sum := sha256.Sum256([]byte(token))
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.policy == nil {
		return "", Group{}, false
	}
	var (
		matchID    string
		matchGroup Group
		found      bool
	)
	// Compare against every group without breaking early, so timing does not
	// reveal which group (if any) matched.
	for gid, g := range s.policy.Groups {
		want, err := hex.DecodeString(g.BearerSHA256)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(sum[:], want) == 1 {
			matchID, matchGroup, found = gid, g, true
		}
	}
	return matchID, matchGroup, found
}

func (s *server) runOp(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.opTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.opBin, args...)
	// Each call runs in its own process group, and on timeout the whole group
	// is killed, so a hung op cannot leave helpers behind. Whatever op forks
	// and abandons is reparented to PID 1, which is the container init
	// (compose `init: true`), not this server: unreaped, they filled the pid
	// limit until op could no longer start.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd) }
	cmd.WaitDelay = time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	// op's stderr can echo the reference but never a value. It is only
	// classified, never logged or returned to the caller.
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("op timed out after %s", s.opTimeout)
		}
		if notFoundRe.Match(errOut.Bytes()) {
			return nil, errNotFound
		}
		if ambiguousRe.Match(errOut.Bytes()) {
			return nil, errAmbiguous
		}
		return nil, err
	}
	return out.Bytes(), nil
}

// killGroup SIGKILLs the process group cmd leads. A group that is already
// gone is not an error.
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

var (
	errNotFound  = errors.New("not found")
	errAmbiguous = errors.New("ambiguous")
)

// ambiguousRe matches op's error when a title names more than one item.
var ambiguousRe = regexp.MustCompile(`More than one item matches`)

// notFoundRe matches op's "no such item, vault or field" errors: Connect says
// "Found 0 item(s)" or "Found 0 vaults", a service account "isn't an item"
// or "isn't a vault", and a missing field "isn't a field". Any other op
// failure is an upstream error.
var notFoundRe = regexp.MustCompile(`Found 0 (item|vault)|isn't an? (item|vault|field)`)

// candidates returns the pinned grants a reference could name, matching each
// segment against the grant's UUID, the name in the grant's own reference, or
// the name the item had when granted. A reference that names none of them is
// denied before 1Password is consulted, so a caller cannot learn whether items
// it was not granted exist.
func candidates(p parsedRef, grants []Grant) []Grant {
	var out []Grant
	for _, gr := range grants {
		if !gr.pinned() || (gr.Field != nil && *gr.Field != p.rest) {
			continue
		}
		named, ok := parseItemRef(gr.Ref)
		vaultOK := p.vault == gr.VaultUUID || (ok && p.vault == named.vault) || (gr.VaultName != nil && p.vault == *gr.VaultName)
		itemOK := p.item == gr.ItemUUID || (ok && p.item == named.item) || (gr.ItemTitle != nil && p.item == *gr.ItemTitle)
		if vaultOK && itemOK {
			out = append(out, gr)
		}
	}
	return out
}

type itemInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Vault struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
}

// itemInfo looks up an item's UUIDs and names by name or UUID. Field values in
// the item JSON are discarded by decoding only these identifiers.
func (s *server) itemInfo(ctx context.Context, vault, item string) (itemInfo, error) {
	out, err := s.runOp(ctx, "item", "get", item, "--vault", vault, "--format", "json")
	if err != nil {
		return itemInfo{}, err
	}
	var info itemInfo
	if err := json.Unmarshal(out, &info); err != nil || info.ID == "" || info.Vault.ID == "" {
		return itemInfo{}, errNotFound
	}
	return info, nil
}

func (s *server) handleRead(w http.ResponseWriter, r *http.Request, gid string, g Group) {
	refs := r.URL.Query()["ref"]
	ref := ""
	if len(refs) > 0 {
		ref = refs[0]
	}
	deny := func(reason, itemUUID string) {
		s.logAudit(auditLine{Group: gid, Ref: ref, ItemUUID: itemUUID, Result: "denied", Reason: reason})
		http.Error(w, "not granted: "+ref, http.StatusForbidden)
	}
	opFailed := func(itemUUID string) {
		s.logAudit(auditLine{Group: gid, Ref: ref, ItemUUID: itemUUID, Result: "error", Reason: "op_error"})
		http.Error(w, "op read failed", http.StatusBadGateway)
	}
	p, ok := parseRef(ref)
	if !ok || len(refs) != 1 {
		deny("invalid_ref", "")
		return
	}
	cands := candidates(p, g.Grants)
	if len(cands) == 0 {
		deny("not_granted", "")
		return
	}
	// However many grants match, the whole read (op reads, then one item
	// lookup) fits the server's WriteTimeout.
	ctx, cancel := context.WithTimeout(r.Context(), 2*s.opTimeout)
	defer cancel()
	// The value is always read by the grant's pinned UUIDs: a name in the
	// reference only selects the grant, and is never resolved again.
	for _, gr := range cands {
		value, err := s.runOp(ctx, "read", "--no-newline", "op://"+gr.VaultUUID+"/"+gr.ItemUUID+"/"+p.rest)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			opFailed(gr.ItemUUID)
			return
		}
		s.mu.RLock()
		reason := ""
		if s.states[gr.ID] == "name_changed" {
			reason = "name_changed"
		}
		s.mu.RUnlock()
		s.logAudit(auditLine{Group: gid, Ref: ref, ItemUUID: gr.ItemUUID, Result: "allowed", Reason: reason})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(value)
		return
	}
	// Nothing was read: either the field does not exist, or the granted item
	// itself is gone (deleted, perhaps recreated under a new UUID).
	gr := cands[0]
	_, err := s.itemInfo(ctx, gr.VaultUUID, gr.ItemUUID)
	switch {
	case errors.Is(err, errNotFound):
		s.logAudit(auditLine{Group: gid, Ref: ref, ItemUUID: gr.ItemUUID, Result: "denied", Reason: "needs_regrant"})
		http.Error(w, "re-grant needed: "+ref, http.StatusForbidden)
	case err != nil:
		opFailed(gr.ItemUUID)
	default:
		deny("not_found", gr.ItemUUID)
	}
}

func (s *server) handleAllowed(w http.ResponseWriter, gid string, g Group) {
	grants := g.Grants
	if grants == nil {
		grants = []Grant{}
	}
	s.logAudit(auditLine{Group: gid, Result: "allowed", Reason: "list"})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"group": gid, "grants": grants})
}

// maxRequestURI bounds the request line; a reference is at most 1024 bytes.
const maxRequestURI = 4096

// apiPaths are the only request targets op-gateway serves, compared with the raw
// request target so that encoded, doubled or dot segments never match.
var apiPaths = map[string]bool{"/healthz": true, "/v1/read": true, "/v1/allowed": true}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if len(r.RequestURI) > maxRequestURI {
		http.Error(w, "request URI too long", http.StatusRequestURITooLong)
		return
	}
	target, _, _ := strings.Cut(r.RequestURI, "?")
	// Read-only API only: GET, no body, no protocol upgrade, nothing to pass on.
	if r.Method != http.MethodGet || !apiPaths[target] || target != r.URL.Path ||
		r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Upgrade") != "" {
		// Audited, but never resolved: op does not run and no ref is recorded.
		gid, _, _ := s.authenticate(r)
		s.logAudit(auditLine{Group: gid, Request: r.Method + " " + target, Result: "denied", Reason: "forbidden"})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if target == "/healthz" {
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	gid, g, ok := s.authenticate(r)
	if !ok {
		s.logAudit(auditLine{Ref: r.URL.Query().Get("ref"), Result: "denied", Reason: "unauthenticated"})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if wait, ok := s.allow(gid); !ok {
		s.logAudit(auditLine{Group: gid, Ref: r.URL.Query().Get("ref"), Result: "denied", Reason: "rate_limited"})
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if target == "/v1/allowed" {
		s.handleAllowed(w, gid, g)
		return
	}
	s.handleRead(w, r, gid, g)
}

// bucket is one group's token bucket: rateLimit tokens, refilled continuously.
type bucket struct {
	tokens float64
	last   time.Time
}

// allow takes a token from the group's bucket, or says how long until one is free.
func (s *server) allow(gid string) (time.Duration, bool) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	b := s.buckets[gid]
	if b == nil {
		b = &bucket{tokens: s.rateLimit, last: now}
		s.buckets[gid] = b
	}
	perSec := s.rateLimit / 60
	b.tokens = math.Min(s.rateLimit, b.tokens+now.Sub(b.last).Seconds()*perSec)
	b.last = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) / perSec * float64(time.Second)), false
	}
	b.tokens--
	return 0, true
}

func selfSignedCert(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	logger := log.New(os.Stderr, "", 0)
	timeout, err := time.ParseDuration(env("OP_GATEWAY_OP_TIMEOUT", "15s"))
	if err != nil {
		logger.Fatalf("OP_GATEWAY_OP_TIMEOUT: %v", err)
	}
	poll, err := time.ParseDuration(env("OP_GATEWAY_POLL_INTERVAL", "1s"))
	if err != nil || poll <= 0 {
		logger.Fatalf("OP_GATEWAY_POLL_INTERVAL: invalid duration")
	}
	retry, err := time.ParseDuration(env("OP_GATEWAY_RETRY_INTERVAL", "30s"))
	if err != nil || retry <= 0 {
		logger.Fatalf("OP_GATEWAY_RETRY_INTERVAL: invalid duration")
	}
	recheck, err := time.ParseDuration(env("OP_GATEWAY_RECHECK_INTERVAL", "30s"))
	if err != nil || recheck <= 0 {
		logger.Fatalf("OP_GATEWAY_RECHECK_INTERVAL: invalid duration")
	}
	readTimeout, err := time.ParseDuration(env("OP_GATEWAY_READ_TIMEOUT", "5s"))
	if err != nil || readTimeout <= 0 {
		logger.Fatalf("OP_GATEWAY_READ_TIMEOUT: invalid duration")
	}
	vaultEvery, err := time.ParseDuration(env("OP_GATEWAY_VAULT_INTERVAL", "10s"))
	if err != nil || vaultEvery <= 0 {
		logger.Fatalf("OP_GATEWAY_VAULT_INTERVAL: invalid duration")
	}
	rate, err := strconv.Atoi(env("OP_GATEWAY_RATE_LIMIT", "60"))
	if err != nil || rate <= 0 {
		logger.Fatalf("OP_GATEWAY_RATE_LIMIT: must be a positive number of requests per minute")
	}
	s := &server{
		opBin:           env("OP_GATEWAY_OP_BIN", "op"),
		opTimeout:       timeout,
		audit:           json.NewEncoder(os.Stdout),
		logger:          logger,
		policyPath:      env("OP_GATEWAY_POLICY", "/policy/policy.json"),
		statusPath:      env("OP_GATEWAY_STATUS", "/state/status.json"),
		retryInterval:   retry,
		recheckInterval: recheck,
		vaultInterval:   vaultEvery,
		connectHost:     os.Getenv("OP_CONNECT_HOST"),
		connectToken:    os.Getenv("OP_CONNECT_TOKEN"),
		resolved:        map[string]*resolution{},
		rateLimit:       float64(rate),
		buckets:         map[string]*bucket{},
	}

	// The first load is synchronous, so the status file exists and pinned
	// grants are served once op-gateway listens. A policy that cannot be parsed,
	// or that has unsafe permissions, is reported in the status file and stops
	// op-gateway (fail closed); a missing one starts with nothing granted.
	// Lookups then run in the watcher.
	s.checkPolicy()
	s.resolveGrants(context.Background(), false)
	s.publish()
	if s.loadErr != nil && !errors.Is(s.loadErr, fs.ErrNotExist) {
		logger.Fatalf("refusing to start: %v", s.loadErr)
	}
	go s.watch(context.Background(), poll)

	var cert tls.Certificate
	if certFile, keyFile := os.Getenv("OP_GATEWAY_TLS_CERT"), os.Getenv("OP_GATEWAY_TLS_KEY"); certFile != "" && keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
	} else {
		cert, err = selfSignedCert(env("OP_GATEWAY_HOSTNAME", "op-gateway"))
	}
	if err != nil {
		logger.Fatalf("tls: %v", err)
	}

	ln, err := net.Listen("tcp", env("OP_GATEWAY_LISTEN", ":8443"))
	if err != nil {
		logger.Fatalf("listen: %v", err)
	}
	logger.Printf("op-gateway listening on %s", ln.Addr())
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: readTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      2*timeout + 10*time.Second, // handleRead caps its op calls at 2*timeout
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ErrorLog:          logger,
	}
	logger.Fatal(srv.ServeTLS(ln, "", ""))
}
