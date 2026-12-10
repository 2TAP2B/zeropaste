// zeropaste - zero-knowledge paste sharing in a single binary.
// Server stores only ciphertext; the AES-256-GCM key lives in the URL fragment.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	rdebug "runtime/debug"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const maxData = 64 << 10 // ciphertext cap; text/passwords/snippets only

// file-phase caps: env-tunable byte counts (raw integers, e.g. 2147483648).
var (
	maxBlobBytes  int64 = 2 << 30 // 2 GiB per share (whole-file in-memory encryption bound)
	chunkBytes    int64 = 8 << 20 // 8 MiB per chunk PUT / range GET
	burnWindowSec int64 = 30      // bundle burn: grace window after meta read (protocol needs it to finish downloading)
	// ponytail: a free-space floor, not a quota - anonymous creates stop
	// (507) before the disk is full so identity/inbox/meta writes and the OS
	// keep room; one uploader can still use everything above the floor.
	minFreeBytes int64 = 512 << 20
)

//go:embed web/index.html
var indexHTML []byte

//go:embed web/assets
var assetFS embed.FS

// footVer carries the release the running binary was built from: docker and
// nix builds stamp it with `-X main.version` (their build contexts carry no
// .git, so the VCS stamp cannot survive the copy), plain source builds leave
// it empty and fall back to the tag/revision git bakes into buildinfo.
var (
	version string // stamp target: -X main.version=<tag>
	footVer string // resolved once at startup, injected into / by serveIndex
)

func resolveFootVer() string {
	if version != "" {
		return html.EscapeString(version)
	}
	var tag, rev string
	if bi, ok := rdebug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.tag":
				tag = s.Value
			case "vcs.revision":
				rev = s.Value
			}
		}
	}
	switch {
	case tag != "":
		return html.EscapeString(tag)
	case len(rev) >= 7:
		return rev[:7]
	default:
		return "dev"
	}
}

// ---- reverse share inbox: data/inboxes/<slug>.json, one file per drop ----
// 0600 like everything else. The inbox is METADATA (ids, sizes, expiry): file
// contents are normal encrypted bundles uploaded through the standard upload
// endpoints with the share key riding the upload link fragment (or derived
// from the passphrase), so the zero-knowledge contract holds unchanged. The
// drop link is the upload capability: a session bound to a proven, live
// inbox at init passes any paste-access mode, and finish registers it here.

type inboxItem struct {
	ID      string `json:"id"`
	Size    int64  `json:"size"`
	Created int64  `json:"created"`
}

type inbox struct {
	Slug      string      `json:"slug"`
	Owner     string      `json:"owner"`
	MaxSize   int64       `json:"maxSize"`
	Expires   int64       `json:"expires"`
	Created   int64       `json:"created"`
	Salt      string      `json:"salt,omitempty"`      // set → passphrase uplink: senders derive from salt + passphrase
	Check     string      `json:"check,omitempty"`     // sealed verifier so senders detect a wrong passphrase
	ProofHash string      `json:"proofHash,omitempty"` // drop proof, hashed again - see proves
	Uploads   []inboxItem `json:"uploads"`
}

// proofHash: what an inbox stores of a drop proof - one more SHA-256, so the
// file never holds anything a sender could present
func proofHash(proof []byte) string {
	sum := sha256.Sum256(proof)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// proves: does an upload hold this drop link? The sender's proof is SHA-256
// over the uplink key bytes (fragment key or passphrase-derived), which only
// the intact link or the passphrase yields; neither key nor proof rests here.
// ponytail: inboxes created before the drop proof carry no hash and accept
// any sender until they expire (MAX_TTL_DAYS bounds that window).
func (bi *inbox) proves(proof string) bool {
	if bi.ProofHash == "" {
		return true
	}
	raw, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(proofHash(raw)), []byte(bi.ProofHash)) == 1
}

func inboxesAttachment(dir string) string {
	return filepath.Join(dir, "inboxes")
}

func validSlug(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func loadInbox(dir, slug string) *inbox {
	b, err := os.ReadFile(filepath.Join(inboxesAttachment(dir), slug+".json"))
	if err != nil {
		return nil
	}
	var bi inbox
	if json.Unmarshal(b, &bi) != nil {
		return nil
	}
	return &bi
}

func saveInbox(dir string, bi *inbox) error {
	p := filepath.Join(inboxesAttachment(dir), bi.Slug+".json")
	b, _ := json.Marshal(bi)
	return os.WriteFile(p, b, 0o600)
}

// boundInbox: the inbox a drop-link upload session was bound to at init,
// still live and still the same one - slugs are global, so a deleted and
// recreated slug must not capture an in-flight upload.
func boundInbox(dir string, u uprec) *inbox {
	if !validSlug(u.Inbox) {
		return nil
	}
	bi := loadInbox(dir, u.Inbox)
	if bi == nil || bi.Created != u.InboxAt || bi.Expires < time.Now().Unix() {
		return nil
	}
	return bi
}

var errNoInbox = errors.New("no such reverse share")

// addArrival registers a finished drop-link upload with its inbox, under the
// inbox lock: concurrent senders must not drop each other's rows, and an
// owner delete that won the lock must not be undone.
func (s *sessions) addArrival(dir string, u uprec, id string) error {
	s.inboxMu.Lock()
	defer s.inboxMu.Unlock()
	bi := boundInbox(dir, u)
	if bi == nil {
		return errNoInbox
	}
	bi.Uploads = append(bi.Uploads, inboxItem{ID: id, Size: u.Len, Created: time.Now().Unix()})
	return saveInbox(dir, bi)
}

// rshareCreate: POST /api/rshare (session required). Body {slug, ttl, maxSize,
// salt?, check?, proof}. The uplink key is generated client-side and lives in
// the uplink fragment (or derives from the passphrase); the drop proof's hash
// lets senders without an account upload into this inbox only.
func (s *sessions) rshareCreate(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := s.identFrom(r)
		if i == nil {
			httpError(w, 401, "sign in to create a reverse share")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var q struct {
			Slug    string `json:"slug"`
			TTL     string `json:"ttl"`
			MaxSize int64  `json:"maxSize"`
			Salt    string `json:"salt"`  // optional: passphrase uplink (server stores the public salt only)
			Check   string `json:"check"` // optional: sealed verifier, must pair with salt
			Proof   string `json:"proof"` // drop proof: SHA-256 over the uplink key bytes (see inbox.proves)
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			httpError(w, 400, "invalid request body")
			return
		}
		if !validSlug(q.Slug) {
			httpError(w, 400, "slug must be 3-32 chars: a-z, 0-9, '-' or '_'")
			return
		}
		if q.Salt != "" {
			b, err := base64.RawURLEncoding.DecodeString(q.Salt)
			if err != nil || len(b) < 8 || len(b) > 32 {
				httpError(w, 400, "salt must be 8-32 raw bytes, base64url")
				return
			}
			cb, err := base64.RawURLEncoding.DecodeString(q.Check)
			if err != nil || len(cb) < 12+16 { // iv + tag of the sealed verifier
				httpError(w, 400, "check verifier missing or malformed")
				return
			}
		} else if q.Check != "" {
			httpError(w, 400, "check verifier requires salt")
			return
		}
		proof, err := base64.RawURLEncoding.DecodeString(q.Proof)
		if err != nil || len(proof) != sha256.Size {
			httpError(w, 400, "drop proof missing or malformed")
			return
		}
		ttl, ok := parseTTL(q.TTL)
		if !ok || ttl < time.Minute || ttl > time.Duration(cfgMaxTTL())*24*time.Hour {
			httpError(w, 400, fmt.Sprintf("ttl must be between 1 minute and %d days", cfgMaxTTL()))
			return
		}
		if q.MaxSize < 1 || q.MaxSize > cfgMaxUpload() {
			httpError(w, 400, fmt.Sprintf("max file size out of range (1 to %d bytes)", cfgMaxUpload()))
			return
		}
		att := inboxesAttachment(dir)
		if err := os.MkdirAll(att, 0o700); err != nil {
			log.Print(err)
			httpError(w, 500, "could not open inbox area")
			return
		}
		if cfgMaxShares() > 0 && int64(s.inboxesOwned(dir, i.ID)) >= cfgMaxShares() {
			httpError(w, 403, "share limit reached for this account")
			return
		}
		bi := inbox{Slug: q.Slug, Owner: i.ID, MaxSize: q.MaxSize, Expires: time.Now().Add(ttl).Unix(), Created: time.Now().Unix(), Salt: q.Salt, Check: q.Check, ProofHash: proofHash(proof), Uploads: []inboxItem{}}
		b, _ := json.Marshal(&bi)
		// slugs are globally unique across owners: O_EXCL turns a racing
		// creator into 409 instead of one silently overwriting the other
		p := filepath.Join(att, q.Slug+".json")
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if os.IsExist(err) {
			httpError(w, 409, "that slug is already taken")
			return
		}
		if err != nil {
			log.Print(err)
			httpError(w, 500, "could not store reverse share")
			return
		}
		_, werr := f.Write(b)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			log.Print(werr)
			httpError(w, 500, "could not store reverse share")
			return
		}
		respond(w, 200, map[string]any{"slug": bi.Slug})
	}
}

// inboxesOwned: how many inbox files carry this owner. Small dir, small store.
func (s *sessions) inboxesOwned(dir, owner string) int {
	ents, err := os.ReadDir(inboxesAttachment(dir))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if bi := loadInbox(dir, strings.TrimSuffix(e.Name(), ".json")); bi != nil && bi.Owner == owner {
			n++
		}
	}
	return n
}

// rshareList: GET /api/rshares (session) - the owner's live inbox rows.
func rshareList(dir string, s *sessions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := s.identFrom(r)
		if i == nil {
			respond(w, 200, []any{})
			return
		}
		now := time.Now().Unix()
		out := []any{}
		ents, err := os.ReadDir(inboxesAttachment(dir))
		if err != nil {
			respond(w, 200, out)
			return
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			bi := loadInbox(dir, strings.TrimSuffix(e.Name(), ".json"))
			if bi == nil || bi.Owner != i.ID {
				continue
			}
			if bi.Expires < now { // self-prune gone/expired rows
				os.Remove(filepath.Join(inboxesAttachment(dir), e.Name()))
				continue
			}
			total := int64(0)
			for _, u := range bi.Uploads {
				total += u.Size
			}
			out = append(out, map[string]any{"slug": bi.Slug, "maxSize": bi.MaxSize, "expires": bi.Expires, "uploads": len(bi.Uploads), "bytes": total, "items": bi.Uploads, "pass": bi.Salt != ""})
		}
		respond(w, 200, out)
	}
}

// rshareMeta: GET /api/rshare/{slug} (public, sender page). The upload page
// needs only the constraints - never the owner, inventory or keys.
func rshareMeta(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !validSlug(slug) { // sole traversal gate before loadInbox joins the path
			httpError(w, 404, "no such reverse share")
			return
		}
		bi := loadInbox(dir, slug)
		if bi == nil || bi.Expires < time.Now().Unix() {
			httpError(w, 404, "no such reverse share")
			return
		}
		respond(w, 200, map[string]any{"maxSize": bi.MaxSize, "expires": bi.Expires, "salt": bi.Salt, "check": bi.Check})
	}
}

// rshareDelete: DELETE /api/rshare/{slug} (owner via session). Deletes the
// inbox AND its stored uploads (files + blobs): the owner holds the share key
// and asked to be done.
func rshareDelete(dir string, s *sessions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := s.identFrom(r)
		if i == nil { // same answer as the other session-gated owner routes
			httpError(w, 401, "sign in to manage reverse shares")
			return
		}
		slug := r.PathValue("slug")
		if !validSlug(slug) { // sole traversal gate before loadInbox joins the path
			httpError(w, 404, "no such reverse share")
			return
		}
		s.inboxMu.Lock() // a racing sender registration must not re-save a deleted inbox
		defer s.inboxMu.Unlock()
		bi := loadInbox(dir, slug)
		if bi == nil || bi.Owner != i.ID {
			httpError(w, 404, "no such reverse share")
			return
		}
		for _, u := range bi.Uploads {
			os.Remove(filepath.Join(dir, u.ID+".json"))
			os.Remove(filepath.Join(dir, u.ID+".blob"))
		}
		os.Remove(filepath.Join(inboxesAttachment(dir), slug+".json"))
		respond(w, 200, map[string]bool{"ok": true})
	}
}

// parseTTL accepts free-form burn times: "10m", "10 min", "6h", "1d", "30 days".
// Shape only; the range check (1 minute .. MAX_TTL_DAYS) happens at the call
// site so operators can tune the ceiling via env.
func parseTTL(s string) (time.Duration, bool) {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if s == "" {
		return 0, false
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i == len(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s[:i])
	if err != nil || n <= 0 {
		return 0, false
	}
	switch s[i:] {
	case "m", "min", "mins", "minute", "minutes":
		return time.Duration(n) * time.Minute, true
	case "h", "hr", "hrs", "hour", "hours":
		return time.Duration(n) * time.Hour, true
	case "d", "day", "days":
		return time.Duration(n) * 24 * time.Hour, true
	default:
		return 0, false
	}
}

type paste struct {
	Data    string `json:"data"`           // base64url(iv || AES-GCM ciphertext), encrypted in the browser - PLAINTEXT for public pastes
	Salt    string `json:"salt,omitempty"` // base64url PBKDF2 salt, present when passphrase-protected
	HL      bool   `json:"hl,omitempty"`   // syntax highlighting requested
	Burn    bool   `json:"burn"`           // delete after first fetch (immediately unless passphrase-protected)
	Expires int64  `json:"expires"`
	Len     int64  `json:"len,omitempty"`    // blob sizes: ciphertext length; presence switches the reader to file mode
	Views   int64  `json:"views,omitempty"`  // opens counter (aggregate only - no IPs, no request logs)
	Public  bool   `json:"public,omitempty"` // opt-in public paste: plaintext at rest by explicit creator choice, link-only, no fragment
}

// envBytes parses a raw byte count (plain integer) with hard clamps.
func envBytes(name string, def, min, max int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < min || n > max {
		log.Fatalf("%s: bad value %q (want %d..%d bytes)", name, v, min, max)
	}
	return n
}

// Env-parsed feature switches; defaults keep today's behavior.
// USER_ACCOUNTS=false   → the identity subsystem is off entirely (no
//
//	registration, sign-in, dashboard rows; client hides
//	the account UI). /api/me always answers with the flag.
//
// USER_REGISTRATION=false → first-user bootstrap: registration works until one
//
//	identity exists, then closes like REG_OPEN=false.
//
// MAX_TTL_DAYS           → parseTTL ceiling in days (default 30).
// MAX_SHARES_PER_ACCOUNT → active share rows per identity, 0 = unlimited.
var (
	accountsOn   bool
	regFirstOnly bool
	maxTTL       int64 // days
	maxShares    int64
)

func envBool(name string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		log.Fatalf("%s: %q invalid, want true/false", name, v)
	}
	return b
}

func envInt(name string, def, min, max int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < min || n > max {
		log.Fatalf("%s: bad value %q (want %d..%d)", name, v, min, max)
	}
	return n
}

func init() {
	accountsOn = envBool("USER_ACCOUNTS", true)
	regFirstOnly = !envBool("USER_REGISTRATION", true)
	maxTTL = envInt("MAX_TTL_DAYS", 30, 1, 366)
	maxShares = envInt("MAX_SHARES_PER_ACCOUNT", 0, 0, 100000)
}

// ---- admin config: data/config.json (0600), managed from the dash ----
// Every compose/env knob except USER_ACCOUNTS and SESSION_SECRET lives here.
// Precedence per knob: file > process env > built-in default, resolved ONCE
// at boot (loadConfig runs before main() derives the env-layered globals) -
// the admin PUT only persists and re-serves the view; effective values stay
// frozen until the apply-restart reloads the file, so in-flight chunked
// uploads and gate closures never see a mid-session knob change. USER_ACCOUNTS
// stays env-only on purpose: it decides whether an admin surface can even
// authenticate (route registration at build()) and must not hide its own
// door; SESSION_SECRET stays in the key file, secrets do not belong in a
// UI-editable document. `restartNeeded` in the view is the knob-by-knob diff
// between the file and the running values.
type adminCfg struct {
	CreateKey        *string `json:"createKey,omitempty"`    // paste-gate passphrase; "" clears it
	PasteAccess      *string `json:"pasteAccess,omitempty"`  // exclusive: "open" | "passphrase" | "members"
	Registration     *string `json:"registration,omitempty"` // exclusive: "open" | "first" | "invite"
	RegOpen          *bool   `json:"regOpen,omitempty"`      // pre-0.12.1 encoding - migrated to Registration
	PublicPastes     *bool   `json:"publicPastes,omitempty"`
	UserRegistration *bool   `json:"userRegistration,omitempty"` // true = first-user bootstrap stays on
	MaxTtlDays       *int64  `json:"maxTtlDays,omitempty"`
	MaxShares        *int64  `json:"maxShares,omitempty"`
	MaxUpload        *int64  `json:"maxUpload,omitempty"` // bytes
	Chunk            *int64  `json:"chunk,omitempty"`     // bytes, must stay <= effective MAX_UPLOAD
	Locked           *bool   `json:"locked,omitempty"`    // pre-0.12.1 encoding - migrated to PasteAccess
}

var (
	cfgPath    string                   // <dataDir>/config.json, set by loadConfig
	cfgHold    atomic.Pointer[adminCfg] // boot layer: what THIS process enforces (frozen until restart)
	cfgPending atomic.Pointer[adminCfg] // file layer: what the next boot will enforce
)

func loadConfig(dir string) {
	cfgPath = filepath.Join(dir, "config.json")
	p := &adminCfg{}
	if b, err := os.ReadFile(cfgPath); err == nil {
		if json.Unmarshal(b, p) != nil {
			log.Fatalf("%s: corrupt admin config", cfgPath)
		}
	} else if !os.IsNotExist(err) {
		log.Fatalf("admin config: %s", err)
	}
	// cross-field sanity for the file layer alone; main() re-checks the
	// effective pair after layering env on top
	if p.Chunk != nil && p.MaxUpload != nil && *p.Chunk > *p.MaxUpload {
		log.Fatalf("%s: chunk above maxUpload", cfgPath)
	}
	cfgHold.Store(p)    // this boot enforces the file as loaded; frozen afterwards
	cfgPending.Store(p) // view layer: tracks later adminPut writes
}

// cfg*: effective value = file pointer ?? boot layer (env-derived global,
// captured in init()/main()). The env layer is boot-frozen by design: under
// compose the process env never changes mid-life, and a live edit belongs to
// the file that wins on the next boot. adminPut updates cfgPending and the
// file only - cfgHold stays put until the apply-restart re-runs loadConfig.
func cfgCreateKey(boot string) string {
	if f := cfgHold.Load().CreateKey; f != nil {
		return *f
	}
	return boot
}
func cfgMaxTTL() int64 {
	if f := cfgHold.Load().MaxTtlDays; f != nil {
		return *f
	}
	return maxTTL
}
func cfgMaxShares() int64 {
	if f := cfgHold.Load().MaxShares; f != nil {
		return *f
	}
	return maxShares
}
func cfgMaxUpload() int64 {
	if f := cfgHold.Load().MaxUpload; f != nil {
		return *f
	}
	return maxBlobBytes
}
func cfgChunk() int64 {
	if f := cfgHold.Load().Chunk; f != nil {
		return *f
	}
	return chunkBytes
}

// cfgPasteAccess: the exclusive paste-access mode the RUNNING process enforces.
// Resolution: file pasteAccess > legacy file encodings (locked, createKey) >
// env CREATE_KEY > env LOCKED > open. v0.12.1 folded the old createKey-gate +
// locked double-gate into one exclusive choice; the legacy fields stay valid
// on disk so old config files migrate without an admin visit.
func pasteAccessFrom(c *adminCfg, bootKey string) string {
	if f := c.PasteAccess; f != nil {
		switch *f {
		case "open", "passphrase", "members":
			return *f
		}
		return "open" // belt: adminPut rejects anything else before it persists
	}
	// legacy encodings: resolve each old knob exactly as the per-knob code did
	// (file entry beats its env), then the stricter gate wins the exclusive
	// choice - members over passphrase over open.
	members := false
	if f := c.Locked; f != nil {
		members = *f
	} else {
		members = envBool("LOCKED", false)
	}
	if members {
		return "members"
	}
	gated := bootKey != ""
	if f := c.CreateKey; f != nil {
		gated = *f != "" // an explicit file clear beats the env layer
	}
	if gated {
		return "passphrase"
	}
	return "open"
}

func cfgPasteAccess() string {
	return pasteAccessFrom(cfgHold.Load(), os.Getenv("CREATE_KEY"))
}

// cfgGateOn: the passphrase pre-screen guards the create lane only in
// passphrase mode with a non-empty key - members mode authenticates by
// session, open mode by nothing.
func cfgGateOn(bootKey string) bool {
	return pasteAccessFrom(cfgHold.Load(), bootKey) == "passphrase" && cfgCreateKey(bootKey) != ""
}

func cfgLocked() bool {
	return cfgPasteAccess() == "members"
}

// ---- invites: data/invites/<token>.json - registration links an admin
// hands out. A locked instance (env LOCKED / admin knob, v0.11) only lets
// passkey identities into the compose lane; a fresh identity registers with
// a valid, un-burned invite token (validated at begin, re-validated and
// consumed at finish so a revoked or exhausted link cannot complete
// mid-ceremony). Reads stay open: locking is a compose-lane posture, the
// share-link contract never depends on having an account.
type invite struct {
	Token   string `json:"token"`
	Created int64  `json:"created"`
	MaxUses int64  `json:"maxUses"`
	Uses    int64  `json:"uses"`
}

func invitesDir(dir string) string { return filepath.Join(dir, "invites") }

func validInviteToken(t string) bool {
	if len(t) != 22 {
		return false
	}
	for _, c := range t {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func loadInvite(dir, token string) (*invite, bool) {
	b, err := os.ReadFile(filepath.Join(invitesDir(dir), token+".json"))
	if err != nil {
		return nil, false
	}
	var inv invite
	if json.Unmarshal(b, &inv) != nil || inv.Token != token {
		return nil, false
	}
	return &inv, true
}

func saveInvite(dir string, inv *invite) error {
	if err := os.MkdirAll(invitesDir(dir), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(inv)
	return os.WriteFile(filepath.Join(invitesDir(dir), inv.Token+".json"), b, 0o600)
}

// inviteGate: registration allowed when it is open, or when the presented
// token is a live invite; used at begin (validate) and finish (re-validate).
func (s *sessions) inviteGate(token string) (bool, string) {
	if registrationOpen(s.identCount()) {
		return true, ""
	}
	if token == "" {
		return false, "passkey registration is closed on this instance"
	}
	if !validInviteToken(token) {
		return false, "this invite link is malformed"
	}
	inv, found := loadInvite(s.dir, token)
	if !found || inv.Uses >= inv.MaxUses {
		return false, "this invite link is no longer valid"
	}
	return true, ""
}

// inviteConsume: bump uses; the file dies when the last use is burned.
func (s *sessions) inviteConsume(token string) {
	inv, found := loadInvite(s.dir, token)
	if !found {
		return
	}
	inv.Uses++
	if inv.Uses >= inv.MaxUses {
		_ = os.Remove(filepath.Join(invitesDir(s.dir), token+".json"))
		return
	}
	_ = saveInvite(s.dir, inv)
}

// source of truth for the UI chip: file beats env beats default
var cfgJSONKey = map[string]string{ // env knob name -> config.json field
	"CREATE_KEY": "createKey", "PASTE_ACCESS": "pasteAccess", "REGISTRATION": "registration",
	"REG_OPEN": "regOpen", "LOCKED": "locked", "USER_REGISTRATION": "userRegistration",
	"PUBLIC_PASTES":          "publicPastes",
	"MAX_TTL_DAYS":           "maxTtlDays",
	"MAX_SHARES_PER_ACCOUNT": "maxShares", "MAX_UPLOAD": "maxUpload", "CHUNK": "chunk",
}

// cfgJSONLegacy: pre-0.12.1 file encodings the choice knobs also resolve from
// (checked after the primary key, before the env layer)
var cfgJSONLegacy = map[string][]string{
	"PASTE_ACCESS": {"locked", "createKey"},
	"REGISTRATION": {"regOpen", "userRegistration"},
}

func cfgSource(name string) string {
	if data, err := os.ReadFile(cfgPath); err == nil {
		var probe map[string]json.RawMessage
		if json.Unmarshal(data, &probe) == nil {
			if _, ok := probe[cfgJSONKey[name]]; ok {
				return "file"
			}
			for _, legacy := range cfgJSONLegacy[name] { // pre-0.12.1 encodings still own the file layer
				if _, ok := probe[legacy]; ok {
					return "file"
				}
			}
		}
	}
	if os.Getenv(name) != "" {
		return "env"
	}
	return "default"
}

func main() {
	footVer = resolveFootVer() // one shot, before the server accepts anything
	dataDir := flag.String("data", "data", "directory for stored ciphertexts")
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	flag.Parse()

	loadConfig(*dataDir) // file layer wins over env on the next boot; frozen til then

	maxBlobBytes = envBytes("MAX_UPLOAD", 100<<20, 1<<20, 64<<30) // total ciphertext per share
	chunkBytes = envBytes("CHUNK", chunkBytes, 64<<10, 64<<20)
	if cfgMaxUpload() < cfgChunk() { // boot-effective pair, file layer included
		log.Fatal("MAX_UPLOAD below CHUNK")
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	go janitor(*dataDir)

	// create-gate: presence of CREATE_KEY requires a bearer passphrase on POST
	// /api/paste. Reads and DELETEs stay open - the link is the capability.
	createKey := os.Getenv("CREATE_KEY")
	if createKey != "" {
		log.Print("zeropaste: create-gate enabled")
	}

	log.Printf("zeropaste: listening on http://%s (data dir %s, blob cap %d, chunk %d)", *addr, *dataDir, cfgMaxUpload(), cfgChunk())
	srv := &http.Server{
		Addr:              *addr,
		Handler:           build(*dataDir, createKey),
		ReadHeaderTimeout: 10 * time.Second, // slowloris
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	// graceful drain: finish in-flight creates on SIGTERM/SIGINT (docker stop)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// admin apply: same drain shape as SIGTERM, then a clean exit so the
	// deployment's restart policy (compose unless-stopped, systemd always)
	// brings back an instance with the freshly written config file
	restartServer = func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Print(err)
		}
		log.Print("zeropaste: admin-requested restart, exiting")
		os.Exit(0)
	}
	go func() { _ = srv.ListenAndServe() }()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Print(err)
	}
}

func build(dir, createKey string) http.Handler {
	hf := func(fn func(http.ResponseWriter, *http.Request)) http.Handler { return http.HandlerFunc(fn) }
	if footVer == "" {
		footVer = resolveFootVer() // test path; production main() resolves before listen
	}
	loadConfig(dir)      // admin file layer; production main() already loaded it - reload is idempotent and re-binds bootSnap to this dir
	rl := newLimiter(30) // pastes per IP per minute
	sess := newSessions(dir)
	owns := newShareIndex(dir, sess)
	ensureAdmin(sess) // first identity owns the box; legacy instances promote their oldest file
	cer := newCeremony()
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", secure(hf(healthz)))
	mux.Handle("GET /api/gate", secure(hf(gateStatus(createKey))))
	mux.Handle("POST /api/gate", secure(rl.guard(hf(gateVerify(createKey)))))
	mux.Handle("GET /", secure(hf(serveIndex)))
	mux.Handle("GET /p/", secure(hf(serveIndex))) // SPA route, id parsed client-side
	mux.Handle("POST /api/paste", secure(rl.guard(hf(create(dir, createKey, owns)))))
	mux.Handle("GET /api/paste/{id}", secure(hf(readAPI(dir))))
	mux.Handle("GET /api/paste/{id}/blob", secure(hf(readBlob(dir))))
	mux.Handle("DELETE /api/paste/{id}", secure(hf(deleteAPI(dir, owns))))
	mux.Handle("POST /api/uploads", secure(rl.guard(hf(uploadInit(dir, createKey, owns)))))
	mux.Handle("PUT /api/uploads/{id}/{n}", secure(hf(uploadChunk(dir, createKey, owns))))
	mux.Handle("DELETE /api/uploads/{id}", secure(hf(uploadAbort(dir))))
	mux.Handle("POST /api/uploads/{id}/finish", secure(rl.guard(hf(uploadFinish(dir, createKey, owns)))))
	mux.Handle("GET /assets/", secure(assets()))
	// phase-2 identity (passkeys) + active-share dashboard. USER_ACCOUNTS=false
	// drops the ceremony routes entirely (404 for any client that still calls
	// them) while /api/me stays up to carry the accounts=false flag.
	mux.Handle("GET /api/me", secure(hf(me(sess))))
	if accountsOn {
		mux.Handle("POST /api/identity/register/begin", secure(rl.guard(hf(sess.registerBegin(cer)))))
		mux.Handle("POST /api/identity/register/finish", secure(rl.guard(hf(sess.registerFinish(cer, owns)))))
		mux.Handle("POST /api/identity/login/begin", secure(rl.guard(hf(sess.loginBegin(cer)))))
		mux.Handle("POST /api/identity/login/finish", secure(rl.guard(hf(sess.loginFinish(cer)))))
		mux.Handle("POST /api/identity/logout", secure(hf(sess.logout())))
		mux.Handle("POST /api/identity/name", secure(rl.guard(hf(sess.identityName()))))
		mux.Handle("GET /api/shares", secure(hf(owns.list())))
		// reverse shares: setup/list/delete are owner-only (session); the
		// sender-facing meta stays registered even when accounts are later
		// disabled - live drop links keep working (their uploads ride the
		// standard upload routes, bound to the inbox)
		mux.Handle("POST /api/rshare", secure(rl.guard(hf(sess.rshareCreate(dir)))))
		mux.Handle("GET /api/rshares", secure(hf(rshareList(dir, sess))))
		mux.Handle("DELETE /api/rshare/{slug}", secure(hf(rshareDelete(dir, sess))))
		// admin tab: session-gated handlers check the identity again; apply
		// drains the process so the deployment's restart policy reloads config
		mux.Handle("GET /api/admin/config", secure(rl.guard(adminGet(createKey, sess))))
		mux.Handle("PUT /api/admin/config", secure(rl.guard(adminPut(createKey, sess))))
		mux.Handle("POST /api/admin/apply", secure(rl.guard(adminApply(sess))))
		mux.Handle("GET /api/admin/identities", secure(adminIdentitiesList(sess)))
		mux.Handle("PUT /api/admin/identities/{id}", secure(adminIdentityPromote(sess)))
		// invites (v0.11): admin-minted registration links for locked instances
		mux.Handle("POST /api/admin/invites", secure(rl.guard(adminInviteCreate(sess))))
		mux.Handle("GET /api/admin/invites", secure(adminInvitesList(sess)))
		mux.Handle("DELETE /api/admin/invites/{token}", secure(adminInviteDelete(sess)))
	}
	mux.Handle("GET /api/rshare/{slug}", secure(hf(rshareMeta(dir)))) // public: sender page header
	mux.Handle("GET /dash", secure(hf(serveIndex)))                   // dashboard SPA route
	mux.Handle("GET /r/", secure(hf(serveIndex)))                     // reverse-upload SPA route, slug parsed client-side
	// CSRF: cookie-authenticated POSTs must not ride a cross-origin or
	// same-site (sibling subdomain) form; requests without Sec-Fetch-Site and
	// Origin (curl, scripts) pass, safe methods always pass
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(secure(hf(func(w http.ResponseWriter, _ *http.Request) {
		httpError(w, 403, "cross-origin request blocked")
	})))
	return cop.Handler(mux)
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Write([]byte("ok"))
}

// gateStatus lets the client render the gate screen immediately instead of
// discovering the gate through a failed submit. Boolean only - never expose
// the key or a hint of it.
func gateStatus(key string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		respond(w, 200, map[string]any{"enabled": cfgGateOn(key), "maxTtlDays": cfgMaxTTL(), "maxUpload": cfgMaxUpload(), "public": publicPastesOn(), "locked": cfgLocked()})
	}
}

// gateVerify validates a candidate site passphrase (Bearer header) with 204 on
// success / 401 on failure - lets the client unlock its gate screen up front.
func gateVerify(key string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		eff := cfgCreateKey(key)
		if eff == "" || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")), []byte(eff)) != 1 {
			httpError(w, 401, "authorization required")
			return
		}
		w.WriteHeader(204)
	}
}

// ---- admin endpoints: session-gated (small trusted friend group posture:
// every signed-in identity administers its instance; ponytail: no separate
// per-identity admin flag) ----

// restartServer: main() wires the graceful-drain+exit closure; nil in bare
// handler builds (tests stub their own)
var restartServer func()

var restarting atomic.Bool // single-flight: drains happen once per save+apply

// bootSnap is gone: "file layer differs from the running layer" is directly
// cfgPending vs cfgHold; a nil pending means no admin write happened yet in
// this process, so there is nothing to restart into.
func sameCfg(a, b *adminCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	ba, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(ba, bb)
}

// cfgView is the GET/PUT response shape: DRAFT values per knob - the pending
// file resolution (identical to the running one until a PUT differs) - plus
// the source chip (file > env > default; CREATE_KEY exposes a set flag, never
// the key) and restartNeeded, true exactly when the pending draft differs
// from what the running process enforces.
func cfgView(bootKey string) map[string]any {
	p := cfgPending.Load()
	if p == nil { // handler path always ran loadConfig first; belt for bare calls
		p = &adminCfg{}
	}
	intVal := func(fp *int64, boot int64) int64 {
		if fp != nil {
			return *fp
		}
		return boot
	}
	boolVal := func(fp *bool, boot bool) bool {
		if fp != nil {
			return *fp
		}
		return boot
	}
	all := []map[string]any{
		{"name": "CREATE_KEY", "kind": "secret", "source": cfgSource("CREATE_KEY"), "set": func() bool {
			if p.CreateKey != nil { // file entry, including an explicit "" (cleared)
				return *p.CreateKey != ""
			}
			return bootKey != "" // not in the file: the boot env layer decides
		}()},
		{"name": "PASTE_ACCESS", "kind": "choice", "source": cfgSource("PASTE_ACCESS"), "value": pasteAccessFrom(p, bootKey)},
		{"name": "REGISTRATION", "kind": "choice", "source": cfgSource("REGISTRATION"), "value": registrationFrom(p)},
		{"name": "PUBLIC_PASTES", "kind": "bool", "source": cfgSource("PUBLIC_PASTES"), "value": boolVal(p.PublicPastes, envBool("PUBLIC_PASTES", true))},
		{"name": "MAX_TTL_DAYS", "kind": "int", "source": cfgSource("MAX_TTL_DAYS"), "value": intVal(p.MaxTtlDays, maxTTL)},
		{"name": "MAX_SHARES_PER_ACCOUNT", "kind": "int", "source": cfgSource("MAX_SHARES_PER_ACCOUNT"), "value": intVal(p.MaxShares, maxShares)},
		{"name": "MAX_UPLOAD", "kind": "int", "source": cfgSource("MAX_UPLOAD"), "value": intVal(p.MaxUpload, maxBlobBytes)},
		{"name": "CHUNK", "kind": "int", "source": cfgSource("CHUNK"), "value": intVal(p.Chunk, chunkBytes)},
	}
	return map[string]any{
		"knobs":         all,
		"restartNeeded": !sameCfg(cfgHold.Load(), p),
	}
}

func adminAuth(sess *sessions, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := sess.identFrom(r)
		if i == nil || !i.Admin {
			httpError(w, 403, "admin needs an account")
			return
		}
		next(w, r)
	}
}

// ensureAdmin: the FIRST registered identity owns the instance. Identities
// predating the admin field carry no flag - promote the oldest file so an
// existing instance keeps its door; env ADMIN_ID names the admin explicitly
// and wins the pick. // ponytail: file mtime is last-write, so a heavily
// renamed identity can win the pick wrongly - the boot log names the
// promoted identity, and server-file access can always fix the JSON.
func ensureAdmin(sess *sessions) {
	idents := listIdentities(filepath.Join(sess.dir, "identities"))
	for _, i := range idents {
		if i.Admin {
			return
		}
	}
	if want := strings.TrimSpace(os.Getenv("ADMIN_ID")); want != "" {
		for _, i := range idents {
			if i.ID == want {
				i.Admin = true
				if err := sess.saveIdentity(i); err != nil {
					log.Print(err)
					return
				}
				log.Printf("zeropaste: promoted %q to admin (ADMIN_ID)", i.Name)
				return
			}
		}
		log.Print("zeropaste: ADMIN_ID names no stored identity")
		return
	}
	var oldest *identity
	var oldestAt time.Time
	for _, i := range idents {
		fi, err := os.Stat(filepath.Join(sess.dir, "identities", i.ID+".json"))
		if err != nil {
			continue
		}
		if oldest == nil || fi.ModTime().Before(oldestAt) {
			oldest, oldestAt = i, fi.ModTime()
		}
	}
	if oldest == nil {
		return // no identities yet: the first registration becomes admin
	}
	oldest.Admin = true
	if err := sess.saveIdentity(oldest); err != nil {
		log.Print(err)
		return
	}
	log.Printf("zeropaste: no admin found - promoted %q (oldest identity); set ADMIN_ID to pick a different one", oldest.Name)
}

func adminGet(bootKey string, sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, 200, cfgView(bootKey))
	})
}

// adminPut: patch semantics - PRESENT fields replace the file entry (createKey
// "" clears), ABSENT fields are left untouched (a typed-but-blank createKey
// input never wipes an existing gate key). Validation is all-or-nothing: the
// file keeps the previous bytes on any failure.
func adminPut(bootKey string, sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields() // typos and env-only knobs (USER_ACCOUNTS) must not become file entries
		var patch adminCfg
		if err := dec.Decode(&patch); err != nil {
			httpError(w, 400, "bad admin config request")
			return
		}
		next := adminCfg{}
		if p := cfgPending.Load(); p != nil {
			next = *p // patch on top of the current file layer
		}
		if patch.CreateKey != nil {
			next.CreateKey = patch.CreateKey
		}
		if patch.PasteAccess != nil {
			switch *patch.PasteAccess {
			case "open", "passphrase", "members":
			default:
				httpError(w, 400, "pasteAccess must be open, passphrase or members")
				return
			}
			if *patch.PasteAccess == "passphrase" { // passphrase mode needs a key: the patch's, the file's, or the boot env's
				eff := bootKey
				if patch.CreateKey != nil {
					eff = *patch.CreateKey
				} else if next.CreateKey != nil {
					eff = *next.CreateKey
				}
				if eff == "" {
					httpError(w, 400, "passphrase mode needs a gate key")
					return
				}
			}
			next.PasteAccess = patch.PasteAccess
			next.Locked = nil // superseded encoding: the mode decides now
		}
		if patch.Registration != nil {
			switch *patch.Registration {
			case "open", "first", "invite":
			default:
				httpError(w, 400, "registration must be open, first or invite")
				return
			}
			next.Registration = patch.Registration
			next.RegOpen = nil // superseded encodings: the mode decides now
			next.UserRegistration = nil
		}
		if patch.PublicPastes != nil {
			next.PublicPastes = patch.PublicPastes
		}
		if patch.MaxTtlDays != nil {
			if *patch.MaxTtlDays < 1 || *patch.MaxTtlDays > 366 {
				httpError(w, 400, "maxTtlDays out of range (1..366)")
				return
			}
			next.MaxTtlDays = patch.MaxTtlDays
		}
		if patch.MaxShares != nil {
			if *patch.MaxShares < 0 || *patch.MaxShares > 100000 {
				httpError(w, 400, "maxShares out of range (0..100000)")
				return
			}
			next.MaxShares = patch.MaxShares
		}
		effMax, effChunk := cfgMaxUpload(), cfgChunk() // pair the next boot will enforce
		if patch.MaxUpload != nil {
			if *patch.MaxUpload < 1<<20 || *patch.MaxUpload > 64<<30 {
				httpError(w, 400, "maxUpload out of range (1 MiB..64 GiB)")
				return
			}
			effMax = *patch.MaxUpload
			next.MaxUpload = patch.MaxUpload
		}
		if patch.Chunk != nil {
			if *patch.Chunk < 64<<10 || *patch.Chunk > 64<<20 {
				httpError(w, 400, "chunk out of range (64 KiB..64 MiB)")
				return
			}
			effChunk = *patch.Chunk
			next.Chunk = patch.Chunk
		}
		if effChunk > effMax { // cross-field: validated against the merged pair
			httpError(w, 400, "chunk must stay at or below maxUpload")
			return
		}
		b, err := json.Marshal(&next)
		if err != nil {
			httpError(w, 500, "could not encode admin config")
			return
		}
		tmp := cfgPath + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store admin config")
			return
		}
		if err := os.Rename(tmp, cfgPath); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store admin config")
			return
		}
		cfgPending.Store(&next) // view layer only: the running knobs stay frozen til apply
		respond(w, 200, cfgView(bootKey))
	})
}

// ---- invites (v0.11): admin-minted registration links ----

// adminInviteCreate: POST {uses?} 1..100 (default 1) -> {token}; the
// client builds location.origin + /#invite=<token>
// ---- admin identities (v0.12.2): promote/demote in the config card ----

// adminIdentitiesList: the config card's accounts section renders one
// switch per stored identity (small friend-group store).
func adminIdentitiesList(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, _ *http.Request) {
		idents := listIdentities(filepath.Join(sess.dir, "identities"))
		rows := make([]map[string]any, 0, len(idents))
		for _, i := range idents {
			rows = append(rows, map[string]any{"id": i.ID, "name": i.Name, "admin": i.Admin})
		}
		respond(w, 200, map[string]any{"identities": rows})
	})
}

// adminIdentityPromote: PUT {admin: bool}. Demoting the last admin is
// rejected so the instance never loses its door; the demoted current user
// re-syncs their tab bar via /api/me on the next poll.
func adminIdentityPromote(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		raw, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil || len(raw) != 16 { // identity ids are b64url of 16 bytes
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var q struct {
			Admin bool `json:"admin"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			httpError(w, 400, "invalid request body")
			return
		}
		// guard + write under the store lock: two admins demoting each other
		// concurrently must not both pass the last-admin check
		sess.mu.Lock()
		defer sess.mu.Unlock()
		if caller := sess.identFrom(r); caller == nil || !caller.Admin { // demoted while this request waited
			httpError(w, 403, "admin needs an account")
			return
		}
		target := loadIdentity(filepath.Join(sess.dir, "identities"), id)
		if target == nil {
			http.NotFound(w, r)
			return
		}
		if target.Admin && !q.Admin {
			others := false
			for _, i := range listIdentities(filepath.Join(sess.dir, "identities")) {
				if i.ID != target.ID && i.Admin {
					others = true
					break
				}
			}
			if !others {
				httpError(w, 400, "keep at least one admin")
				return
			}
		}
		target.Admin = q.Admin
		if err := sess.saveIdentity(target); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store identity")
			return
		}
		respond(w, 200, map[string]any{"id": target.ID, "name": target.Name, "admin": target.Admin})
	})
}

func adminInviteCreate(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var q struct {
			Uses int64 `json:"uses"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q) // absent = single use
		if q.Uses == 0 {
			q.Uses = 1
		}
		if q.Uses < 0 || q.Uses > 100 {
			httpError(w, 400, "uses out of range (1..100)")
			return
		}
		inv := invite{Token: newSessionID(), Created: time.Now().Unix(), MaxUses: q.Uses}
		if err := saveInvite(sess.dir, &inv); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store invite")
			return
		}
		respond(w, 200, map[string]any{"token": inv.Token, "maxUses": inv.MaxUses})
	})
}

func adminInvitesList(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, _ *http.Request) {
		ents, err := os.ReadDir(invitesDir(sess.dir))
		if err != nil {
			respond(w, 200, map[string]any{"invites": []any{}})
			return
		}
		rows := make([]map[string]any, 0, len(ents))
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			inv, ok := loadInvite(sess.dir, strings.TrimSuffix(e.Name(), ".json"))
			if !ok {
				continue
			}
			rows = append(rows, map[string]any{"token": inv.Token, "uses": inv.Uses, "maxUses": inv.MaxUses, "created": inv.Created})
		}
		respond(w, 200, map[string]any{"invites": rows})
	})
}

func adminInviteDelete(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("token")
		if !validInviteToken(token) {
			http.NotFound(w, r)
			return
		}
		_ = os.Remove(filepath.Join(invitesDir(sess.dir), token+".json")) // idempotent
		respond(w, 200, map[string]bool{"ok": true})
	})
}

// adminApply: persist step happens through adminPut (or was skipped when
// only restarting); this hands the process a graceful drain + exit so the
// deployment's restart policy brings back a config-fresh instance.
func adminApply(sess *sessions) http.HandlerFunc {
	return adminAuth(sess, func(w http.ResponseWriter, _ *http.Request) {
		if restartServer == nil {
			httpError(w, 500, "restart unavailable on this install")
			return
		}
		if !restarting.CompareAndSwap(false, true) {
			httpError(w, 409, "restart already scheduled")
			return
		}
		respond(w, 200, map[string]bool{"ok": true})
		go func() {
			time.Sleep(300 * time.Millisecond) // let the response flush before the drain starts
			restartServer()
		}()
	})
}

// laneOpen: may this request use the create lane? Passphrase mode wants the
// site key as Bearer (401), members mode a signed-in identity (403), open
// mode lets everyone in. Uploads bound to a drop link skip it: the proven,
// live inbox is their capability (uploadInit binds it, finish re-checks).
func laneOpen(w http.ResponseWriter, r *http.Request, key string, owns *shareIndex) bool {
	if cfgGateOn(key) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(cfgCreateKey(key))) != 1 {
			httpError(w, 401, "authorization required")
			return false
		}
	}
	if cfgLocked() && owns.sess.identFrom(r) == nil { // v0.11: invite-only compose lane
		httpError(w, 403, "sign in to paste on this locked instance")
		return false
	}
	return true
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// ponytail: in-memory fixed-window limiter, correct for this single process;
// back it with a shared store only if zeropaste ever runs as multiple replicas.
// Client key: peers on loopback/private networks are treated as the reverse
// proxy and the LAST X-Forwarded-For entry (the one the proxy appended) names
// the client; a public peer is the client itself and its XFF is ignored. A
// proxy on a public IP therefore collapses all clients into its own bucket -
// stricter, never bypassable.
type limiter struct {
	mu    sync.Mutex
	hits  map[string]int
	limit int
	until time.Time
}

func newLimiter(limit int) *limiter {
	return &limiter{hits: make(map[string]int), limit: limit}
}

// clientKey: the bucket for a request. IPv6 keys are masked to the /64 - one
// client controls a whole /64, per-address buckets would be free rotation.
func clientKey(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsPrivate() {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			last := xff[len(xff)-1]
			last = last[strings.LastIndexByte(last, ',')+1:]
			if a, err := netip.ParseAddr(strings.TrimSpace(last)); err == nil {
				addr = a.Unmap().WithZone("")
			}
		}
	}
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func (l *limiter) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientKey(r)
		l.mu.Lock()
		now := time.Now()
		if now.After(l.until) {
			clear(l.hits)
			l.until = now.Add(time.Minute)
		}
		l.hits[ip]++
		ok := l.hits[ip] <= l.limit
		l.mu.Unlock()
		if !ok {
			httpError(w, 429, "too many pastes from your address, slow down")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/p/") && !validID(r.URL.Path[len("/p/"):]) {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/r/") && !validSlug(r.URL.Path[len("/r/"):]) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/" && !strings.HasPrefix(r.URL.Path, "/p/") && !strings.HasPrefix(r.URL.Path, "/r/") && r.URL.Path != "/dash" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// scrapers (Telegram outright rejects relative og:image) need an absolute
	// preview origin. There is deliberately no base-URL config - it is derived
	// per request from Host + scheme (the reverse proxy already reveals both)
	// and never stored or logged. A crafted Host only shapes a meta tag on the
	// attacker's own request; crawlers resolve the real domain via DNS.
	base := html.EscapeString(ogBaseURL(r))
	page := strings.ReplaceAll(string(indexHTML),
		`content="/assets/og.png"`,
		`content="`+base+`/assets/og.png"`)
	page = strings.Replace(page,
		`<meta property="og:image:alt" content="zeropaste - zero-knowledge pastes">`,
		`<meta property="og:image:alt" content="zeropaste - zero-knowledge pastes">`+"\n"+
			`<meta property="og:url" content="`+base+html.EscapeString(r.URL.Path)+`">`,
		1)
	// installed version in the footer: build startup stamped footVer (tag,
	// else short revision, else dev); pre-HTML-escaped
	page = strings.Replace(page,
		`<span id="footver">dev</span>`,
		`<span id="footver">`+footVer+`</span>`,
		1)
	w.Write([]byte(page))
}

// ogBaseURL mirrors the cookie Secure logic: direct TLS or the proxy's
// X-Forwarded-Proto; plain HTTP instances stay plain (previews only work for
// scrapers over HTTPS anyway, which is the deployment's TLS concern).
func ogBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func assets() http.Handler {
	sub, err := fs.Sub(assetFS, "web/assets")
	if err != nil {
		log.Fatal(err)
	}
	// explicit types: scratch containers carry no /etc/mime.types, so the
	// manifest and SVG must be mapped here or browsers reject them
	for ext, typ := range map[string]string{
		".svg":         "image/svg+xml",
		".webmanifest": "application/manifest+json",
	} {
		if err := mime.AddExtensionType(ext, typ); err != nil {
			log.Fatal(err)
		}
	}
	// no directory listings, only known files
	return http.StripPrefix("/assets/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "sw.js" {
			// the worker lives under /assets/ but must control the whole
			// origin, and it must revalidate each visit so a deploy swaps it
			w.Header().Set("Service-Worker-Allowed", "/")
			w.Header().Set("Cache-Control", "no-cache")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		}
		http.ServeFileFS(w, r, sub, r.URL.Path)
	}))
}

func create(dir, key string, owns *shareIndex) http.HandlerFunc {
	type req struct {
		Data   string `json:"data"`
		Salt   string `json:"salt"`
		TTL    string `json:"ttl"`
		HL     bool   `json:"hl"`
		Burn   bool   `json:"burn"`
		Public bool   `json:"public"`
		Slug   string `json:"slug"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if !laneOpen(w, r, key, owns) {
			return
		}
		var req req
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpError(w, 400, "invalid request body")
			return
		}
		ttl, ok := parseTTL(req.TTL)
		if !ok {
			httpError(w, 400, fmt.Sprintf("ttl must be a burn time like 10m, 6h or 1d (1 minute to %d days)", cfgMaxTTL()))
			return
		}
		if ttl < time.Minute || ttl > time.Duration(cfgMaxTTL())*24*time.Hour {
			httpError(w, 400, fmt.Sprintf("ttl must be between 1 minute and %d days", cfgMaxTTL()))
			return
		}
		if req.Public && !publicPastesOn() {
			httpError(w, 400, "public pastes are disabled on this instance")
			return
		}
		if req.Public {
			// accounts-only: a public paste carries the creator's identity row,
			// anonymous creation stays ciphertext-only
			if owns == nil || owns.sess.identFrom(r) == nil {
				httpError(w, 403, "sign in to create a public paste")
				return
			}
			if req.Salt != "" {
				httpError(w, 400, "public pastes cannot be passphrase-protected")
				return
			}
			if req.Slug != "" && !validID(req.Slug) {
				// the slug becomes the /p/ path segment, so it must satisfy the
				// very gate that validates those paths (sole traversal defense)
				httpError(w, 400, "slug must be 8-16 chars: a-z, A-Z, 0-9, '-' or '_'")
				return
			}
		} else if req.Slug != "" {
			httpError(w, 400, "slug is only supported for public pastes")
			return
		}
		if !owns.mayCreate(r) {
			httpError(w, 403, "share limit reached for this account")
			return
		}
		if req.Public {
			// plaintext lane: no base64url, no IV - the creator chose to skip
			// encryption; the server stores exactly what was sent
			if req.Data == "" {
				httpError(w, 400, "paste text must not be empty")
				return
			}
			if len(req.Data) > maxData {
				httpError(w, 400, "paste too large (64 KiB cap)")
				return
			}
		} else {
			raw, err := base64.RawURLEncoding.DecodeString(req.Data)
			if err != nil || len(raw) < 12+16 { // iv + GCM tag minimum
				httpError(w, 400, "data must be base64url(iv || ciphertext)")
				return
			}
			if len(raw) > maxData {
				httpError(w, 400, "paste too large (64 KiB cap)")
				return
			}
			if req.Salt != "" {
				salt, err := base64.RawURLEncoding.DecodeString(req.Salt)
				if err != nil || len(salt) < 8 || len(salt) > 32 {
					httpError(w, 400, "salt must be 8-32 raw bytes, base64url")
					return
				}
			}
		}
		b, _ := json.Marshal(paste{Data: req.Data, Salt: req.Salt, HL: req.HL, Burn: req.Burn, Public: req.Public, Expires: time.Now().Add(ttl).Unix()})
		if !roomFor(dir, int64(len(b))) {
			httpError(w, 507, "storage is full")
			return
		}
		var id string
		if req.Slug != "" {
			// custom slug: O_EXCL turns a lost race into 409, never a silent overwrite
			id = req.Slug
			f, err := os.OpenFile(filepath.Join(dir, id+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if os.IsExist(err) {
				httpError(w, 409, "this slug is already taken")
				return
			}
			if err != nil {
				log.Print(err)
				httpError(w, 500, "could not store paste")
				return
			}
			_, werr := f.Write(b)
			f.Close()
			if werr != nil {
				log.Print(werr)
				httpError(w, 500, "could not store paste")
				return
			}
		} else {
			id = newID(dir)
			if err := os.WriteFile(filepath.Join(dir, id+".json"), b, 0o600); err != nil {
				log.Print(err)
				httpError(w, 500, "could not store paste")
				return
			}
		}
		if owns != nil {
			owns.record(r, id) // dashboard row for signed-in creators
		}
		respond(w, 200, map[string]string{"id": id})
	}
}

func readAPI(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store") // keep ciphertext out of shared/local HTTP caches
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(dir, id+".json")
		b, err := os.ReadFile(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var p paste
		if json.Unmarshal(b, &p) != nil {
			http.NotFound(w, r)
			return
		}
		if p.Expires < time.Now().Unix() {
			os.Remove(path)
			os.Remove(filepath.Join(dir, strings.TrimSuffix(filepath.Base(path), ".json")+".blob"))
			http.NotFound(w, r)
			return
		}
		// ponytail: burn is read-then-delete; two racing readers can both
		// succeed. Fine for a friends-only box; make it create/rename-once
		// if stronger guarantees ever matter.
		//
		// Passphrase-protected pastes skip burn-on-read: a link unfurler or
		// wrong-passphrase visitor must not destroy the paste. The client
		// deletes via DELETE /api/paste/{id} after a successful decrypt.
		p.Views++ // aggregate opens counter; races may drop a hit (a ceiling, monotonic-ish)
		persistViews := false
		if p.Burn && p.Salt == "" {
			if p.Len > 0 {
				// ponytail: blob bundles can't be deleted per-range statelessly;
				// burn-on-read = short grace window for the actual reader to pull
				// chunks, then the janitor reaps. Ciphertext is unreadable without
				// the fragment key; a link unfurler sees none of it. Racing
				// readers share the window (same ceiling class as text burns).
				// only ever SHORTEN: polling the meta must not keep a burn
				// bundle alive past its TTL or its first grace window
				if until := time.Now().Unix() - 1 + burnWindowSec; until < p.Expires { // sweep treats `< now` strictly; start one second back
					p.Expires = until
				}
				persistViews = true
			} else if err := os.Remove(path); err != nil {
				log.Print(err)
			} // text burn: file deleted, counter dies with it
		} else {
			persistViews = true
		}
		if persistViews {
			if b, err := json.Marshal(p); err == nil {
				if err := rewriteIfExists(path, b); err != nil {
					log.Print(err)
				}
			}
		}
		out := map[string]any{"salt": p.Salt, "hl": p.HL, "burn": p.Burn, "expires": p.Expires, "views": p.Views, "public": p.Public}
		if p.Len > 0 {
			out["len"] = p.Len
		} else {
			out["data"] = p.Data
		}
		respond(w, 200, out)
	}
}

// deleteAPI: open by design for encrypted pastes (the passphrase-burn client
// DELETEs after decrypting; the link is the capability). Public pastes never
// need that - they are created signed-in, often under guessable slugs - so
// only the identity holding the ownership row may delete them. Exception:
// public BURN pastes - reading already destroys them, and the reader's
// DELETE is how a burn bundle dies before its grace window runs out.
func deleteAPI(dir string, owns *shareIndex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		var p paste
		if b, err := os.ReadFile(filepath.Join(dir, id+".json")); err == nil && json.Unmarshal(b, &p) == nil && p.Public && !p.Burn {
			i := owns.sess.identFrom(r)
			if i == nil {
				httpError(w, 403, "only the owner can delete a public paste")
				return
			}
			if _, err := os.Stat(filepath.Join(owns.idents(i.ID), id+".json")); err != nil {
				httpError(w, 403, "only the owner can delete a public paste")
				return
			}
		}
		if err := os.Remove(filepath.Join(dir, id+".json")); err != nil && !os.IsNotExist(err) {
			httpError(w, 500, "delete failed")
			return
		}
		os.Remove(filepath.Join(dir, id+".blob")) // bundles die as a whole, burn flag or not
		respond(w, 200, map[string]bool{"ok": true})
	}
}

// rewriteIfExists updates a paste meta in place without O_CREATE: a DELETE
// (or burn) that landed after our read must not be undone by the rewrite.
func rewriteIfExists(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// freeBytes: space available to this (unprivileged) process under dir.
func freeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// roomFor: may n more bytes land without crossing the minFreeBytes floor?
// Fails open - an unreadable statfs must not take the service down.
func roomFor(dir string, n int64) bool {
	free, err := freeBytes(dir)
	if err != nil {
		log.Print(err)
		return true
	}
	return free-n >= minFreeBytes
}

func janitor(dir string) {
	for range time.Tick(time.Minute) {
		sweep(dir)
	}
}

// sweep removes expired/aged state; shared by the janitor goroutine and tests.
func sweep(dir string) {
	now := time.Now().Unix()
	uploads := filepath.Join(dir, "uploads")
	if entries, err := os.ReadDir(uploads); err == nil {
		for _, e := range entries {
			name := e.Name()
			p := filepath.Join(uploads, name)
			// unfinished session cleanup: manifest gone, or init older than 2h
			if e.IsDir() {
				stale := true
				if b, err := os.ReadFile(filepath.Join(p, "upload.json")); err == nil {
					var u uprec
					if json.Unmarshal(b, &u) == nil && now-u.Created < 7200 {
						stale = false
					}
				}
				if stale {
					os.RemoveAll(p)
				}
				continue
			}
			os.Remove(p) // *.burn-style leftovers in the uploads dir
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".burn") {
			os.Remove(filepath.Join(dir, name)) // leftovers from crashed burn reads
			continue
		}
		if strings.HasSuffix(name, ".blob") {
			// orphan blob (crash, lost race): no meta will ever reap it. The
			// age guard keeps an in-flight finish (blob written before meta)
			// safe - its mtime moves with every joined chunk.
			if _, err := os.Stat(filepath.Join(dir, strings.TrimSuffix(name, ".blob")+".json")); os.IsNotExist(err) {
				if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > time.Hour {
					os.Remove(filepath.Join(dir, name))
				}
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") || name == "config.json" {
			continue // config.json parses as an expired paste - exclude it or the janitor eats the admin config
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var p paste
		if json.Unmarshal(b, &p) == nil && p.Expires < now {
			os.Remove(filepath.Join(dir, name))
			os.Remove(filepath.Join(dir, strings.TrimSuffix(name, ".json")+".blob"))
		}
	}
	// expired reverse-share inboxes sweep out from under their uplink
	if entries, err := os.ReadDir(inboxesAttachment(dir)); err == nil {
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			if bi := loadInbox(dir, strings.TrimSuffix(name, ".json")); bi != nil && bi.Expires < now {
				os.Remove(filepath.Join(inboxesAttachment(dir), name))
			}
		}
	}
}

// uprec is an upload session manifest: enough to assemble, nothing more.
type uprec struct {
	Len     int64  `json:"len"`
	TTL     string `json:"ttl"`
	Salt    string `json:"salt,omitempty"`
	Burn    bool   `json:"burn"`
	Created int64  `json:"created"`
	Public  bool   `json:"public,omitempty"` // plaintext lane: init gated on session + switch, finish re-checks
	Slug    string `json:"slug,omitempty"`   // custom link name, claimed at finish (blob first, then meta O_EXCL)
	// drop-link upload: the inbox slug and its created stamp (a recreated
	// slug is another inbox) - the session's capability, registered at finish
	Inbox   string `json:"inbox,omitempty"`
	InboxAt int64  `json:"inboxAt,omitempty"`
	// Tombstone: slugged and drop-link sessions cannot be removed at finish
	// (the second finish must still answer 200 - under the slug, or without
	// lane credentials the sender never had). The dir lingers until the
	// sweep reaps it by age; chunk PUTs to a finished session 404 via this.
	Finished string `json:"finished,omitempty"`
}

// loadUprec reads an upload session manifest (zero value when missing)
func loadUprec(dir, id string) (uprec, bool) {
	var u uprec
	b, err := os.ReadFile(filepath.Join(dir, "uploads", id, "upload.json"))
	if err != nil || json.Unmarshal(b, &u) != nil {
		return uprec{}, false
	}
	return u, true
}

func chunksFor(total, chunk int64) int64 {
	return (total + chunk - 1) / chunk
}

// uploadInit creates an upload session: uploads/<id>/ holds the manifest and
// one file per chunk. Body-session ids share paste-id secrecy (capability).
func uploadInit(dir, key string, owns *shareIndex) http.HandlerFunc {
	type req struct {
		Len    int64  `json:"len"`
		TTL    string `json:"ttl"`
		Salt   string `json:"salt"`
		Burn   bool   `json:"burn"`
		Public bool   `json:"public"`
		Slug   string `json:"slug"`
		Inbox  string `json:"inbox"` // drop-link upload: the inbox slug
		Proof  string `json:"proof"` // and the sender's drop proof
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var req req
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpError(w, 400, "invalid request body")
			return
		}
		var bi *inbox
		if req.Inbox != "" {
			// drop-link upload: the proven, live inbox is the capability - it
			// opens the lane on passphrase-gated and members-only instances
			// too, scoped to this inbox (its cap and lifetime, registered at
			// finish). Senders never need an account or the site key.
			if validSlug(req.Inbox) {
				bi = loadInbox(dir, req.Inbox)
			}
			if bi == nil || bi.Expires < time.Now().Unix() {
				httpError(w, 404, "no such reverse share")
				return
			}
			if !bi.proves(req.Proof) {
				httpError(w, 403, "this drop link does not match - ask the collector for the intact link")
				return
			}
			if req.Public {
				httpError(w, 400, "drop links take encrypted uploads only")
				return
			}
		} else if !laneOpen(w, r, key, owns) {
			return
		}
		if _, ok := parseTTL(req.TTL); !ok {
			httpError(w, 400, fmt.Sprintf("ttl must be a burn time like 10m, 6h or 1d (1 minute to %d days)", cfgMaxTTL()))
			return
		}
		if req.Public {
			// mirrors create(): the plaintext lane is accounts-only and
			// instance-tunable; slug rules identical to the text lane
			if !publicPastesOn() {
				httpError(w, 400, "public pastes are disabled on this instance")
				return
			}
			if owns == nil || owns.sess.identFrom(r) == nil {
				httpError(w, 403, "sign in to create a public paste")
				return
			}
			if req.Salt != "" {
				httpError(w, 400, "public pastes cannot be passphrase-protected")
				return
			}
			if req.Slug != "" && !validID(req.Slug) {
				httpError(w, 400, "slug must be 8-16 chars: a-z, A-Z, 0-9, '-' or '_'")
				return
			}
		} else if req.Slug != "" {
			httpError(w, 400, "slug is only supported for public pastes")
			return
		}
		if req.Salt != "" {
			salt, err := base64.RawURLEncoding.DecodeString(req.Salt)
			if err != nil || len(salt) < 8 || len(salt) > 32 {
				httpError(w, 400, "salt must be 8-32 raw bytes, base64url")
				return
			}
		}
		if req.Len < 1 || req.Len > cfgMaxUpload() {
			httpError(w, 400, "blob size out of range")
			return
		}
		if bi != nil && req.Len > bi.MaxSize {
			httpError(w, 403, "file exceeds the reverse share cap")
			return
		}
		if !roomFor(dir, req.Len) {
			httpError(w, 507, "storage is full")
			return
		}
		uploads := filepath.Join(dir, "uploads")
		if err := os.MkdirAll(uploads, 0o700); err != nil {
			log.Print(err)
			httpError(w, 500, "could not open upload area")
			return
		}
		id := newUploadID(uploads)
		rd := filepath.Join(uploads, id)
		if err := os.Mkdir(rd, 0o700); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store upload")
			return
		}
		u := uprec{Len: req.Len, TTL: req.TTL, Salt: req.Salt, Burn: req.Burn, Created: time.Now().Unix(), Public: req.Public, Slug: req.Slug}
		if bi != nil {
			u.Inbox, u.InboxAt = bi.Slug, bi.Created
		}
		b, _ := json.Marshal(u)
		if err := os.WriteFile(filepath.Join(rd, "upload.json"), b, 0o600); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store upload")
			return
		}
		respond(w, 200, map[string]any{"id": id, "chunkSize": cfgChunk(), "chunks": chunksFor(req.Len, cfgChunk())})
	}
}

func newUploadID(uploads string) string { // same retry contract as newID, scoped to the uploads dir
	for {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			log.Fatal(err)
		}
		id := base64.RawURLEncoding.EncodeToString(b)
		if _, err := os.Stat(filepath.Join(uploads, id)); os.IsNotExist(err) {
			return id
		}
	}
}

// uploadChunk stores one ciphertext chunk; repeated PUT = resume (overwrite).
func uploadChunk(dir, key string, owns *shareIndex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		u, found := loadUprec(dir, id)
		if u.Inbox == "" && !laneOpen(w, r, key, owns) { // drop-link sessions carry their own capability
			return
		}
		if !found || u.Finished != "" {
			http.NotFound(w, r) // unknown, or closed by finish: renames land nowhere
			return
		}
		rd := filepath.Join(dir, "uploads", id)
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil || n < 0 || n >= int(chunksFor(u.Len, cfgChunk())) {
			httpError(w, 400, "bad chunk index")
			return
		}
		if !roomFor(dir, cfgChunk()) { // worst case: a full chunk
			httpError(w, 507, "storage is full")
			return
		}
		// stream to a temp file instead of buffering up to CHUNK in RAM; the
		// rename makes the overwrite (= resume) atomic. Finish only reads
		// <n>.part names and the session sweep removes strays with the dir.
		r.Body = http.MaxBytesReader(w, r.Body, cfgChunk()+1)
		tmp, err := os.CreateTemp(rd, ".chunk-*")
		if err != nil {
			log.Print(err)
			httpError(w, 500, "could not store chunk")
			return
		}
		size, err := io.Copy(tmp, r.Body)
		cerr := tmp.Close()
		if err != nil || size < 1 || size > cfgChunk() {
			os.Remove(tmp.Name())
			httpError(w, 400, "chunk size out of range")
			return
		}
		if err = cerr; err == nil {
			err = os.Rename(tmp.Name(), filepath.Join(rd, fmt.Sprintf("%d.part", n)))
		}
		if err != nil {
			os.Remove(tmp.Name())
			log.Print(err)
			httpError(w, 500, "could not store chunk")
			return
		}
		w.WriteHeader(204)
	}
}

func uploadAbort(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		os.RemoveAll(filepath.Join(dir, "uploads", id))
		respond(w, 200, map[string]bool{"ok": true})
	}
}

// uploadFinish verifies the chunk set, joins it, promotes to a paste.
func uploadFinish(dir, key string, owns *shareIndex) http.HandlerFunc {
	// per-session serialization: two racing finishes of one session would
	// O_TRUNC each other's join and the loser's cleanup would delete the
	// winner's blob under a live meta. A waiter re-runs after the winner and
	// lands on the idempotent paths below.
	type finLock struct {
		sync.Mutex
		n int
	}
	var mu sync.Mutex
	busy := map[string]*finLock{}
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		l := busy[id]
		if l == nil {
			l = &finLock{}
			busy[id] = l
		}
		l.n++
		mu.Unlock()
		l.Lock()
		defer func() {
			l.Unlock()
			mu.Lock()
			if l.n--; l.n == 0 {
				delete(busy, id)
			}
			mu.Unlock()
		}()
		u, found := loadUprec(dir, id)
		if u.Inbox == "" && !laneOpen(w, r, key, owns) { // drop-link sessions carry their own capability
			return
		}
		if _, err := os.Stat(filepath.Join(dir, id+".json")); err == nil {
			respond(w, 200, map[string]string{"id": id}) // idempotent double finish
			return
		}
		if !found {
			http.NotFound(w, r)
			return
		}
		if u.Finished != "" {
			// tombstoned session (slugged or drop-link finish already landed):
			// the marker carries the final id, so a repeat still answers 200
			respond(w, 200, map[string]string{"id": u.Finished})
			return
		}
		var bi *inbox
		if u.Inbox != "" {
			if bi = boundInbox(dir, u); bi == nil {
				httpError(w, 404, "no such reverse share")
				return
			}
		}
		finalID := u.Slug
		if finalID == "" {
			finalID = id
		}
		if u.Public {
			// init gated auth, but the switch must still hold when the last
			// chunk lands - mirror of the ttl re-check below
			if !publicPastesOn() {
				httpError(w, 400, "public pastes are disabled on this instance")
				return
			}
			if owns.sess.identFrom(r) == nil {
				httpError(w, 403, "sign in to create a public paste")
				return
			}
		}
		if !roomFor(dir, u.Len) { // the join briefly doubles usage: parts + blob
			httpError(w, 507, "storage is full")
			return
		}
		rd := filepath.Join(dir, "uploads", id)
		chunks := chunksFor(u.Len, cfgChunk())
		blobPath := filepath.Join(dir, finalID+".blob")
		blobFlags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if u.Slug != "" {
			// slug: exclusive claim on the FINAL blob name - a lost race or a
			// taken slug is 409, never a clobbered paste
			blobFlags = os.O_CREATE | os.O_EXCL | os.O_WRONLY
		}
		blob, err := os.OpenFile(blobPath, blobFlags, 0o600)
		if os.IsExist(err) {
			httpError(w, 409, "this slug is already taken")
			return
		}
		if err != nil {
			log.Print(err)
			httpError(w, 500, "could not store paste")
			return
		}
		ok := true
		sizes := make([]int64, 0, chunks)
		for n := int64(0); n < chunks; n++ {
			st, err := os.Stat(filepath.Join(rd, fmt.Sprintf("%d.part", n)))
			if err != nil {
				ok = false
				break
			}
			want := cfgChunk()
			if n == chunks-1 {
				want = u.Len - (chunks-1)*cfgChunk()
			}
			if st.Size() != want {
				ok = false
				break
			}
			sizes = append(sizes, st.Size())
		}
		if ok {
			for n, size := range sizes {
				f, err := os.Open(filepath.Join(rd, fmt.Sprintf("%d.part", n)))
				if err != nil {
					ok = false
					break
				}
				cp, err := io.CopyN(blob, f, size)
				f.Close()
				if err != nil || cp != size {
					ok = false
					break
				}
			}
		}
		blob.Close()
		if !ok {
			os.Remove(blobPath) // parts stay for retry
			httpError(w, 400, "upload incomplete or chunk sizes off")
			return
		}
		ttl, _ := parseTTL(u.TTL)
		if ttl < time.Minute || ttl > time.Duration(cfgMaxTTL())*24*time.Hour {
			// the init only shape-checks ttl; the ceiling applies at finish too
			// or a crafted manifest could set year-long expiry
			os.Remove(blobPath)
			httpError(w, 400, fmt.Sprintf("ttl must be between 1 minute and %d days", cfgMaxTTL()))
			return
		}
		if !owns.mayCreate(r) {
			os.Remove(blobPath) // claimed above: never leak a blob without a meta
			httpError(w, 403, "share limit reached for this account")
			return
		}
		exp := time.Now().Add(ttl).Unix()
		if bi != nil && exp > bi.Expires {
			exp = bi.Expires // arrivals die with their drop link, whatever ttl the sender asked
		}
		pb, _ := json.Marshal(paste{Len: u.Len, Salt: u.Salt, Burn: u.Burn, Public: u.Public, Expires: exp})
		if u.Slug != "" {
			// meta is the claim: written last, exclusively - if the slug was
			// taken by a TEXT paste (no blob to collide), our blob goes away
			pf, err := os.OpenFile(filepath.Join(dir, u.Slug+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if os.IsExist(err) {
				os.Remove(blobPath)
				httpError(w, 409, "this slug is already taken")
				return
			}
			if err != nil {
				os.Remove(blobPath)
				log.Print(err)
				httpError(w, 500, "could not store paste")
				return
			}
			if _, err := pf.Write(pb); err != nil {
				pf.Close()
				os.Remove(filepath.Join(dir, u.Slug+".json"))
				os.Remove(blobPath)
				log.Print(err)
				httpError(w, 500, "could not store paste")
				return
			}
			pf.Close()
		} else if err := os.WriteFile(filepath.Join(dir, id+".json"), pb, 0o600); err != nil {
			os.Remove(blobPath)
			log.Print(err)
			httpError(w, 500, "could not store paste")
			return
		}
		if bi != nil {
			if err := owns.sess.addArrival(dir, u, finalID); err != nil {
				// the inbox went away mid-finish (or its row would not save):
				// no unregistered arrival may outlive the drop link it came by
				os.Remove(filepath.Join(dir, finalID+".json"))
				os.Remove(blobPath)
				if errors.Is(err, errNoInbox) {
					httpError(w, 404, "no such reverse share")
				} else {
					log.Print(err)
					httpError(w, 500, "could not register upload")
				}
				return
			}
		}
		os.RemoveAll(rd)
		if u.Slug != "" || bi != nil {
			// keep a tombstone so a repeat finish still answers 200 - slugged
			// finishes live under another name, drop-link senders cannot pass
			// the lane again; the sweep reaps it by age, others go outright
			u.Finished = finalID
			if tb, err := json.Marshal(u); err == nil {
				if err := os.Mkdir(rd, 0o700); err == nil {
					if err := os.WriteFile(filepath.Join(rd, "upload.json"), tb, 0o600); err != nil {
						log.Print(err)
					}
				}
			}
		}
		if owns != nil {
			owns.record(r, finalID) // dashboard row for signed-in creators
		}
		respond(w, 200, map[string]string{"id": finalID})
	}
}

// readBlob serves ciphertext ranges for bundle pastes.
func readBlob(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !validID(id) {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join(dir, id+".json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var p paste
		if json.Unmarshal(b, &p) != nil || p.Len <= 0 {
			http.NotFound(w, r)
			return
		}
		if p.Expires < time.Now().Unix() {
			os.Remove(filepath.Join(dir, id+".json"))
			os.Remove(filepath.Join(dir, id+".blob"))
			http.NotFound(w, r)
			return
		}
		offset, errL := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
		if errL != nil || offset < 0 || offset >= p.Len {
			httpError(w, 400, "bad offset")
			return
		}
		length := p.Len - offset
		if length > cfgChunk() {
			length = cfgChunk()
		}
		f, err := os.Open(filepath.Join(dir, id+".blob"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		if _, err := io.CopyN(w, io.NewSectionReader(f, offset, length), length); err != nil {
			log.Print(err)
			return
		}
	}
}

var idAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func validID(id string) bool {
	if len(id) < 8 || len(id) > 16 {
		return false
	}
	for _, c := range id {
		if !strings.ContainsRune(idAlphabet, c) {
			return false
		}
	}
	return true
}

func newID(dir string) string {
	for {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			log.Fatal(err)
		}
		id := base64.RawURLEncoding.EncodeToString(b)
		if _, err := os.Stat(filepath.Join(dir, id+".json")); os.IsNotExist(err) {
			return id
		}
	}
}

func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	respond(w, code, map[string]string{"error": msg})
}

// ---- phase 2: passkey identity (go-webauthn), signed-cookie sessions, ----
// ---- and the active-shares dashboard. Storage stays file-shaped:      ----
// ---- identities/<id>.json, shares/<ident>/<paste>.json; the HMAC      ----
// ---- session token lives on the client cookie, nothing on disk.       ----

const sessionCookie = "zp.session"
const sessionTTL = 30 * 24 * time.Hour

type identity struct {
	ID    string                `json:"id"` // b64url of 16 random bytes
	Name  string                `json:"name,omitempty"`
	Admin bool                  `json:"admin,omitempty"` // first registrant owns the instance; promote/demote via the config card
	Creds []webauthn.Credential `json:"creds"`
}

func (i *identity) WebAuthnID() []byte {
	d, _ := base64.RawURLEncoding.DecodeString(i.ID)
	return d
}
func (i *identity) WebAuthnName() string        { return i.Name }
func (i *identity) WebAuthnDisplayName() string { return i.Name }
func (i *identity) WebAuthnIcon() string        { return "" }
func (i *identity) WebAuthnCredentials() []webauthn.Credential {
	return i.Creds
}

// sessions: HMAC-signed stateless cookie; the only server secret is env
// SESSION_SECRET when set, else <dir>/.session.key (auto-generated once, 0600).
// ponytail: sessions are stateless - logout clears the client cookie only, a
// copied token stays valid until exp. Rotating SESSION_SECRET (or deleting
// .session.key when the env is unset) revokes every session at once.
type sessions struct {
	dir     string
	secret  []byte
	mu      sync.Mutex // serializes identity-store mutations (register, login rewrite, rename, promote)
	inboxMu sync.Mutex // serializes inbox read-modify-write (addArrival, rshareDelete)
}

func newSessions(dir string) *sessions {
	secret, err := loadSessionSecret(dir)
	if err != nil {
		log.Fatal(err) // a broken secret config must fail loudly, like a corrupt config.json
	}
	return &sessions{dir: dir, secret: secret}
}

// loadSessionSecret: a set SESSION_SECRET wins (an explicit operator knob must
// take effect) and never touches the disk; otherwise the key file, created on
// first boot.
func loadSessionSecret(dir string) ([]byte, error) {
	if env := os.Getenv("SESSION_SECRET"); env != "" {
		if len(env) < 32 {
			return nil, fmt.Errorf("SESSION_SECRET: %d bytes is too short, want at least 32", len(env))
		}
		return []byte(env), nil
	}
	keyPath := filepath.Join(dir, ".session.key")
	secret, err := os.ReadFile(keyPath)
	if err != nil || len(secret) != 32 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, secret, 0o600); err != nil {
			return nil, err
		}
	}
	return secret, nil
}

type sessionClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

func (s *sessions) sign(c sessionClaims) string {
	b, _ := json.Marshal(c)
	payload := base64.RawURLEncoding.EncodeToString(b)
	mac := hmacSHA256(s.secret, []byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac)
}

func (s *sessions) verify(tok string) (sessionClaims, bool) {
	var zero sessionClaims
	payload, sig, found := strings.Cut(tok, ".")
	if !found {
		return zero, false
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmacEqual(hmacSHA256(s.secret, []byte(payload)), want) {
		return zero, false
	}
	var c sessionClaims
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return zero, false
	}
	return c, c.Exp > time.Now().Unix()
}

// identFrom returns the logged-in identity for a request, or nil.
func (s *sessions) identFrom(r *http.Request) *identity {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	claims, ok := s.verify(c.Value)
	if !ok {
		return nil
	}
	return loadIdentity(filepath.Join(s.dir, "identities"), claims.Sub)
}

func loadIdentity(idents string, id string) *identity {
	if id == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(idents, id+".json"))
	if err != nil {
		return nil
	}
	var i identity
	if json.Unmarshal(b, &i) != nil {
		return nil
	}
	return &i
}

func (s *sessions) saveIdentity(i *identity) error {
	idents := filepath.Join(s.dir, "identities")
	if err := os.MkdirAll(idents, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(i)
	return os.WriteFile(filepath.Join(idents, i.ID+".json"), b, 0o600)
}

// findIdentityByCred scans the (small) identity dir for a credential id.
func findIdentityByCred(idents string, credID []byte) *identity {
	entries, err := os.ReadDir(idents)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		i, err := os.ReadFile(filepath.Join(idents, e.Name()))
		if err != nil {
			continue
		}
		var ident identity
		if json.Unmarshal(i, &ident) != nil {
			continue
		}
		for _, c := range ident.Creds {
			if bytes.Equal(c.ID, credID) {
				return &ident
			}
		}
	}
	return nil
}

func (s *sessions) setCookie(w http.ResponseWriter, r *http.Request, tok string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
		// plain-HTTP LANs stay supported; HTTPS origins (direct or proxied)
		// get the Secure flag so the cookie never rides a cleartext hop
		Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
}

func (s *sessions) issue(w http.ResponseWriter, r *http.Request, id string) {
	tok := s.sign(sessionClaims{Sub: id, Exp: time.Now().Add(sessionTTL).Unix()})
	s.setCookie(w, r, tok, int(sessionTTL/time.Second))
}

// -- handlers --

func me(s *sessions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := s.identCount() // number of identities on the box
		i := s.identFrom(r)
		if i == nil {
			respond(w, 200, map[string]any{"name": "", "accounts": accountsOn, "open": registrationOpen(n), "passkeys": []string{}})
			return
		}
		ids := make([]string, 0, len(i.Creds))
		for _, c := range i.Creds {
			ids = append(ids, base64.RawURLEncoding.EncodeToString(c.ID))
		}
		respond(w, 200, map[string]any{"name": i.Name, "id": i.ID, "accounts": accountsOn, "open": registrationOpen(n), "admin": i.Admin, "passkeys": ids})
	}
}

func (s *sessions) logout() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.setCookie(w, r, "", -1)
		respond(w, 200, map[string]bool{"ok": true})
	}
}

func hmacSHA256(secret, data []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(data)
	return m.Sum(nil)
}

func hmacEqual(a, b []byte) bool {
	return hmac.Equal(a, b)
}

// ceremony: holds in-flight webauthn register/login states in memory
// (single-instance design mandate; server restart drops pending ceremonies).
// Entries live ceremonyTTL; every insert prunes stale ones and the total is
// capped so begin floods cannot grow memory without bound.
type ceremony struct {
	mu  sync.Mutex
	reg map[string]pendingReg
	log map[string]pendingLog
}

// pendingReg: everything a registration finish needs. The identity file is
// written only when finish succeeds; invite = token accepted at begin (empty
// = none), re-validated and consumed at finish; attach = signed-in begin
// adding a passkey to an existing identity.
type pendingReg struct {
	sd     webauthn.SessionData
	user   *identity
	invite string
	attach bool
	at     time.Time
}

type pendingLog struct {
	sd webauthn.SessionData
	at time.Time
}

const ceremonyTTL = 2 * time.Minute

var (
	ceremonyNow = time.Now // test seam: age entries without sleeping
	ceremonyCap = 10000    // pending register+login entries across all clients
)

func newCeremony() *ceremony {
	return &ceremony{
		reg: map[string]pendingReg{},
		log: map[string]pendingLog{},
	}
}

// room prunes stale entries and reports whether one more fits; caller holds mu.
func (c *ceremony) room(now time.Time) bool {
	for id, e := range c.reg {
		if now.Sub(e.at) > ceremonyTTL {
			delete(c.reg, id)
		}
	}
	for id, e := range c.log {
		if now.Sub(e.at) > ceremonyTTL {
			delete(c.log, id)
		}
	}
	return len(c.reg)+len(c.log) < ceremonyCap
}

func (c *ceremony) putReg(id string, e pendingReg) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := ceremonyNow()
	if !c.room(now) {
		return false
	}
	e.at = now
	c.reg[id] = e
	return true
}

func (c *ceremony) takeReg(id string) (pendingReg, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.reg[id]
	delete(c.reg, id)
	return e, ok && ceremonyNow().Sub(e.at) <= ceremonyTTL
}

func (c *ceremony) putLog(id string, sd webauthn.SessionData) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := ceremonyNow()
	if !c.room(now) {
		return false
	}
	c.log[id] = pendingLog{sd: sd, at: now}
	return true
}

func (c *ceremony) takeLog(id string) (webauthn.SessionData, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.log[id]
	delete(c.log, id)
	return e.sd, ok && ceremonyNow().Sub(e.at) <= ceremonyTTL
}

// rpFromRequest derives the webauthn config from the request: RPID = host
// (no port), origin = scheme + host. Both schemes are allowed because the
// proxy in front may or may not forward X-Forwarded-Proto; the RPID pin is
// what protects the ceremony, not the scheme string.
func rpFromRequest(r *http.Request) *webauthn.WebAuthn {
	originHost := r.Host // origins carry the port when non-default - the browser's Origin header does too
	rpID := originHost
	if h, _, err := net.SplitHostPort(originHost); err == nil {
		rpID = h // the RP ID never carries a port
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "zeropaste",
		RPOrigins:     []string{"https://" + originHost, "http://" + originHost},
		// server-side expiry matches the ceremony map window
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
	if err != nil {
		// the lib rejects IP-literal RP IDs ("not a domain"); surface why in the log
		log.Print("webauthn config rejected for host ", rpID, ": ", err)
		return nil
	}
	return w
}

// isIPHost reports whether the request host is an IP literal. Passkeys need a
// domain RP ID; the go-webauthn config rejects IP addresses outright.
func isIPHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return net.ParseIP(host) != nil
}

// readCeremonyBody reads the whole finish-request body ONCE (the lib re-parses
// from the same bytes; a second Reader read gets nothing - the old
// 'registration failed'/'invalid login response' bugs).
func readCeremonyBody(w http.ResponseWriter, r *http.Request) ([]byte, string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		httpError(w, 400, "invalid request body")
		return nil, "", false
	}
	var head struct {
		SessionID string `json:"sessionId"`
	}
	if json.Unmarshal(b, &head) != nil || head.SessionID == "" {
		httpError(w, 400, "invalid request body")
		return nil, "", false
	}
	return b, head.SessionID, true
}

func (s *sessions) registerBegin(c *ceremony) http.HandlerFunc {
	type req struct {
		Name   string `json:"name"`
		Invite string `json:"invite"` // v0.11: invite token from a #invite= link
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var q req
		_ = json.NewDecoder(r.Body).Decode(&q) // name optional; anonymous register allowed
		existing := s.identFrom(r)
		if ok, why := s.inviteGate(q.Invite); !ok && existing == nil {
			httpError(w, 403, why)
			return
		}
		if isIPHost(r.Host) {
			httpError(w, 400, "passkeys are not available on an IP address - open the site over its domain")
			return
		}
		wa := rpFromRequest(r)
		if wa == nil {
			httpError(w, 500, "ceremony failed")
			return
		}
		var user identity
		id := newSessionID()
		if existing != nil {
			user = *existing // attach another passkey to this identity
		} else {
			name := q.Name
			if strings.TrimSpace(name) == "" {
				name = "friend"
			}
			user = identity{ID: newSessionID(), Name: name}
		}
		creation, sd, err := wa.BeginRegistration(&user)
		if err != nil {
			log.Print(err)
			httpError(w, 500, "ceremony failed")
			return
		}
		// the pending identity rides in memory; not yet on disk
		if !c.putReg(id, pendingReg{sd: *sd, user: &user, invite: q.Invite, attach: existing != nil}) {
			httpError(w, 429, "too many pending sign-ins, try again shortly")
			return
		}
		respond(w, 200, map[string]any{"options": creation, "sessionId": id, "name": user.Name})
	}
}

func (s *sessions) registerFinish(c *ceremony, owns *shareIndex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, sid, ok := readCeremonyBody(w, r)
		if !ok {
			return
		}
		// one-shot: the entry (session data, pending identity, invite) leaves
		// the map here, whatever the outcome below
		p, found := c.takeReg(sid)
		if !found {
			httpError(w, 400, "unknown session")
			return
		}
		// same gate as begin: a ceremony window (2 min) must not outlive a
		// registration switch flip mid-enrollment. Cheap pre-check; the
		// authoritative one runs under the store lock below.
		if !p.attach {
			if ok, why := s.inviteGate(p.invite); !ok {
				httpError(w, 403, why)
				return
			}
		}
		wa := rpFromRequest(r)
		if wa == nil {
			httpError(w, 500, "ceremony failed")
			return
		}
		parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
		if err != nil {
			log.Print(err)
			httpError(w, 400, "registration failed")
			return
		}
		// signature/attestation work happens before the store lock
		cred, err := wa.CreateCredential(p.user, p.sd, parsed)
		if err != nil {
			log.Print(err)
			httpError(w, 400, "registration failed")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		idents := filepath.Join(s.dir, "identities")
		if findIdentityByCred(idents, cred.ID) != nil { // a credential belongs to exactly one identity
			httpError(w, 400, "registration failed")
			return
		}
		user := p.user
		if p.attach {
			// fresh read: the begin-time snapshot would roll back renames,
			// promotions and other attaches that landed mid-ceremony
			if user = loadIdentity(idents, p.user.ID); user == nil {
				httpError(w, 400, "registration failed")
				return
			}
		} else {
			if ok, why := s.inviteGate(p.invite); !ok { // re-check: invite uses / first-user window
				httpError(w, 403, why)
				return
			}
			user.Admin = s.identCount() == 0 // the first registrant owns the instance
		}
		user.Creds = append(user.Creds, *cred)
		if err := s.saveIdentity(user); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store identity")
			return
		}
		if !p.attach && p.invite != "" {
			s.inviteConsume(p.invite) // only after the identity is safely on disk
		}
		if owns != nil {
			owns.attach(user.ID)
		}
		s.issue(w, r, user.ID)
		respond(w, 200, map[string]any{"name": user.Name})
	}
}

func (s *sessions) loginBegin(c *ceremony) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// discoverable credentials: no user hint; the lib builds the assertion
		// payload, the userHandle resolves the identity at finish.
		if isIPHost(r.Host) {
			httpError(w, 400, "passkeys are not available on an IP address - open the site over its domain")
			return
		}
		wa := rpFromRequest(r)
		if wa == nil {
			httpError(w, 500, "ceremony failed")
			return
		}
		assertion, sd, err := wa.BeginDiscoverableLogin()
		if err != nil {
			log.Print(err)
			httpError(w, 500, "ceremony failed")
			return
		}
		token := newSessionID()
		if !c.putLog(token, *sd) {
			httpError(w, 429, "too many pending sign-ins, try again shortly")
			return
		}
		respond(w, 200, map[string]any{"options": assertion, "sessionId": token})
	}
}

func (s *sessions) loginFinish(c *ceremony) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, sid, ok := readCeremonyBody(w, r)
		if !ok {
			return
		}
		sd, found := c.takeLog(sid)
		if !found {
			httpError(w, 400, "unknown session")
			return
		}
		wa := rpFromRequest(r)
		if wa == nil {
			httpError(w, 500, "ceremony failed")
			return
		}
		parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
		if err != nil {
			httpError(w, 400, "invalid login response")
			return
		}
		idents := filepath.Join(s.dir, "identities")
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			ident := findIdentityByCred(idents, userHandle)
			if ident == nil {
				ident = findIdentityByCred(idents, rawID)
			}
			if ident == nil {
				return nil, fmt.Errorf("unknown passkey")
			}
			return ident, nil
		}
		user, updated, err := wa.ValidatePasskeyLogin(handler, sd, parsed)
		if err != nil {
			log.Print(err)
			httpError(w, 401, "login failed")
			return
		}
		ident, ok := user.(*identity)
		if !ok || ident == nil {
			httpError(w, 401, "login failed")
			return
		}
		// update the stored credential (sign counters, transports) on a fresh
		// read under the store lock - the copy the lib verified may be stale
		s.mu.Lock()
		defer s.mu.Unlock()
		if ident = loadIdentity(idents, ident.ID); ident == nil {
			httpError(w, 401, "login failed")
			return
		}
		for idx := range ident.Creds {
			if bytes.Equal(ident.Creds[idx].ID, updated.ID) {
				ident.Creds[idx] = *updated
			}
		}
		if err := s.saveIdentity(ident); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store identity")
			return
		}
		s.issue(w, r, ident.ID)
		respond(w, 200, map[string]any{"name": ident.Name})
	}
}

func newSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func credIDBytes(v any) []byte {
	switch t := v.(type) {
	case []byte:
		return t
	case string:
		d, _ := base64.RawURLEncoding.DecodeString(t)
		return d
	}
	return nil
}

// listIdentities returns all stored identities (small friend-group store).
func listIdentities(idents string) []*identity {
	entries, err := os.ReadDir(idents)
	if err != nil {
		return nil
	}
	var out []*identity
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(idents, e.Name()))
		if err != nil {
			continue
		}
		var i identity
		if json.Unmarshal(b, &i) == nil {
			out = append(out, &i)
		}
	}
	return out
}

// shareIndex: per-identity directory of share ownership rows; listing is
// computed live from the actual paste metas (expired pastes self-prune).
type shareIndex struct {
	dir  string
	sess *sessions
}

func newShareIndex(dir string, sess *sessions) *shareIndex {
	return &shareIndex{dir: dir, sess: sess}
}

func (si *shareIndex) idents(suite string) string {
	return filepath.Join(si.dir, "shares", suite)
}

// mayCreate guards MAX_SHARES_PER_ACCOUNT (0 = unlimited): true when the
// request is anonymous or the identity is under the active-row cap.
func (si *shareIndex) mayCreate(r *http.Request) bool {
	if cfgMaxShares() <= 0 {
		return true
	}
	i := si.sess.identFrom(r)
	if i == nil {
		return true
	}
	ents, err := os.ReadDir(si.idents(i.ID))
	if err != nil {
		return false // unreadable dir: be strict for a capped account
	}
	now := time.Now().Unix()
	active := 0
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(si.dir, strings.TrimSuffix(e.Name(), ".json")+".json"))
		if err != nil {
			continue
		}
		var p paste
		if json.Unmarshal(b, &p) != nil || p.Expires < now {
			continue // expired or corrupt rows do not count
		}
		active++
	}
	return int64(active) < cfgMaxShares()
}

// attach after a fresh registration makes previously created anon impossible;
// rows only accrue from creation while logged in.
func (si *shareIndex) attach(identID string) {}

// record writes an ownership row at create/finish time (no-op when anon).
func (si *shareIndex) record(r *http.Request, pasteID string) {
	i := si.sess.identFrom(r)
	if i == nil {
		return
	}
	dir := si.idents(i.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	b, _ := json.Marshal(map[string]any{"created": time.Now().Unix()})
	_ = os.WriteFile(filepath.Join(dir, pasteID+".json"), b, 0o600)
}

func (si *shareIndex) list() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := si.sess.identFrom(r)
		if i == nil {
			respond(w, 200, []any{})
			return
		}
		dir := si.idents(i.ID)
		entries, err := os.ReadDir(dir)
		if err != nil {
			respond(w, 200, []any{})
			return
		}
		out := []any{}
		for _, e := range entries {
			name := strings.TrimSuffix(e.Name(), ".json")
			b, err := os.ReadFile(filepath.Join(si.dir, name+".json"))
			if err != nil {
				os.Remove(filepath.Join(dir, e.Name())) // expired pastes self-prune
				continue
			}
			var p paste
			if json.Unmarshal(b, &p) != nil || p.Expires < time.Now().Unix() {
				os.Remove(filepath.Join(dir, e.Name())) // expired file or corrupt row
				continue
			}
			kind := "text"
			if p.Len > 0 {
				kind = "bundle"
			}
			out = append(out, map[string]any{"id": name, "kind": kind, "burn": p.Burn, "expires": p.Expires, "views": p.Views, "public": p.Public})
		}
		respond(w, 200, out)
	}
}

// registrationOpen: whether a FRESH identity may be registered right now.
// USER_ACCOUNTS=false (accountsOn) kills the whole feature; REG_OPEN=false
// always closes; USER_REGISTRATION=false (regFirstOnly) closes once an
// identity exists - the first user bootstraps, then the door shuts. Existing
// sessions can always attach more passkeys; fresh accounts cannot.

// publicPastesOn: opt-in PUBLIC pastes - the creator's slider skips client
// encryption and the server stores plaintext (creator's explicit choice,
// accounts-only creation). Dynamic read like REG_OPEN so the env knob is
// restart-free and testable; USER_ACCOUNTS=false kills the feature entirely
// (public requires a signed-in identity by definition).
func publicPastesOn() bool {
	if !accountsOn {
		return false
	}
	if f := cfgHold.Load().PublicPastes; f != nil {
		return *f
	}
	return envBool("PUBLIC_PASTES", true)
}

// registrationFrom: the exclusive registration mode the layer resolves to.
// File registration > legacy file encodings (regOpen=false, userRegistration=false)
// > env REG_OPEN > env USER_REGISTRATION (boot-frozen regFirstOnly) > open.
// "first" and "invite" both close fresh sign-ups - they differ only while no
// identity exists; invite links bypass closure in both (see invitesGate).
func registrationFrom(c *adminCfg) string {
	if f := c.Registration; f != nil {
		switch *f {
		case "open", "first", "invite":
			return *f
		}
		return "open" // belt: adminPut rejects anything else before it persists
	}
	// legacy pair, in the exact pre-0.12.1 order: closure (file regOpen ??
	// env REG_OPEN) first, then the first-only layer (file userRegistration ??
	// boot regFirstOnly). regOpen=true in the file beats env REG_OPEN=false.
	closed := false
	if f := c.RegOpen; f != nil {
		closed = !*f
	} else if v := strings.TrimSpace(os.Getenv("REG_OPEN")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			log.Fatalf("REG_OPEN: %q invalid, want true/false", v)
		}
		closed = !b
	}
	firstOnly := regFirstOnly
	if f := c.UserRegistration; f != nil {
		firstOnly = !*f
	}
	if closed {
		return "invite"
	}
	if firstOnly {
		return "first"
	}
	return "open"
}

func registrationOpen(identCount int) bool {
	if !accountsOn {
		return false
	}
	switch registrationFrom(cfgHold.Load()) {
	case "invite":
		return false
	case "first":
		return identCount == 0
	default:
		return true
	}
}

// identCount: number of stored identity files (small friend-group store).
func (s *sessions) identCount() int {
	ents, err := os.ReadDir(filepath.Join(s.dir, "identities"))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

// identityName: signed-in display-name edit (dashboard section).
func (s *sessions) identityName() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		i := s.identFrom(r)
		if i == nil {
			httpError(w, 401, "authorization required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		var q struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			httpError(w, 400, "invalid request body")
			return
		}
		name := strings.TrimSpace(q.Name)
		if name == "" || len(name) > 64 {
			httpError(w, 400, "name must be 1-64 characters")
			return
		}
		s.mu.Lock() // reload under the store lock: a stale copy must not undo a concurrent attach/promote
		defer s.mu.Unlock()
		if i = loadIdentity(filepath.Join(s.dir, "identities"), i.ID); i == nil {
			httpError(w, 401, "authorization required")
			return
		}
		i.Name = name
		if err := s.saveIdentity(i); err != nil {
			log.Print(err)
			httpError(w, 500, "could not store identity")
			return
		}
		respond(w, 200, map[string]any{"name": i.Name})
	}
}
