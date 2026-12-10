package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"
)

func server(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(build(t.TempDir(), ""))
	t.Cleanup(s.Close)
	return s
}

func post(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
	h.ServeHTTP(rec, req)
	return rec
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func fakePayload() string {
	// minimum shape: 12-byte IV + 16-byte GCM tag
	return base64.RawURLEncoding.EncodeToString(make([]byte, 28))
}

func TestRoundTrip(t *testing.T) {
	h := build(t.TempDir(), "")
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1d","burn":false}`, fakePayload()))
	if rec.Code != 200 {
		t.Fatalf("create: got %d: %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &created) != nil || created.ID == "" {
		t.Fatalf("no id returned: %s", rec.Body)
	}
	rec = get(h, "/api/paste/"+created.ID)
	var out struct {
		Data    string `json:"data"`
		Burn    bool   `json:"burn"`
		Expires int64  `json:"expires"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Data != fakePayload() || out.Burn || out.Expires == 0 {
		t.Fatalf("read: got %d %+v", rec.Code, out)
	}
}

func TestBurnAfterRead(t *testing.T) {
	h := build(t.TempDir(), "")
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1d","burn":true}`, fakePayload()))
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := get(h, "/api/paste/"+created.ID); rec.Code != 200 {
		t.Fatalf("first read: got %d", rec.Code)
	}
	if rec := get(h, "/api/paste/"+created.ID); rec.Code != 404 {
		t.Fatalf("second read after burn: got %d, want 404", rec.Code)
	}
}

func TestExpiredPaste404s(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1h","burn":false}`, fakePayload()))
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)

	// rewind expiry directly in the store
	b, _ := json.Marshal(paste{Data: fakePayload(), Expires: time.Now().Add(-time.Minute).Unix()})
	if err := os.WriteFile(filepath.Join(dir, created.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := get(h, "/api/paste/"+created.ID); rec.Code != 404 {
		t.Fatalf("expired read: got %d, want 404", rec.Code)
	}
	// swept: file gone
	if _, err := os.Stat(filepath.Join(dir, created.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("expired file not removed on read")
	}
}

func TestParseTTL(t *testing.T) {
	valid := map[string]time.Duration{
		"1h": time.Hour, "10 min": 10 * time.Minute, "10min": 10 * time.Minute,
		"6H": 6 * time.Hour, "1d": 24 * time.Hour, "30 days": 30 * 24 * time.Hour,
		"5m": 5 * time.Minute,
	}
	for in, want := range valid {
		got, ok := parseTTL(in)
		if !ok || got != want {
			t.Fatalf("parseTTL(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "abc", "0d", "1w", "1h30m", "-5m", "5", "min"} {
		if _, ok := parseTTL(in); ok {
			t.Fatalf("parseTTL(%q) should fail", in)
		}
	}
}

func TestBadRequests(t *testing.T) {
	h := build(t.TempDir(), "")
	cases := []string{
		`{"data":"a","ttl":"1d"}`,                                         // too short to be iv||ct
		fmt.Sprintf(`{"data":%q,"ttl":"2w"}`, fakePayload()),              // bad ttl
		fmt.Sprintf(`{"data":%q,"ttl":"31d"}`, fakePayload()),             // over 30-day ceiling
		fmt.Sprintf(`{"data":%q,"ttl":""}`, fakePayload()),                // empty ttl
		`{"data":"not-base64!!","ttl":"1d"}`,                              // undecodable
		fmt.Sprintf(`{"data":%q,"salt":"!!!","ttl":"1d"}`, fakePayload()), // bad salt
	}
	for _, body := range cases {
		if rec := post(t, h, body); rec.Code != 400 {
			t.Fatalf("bad request %q: got %d, want 400", body, rec.Code)
		}
	}
}

func TestHealthz(t *testing.T) {
	h := build(t.TempDir(), "")
	if rec := get(h, "/healthz"); rec.Code != 200 || rec.Body.String() != "ok" {
		t.Fatalf("healthz: got %d %q", rec.Code, rec.Body)
	}
}

func TestGateStatus(t *testing.T) {
	open := build(t.TempDir(), "")
	rec := get(open, "/api/gate")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("open gate: got %d %s", rec.Code, rec.Body)
	}
	gated := build(t.TempDir(), "secret")
	rec = get(gated, "/api/gate")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("gated: got %d %s", rec.Code, rec.Body)
	}
}

func TestAuthGate(t *testing.T) {
	h := build(t.TempDir(), "friend-passphrase")
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())

	// abuse case: reader (or anyone) must still READ without the gate
	rec := post(t, h, body) // no header
	if rec.Code != 401 {
		t.Fatalf("create without key: got %d, want 401", rec.Code)
	}

	req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer wrong")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != 401 {
		t.Fatalf("create with wrong key: got %d, want 401", rec2.Code)
	}

	req3 := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
	req3.Header.Set("Authorization", "Bearer friend-passphrase")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("create with correct key: got %d, want 200", rec3.Code)
	}

	// the created paste readable with no auth at all
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec3.Body.Bytes(), &created)
	if created.ID == "" || get(h, "/api/paste/"+created.ID).Code != 200 {
		t.Fatal("paste created with gate key is not publicly readable")
	}
	if rec := get(h, "/healthz"); rec.Code != 200 {
		t.Fatal("healthz must stay open behind the gate")
	}
}

func TestPassphrasePaste(t *testing.T) {
	h := build(t.TempDir(), "")
	salt := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"salt":%q,"ttl":"1d","burn":true,"hl":true}`, fakePayload(), salt))
	if rec.Code != 200 {
		t.Fatalf("create: got %d: %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)

	// wrong visitor (or unfurler) must NOT destroy a passphrase-protected burn paste
	if rec := get(h, "/api/paste/"+created.ID); rec.Code != 200 {
		t.Fatalf("first read: got %d", rec.Code)
	}
	var out struct {
		Salt string `json:"salt"`
		HL   bool   `json:"hl"`
		Burn bool   `json:"burn"`
	}
	json.Unmarshal(get(h, "/api/paste/"+created.ID).Body.Bytes(), &out)
	if out.Salt != salt || !out.HL || !out.Burn {
		t.Fatalf("metadata echo wrong: %+v", out)
	}

	// client deletes after successful decrypt
	req := httptest.NewRequest("DELETE", "/api/paste/"+created.ID, nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != 200 {
		t.Fatalf("delete: got %d", rec2.Code)
	}
	if rec := get(h, "/api/paste/"+created.ID); rec.Code != 404 {
		t.Fatalf("after delete: got %d, want 404", rec.Code)
	}
}

func TestAssetsServed(t *testing.T) {
	h := build(t.TempDir(), "")
	rec := get(h, "/assets/highlight.min.js")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Highlight.js") {
		t.Fatalf("assets: got %d", rec.Code)
	}
	if rec := get(h, "/assets/"); rec.Code != 404 {
		t.Fatalf("asset dir listing: got %d, want 404", rec.Code)
	}
	// pwa assets: explicit mime types (scratch has no /etc/mime.types) and
	// sw.js scoped to the whole origin, always revalidated on deploy
	for file, ctype := range map[string]string{
		"icon.svg":             "image/svg+xml",
		"manifest.webmanifest": "application/manifest+json",
		"og.png":               "image/png",
	} {
		if rec := get(h, "/assets/"+file); rec.Code != 200 {
			t.Fatalf("%s: got %d, want 200", file, rec.Code)
		} else if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, ctype) {
			t.Fatalf("%s: content type %q, want %s", file, got, ctype)
		}
	}
	rec = get(h, "/assets/sw.js")
	if rec.Code != 200 {
		t.Fatalf("sw.js: got %d, want 200", rec.Code)
	}
	if allowed := rec.Header().Get("Service-Worker-Allowed"); allowed != "/" {
		t.Fatalf("sw.js: Service-Worker-Allowed %q, want /", allowed)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("sw.js: cache control %q, want no-cache", cc)
	}
}

func TestRateLimit(t *testing.T) {
	h := build(t.TempDir(), "")
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())
	// abuse case: POST flood filling the disk - 30/min/IP, then 429
	for i := 0; i < 30; i++ {
		if rec := post(t, h, body); rec.Code != 200 {
			t.Fatalf("post %d: got %d, want 200", i+1, rec.Code)
		}
	}
	if rec := post(t, h, body); rec.Code != 429 {
		t.Fatalf("post 31: got %d, want 429", rec.Code)
	}
}

func TestPathValueAbuse(t *testing.T) {
	h := build(t.TempDir(), "")
	for _, path := range []string{
		"/api/paste/abcdefgh..", // dot traversal attempt - alphabet check must reject
		"/api/paste/abcd!!",
		"/api/paste/ab", // too short
	} {
		if rec := get(h, path); rec.Code != 404 {
			t.Fatalf("GET %q: got %d, want 404", path, rec.Code)
		}
	}
	// DELETE must not follow escape attempts either
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/paste/abcd!!", nil))
	if rec.Code != 404 {
		t.Fatalf("DELETE bad id: got %d, want 404", rec.Code)
	}
}

// Telegram (and other scrapers) reject relative og:image; the index must ship
// absolute preview URLs derived from the request. abuse case: a crafted Host
// header only shapes a meta tag on the attacker's own request.
func TestOgPreviewURLs(t *testing.T) {
	h := build(t.TempDir(), "")
	rec := get(h, "/")
	body := rec.Body.String()
	if !strings.Contains(body, `content="http://example.com/assets/og.png"`) {
		t.Fatal("og:image not absolute for the request host")
	}
	if strings.Contains(body, `content="/assets/og.png"`) {
		t.Fatal("relative og:image survived the rewrite")
	}
	if !strings.Contains(body, `<meta property="og:url" content="http://example.com/">`) {
		t.Fatal("og:url missing or not absolute")
	}
	// behind a TLS-terminating proxy the derived origin must be https
	req := httptest.NewRequest("GET", "/p/abcdefghijk", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body = rec.Body.String()
	if !strings.Contains(body, `content="https://example.com/assets/og.png"`) {
		t.Fatal("og:image not https behind X-Forwarded-Proto")
	}
	if !strings.Contains(body, `content="https://example.com/p/abcdefghijk"`) {
		t.Fatal("og:url does not carry the paste path")
	}
}

func TestIndexServed(t *testing.T) {
	h := build(t.TempDir(), "")
	for _, path := range []string{"/", "/p/whatever"} {
		rec := get(h, path)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "zero-knowledge") {
			t.Fatalf("GET %s: got %d, want embedded page", path, rec.Code)
		}
	}
	if rec := get(h, "/nope"); rec.Code != 404 {
		t.Fatalf("unknown path: got %d, want 404", rec.Code)
	}
}

// the footer carries the installed version: docker/nix builds stamp
// -X main.version, plain source builds fall back to the VCS tag/revision
// git bakes into buildinfo
func TestFooterVersion(t *testing.T) {
	ver0, foot0 := version, footVer
	version, footVer = "v9.9.9-test", ""
	h := build(t.TempDir(), "")
	rec := get(h, "/p/whatever")   // every SPA route renders the footer
	version, footVer = ver0, foot0 // restored before any other test can read it
	m := regexp.MustCompile(`id="footver">([^<]*)<`).FindStringSubmatch(rec.Body.String())
	if m == nil || m[1] != "v9.9.9-test" {
		t.Fatalf("stamped footer version: got %v", m)
	}
}

// unstamped (plain `go build` in a git tree): the built-in fallback must
// surface the VCS tag, the short revision, or dev - never leave the
// placeholder text or an empty chip
func TestFooterVersionFallback(t *testing.T) {
	ver0, foot0 := version, footVer
	version, footVer = "", ""
	h := build(t.TempDir(), "")
	rec := get(h, "/")
	version, footVer = ver0, foot0
	m := regexp.MustCompile(`id="footver">([^<]*)<`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatal("footer version span missing entirely")
	}
	format := regexp.MustCompile(`^(v\d+\.\d+\.\d+|[0-9a-f]{7}|dev)$`).MatchString
	if !format(m[1]) {
		t.Fatalf("footer version %q matches neither tag, revision, nor dev", m[1])
	}
}

// --- file uploads ---

func put(t *testing.T, h http.Handler, path string, body []byte, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PUT", path, bytes.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postTo(t *testing.T, h http.Handler, path, body, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// small chunk caps make chunk tests tiny and exact
func tinyChunks(t *testing.T) {
	t.Helper()
	oldBlob, oldChunk, oldWin := maxBlobBytes, chunkBytes, burnWindowSec
	maxBlobBytes, chunkBytes, burnWindowSec = 64, 8, 2
	t.Cleanup(func() { maxBlobBytes, chunkBytes, burnWindowSec = oldBlob, oldChunk, oldWin })
}

func initUpload(t *testing.T, h http.Handler, body string) (struct {
	ID       string `json:"id"`
	Chunks   int64  `json:"chunks"`
	ChunkSze int64  `json:"chunkSize"`
}, *httptest.ResponseRecorder) {
	t.Helper()
	var out struct {
		ID       string `json:"id"`
		Chunks   int64  `json:"chunks"`
		ChunkSze int64  `json:"chunkSize"`
	}
	rec := postTo(t, h, "/api/uploads", body, "")
	if rec.Code == 200 {
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.ID == "" {
			t.Fatalf("init: no id: %s", rec.Body)
		}
	}
	return out, rec
}

// --- public pastes: opt-in plaintext lane, accounts-only, PUBLIC_PASTES switch ---

// postAs: POST with a session cookie (the public surface is accounts-only)
func postAs(t *testing.T, h http.Handler, path, body, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if cookie != "" {
		req.Header.Add("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPublicPaste(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	// signed-in public create: plaintext stored verbatim, flag echoed
	rec := postAs(t, h, "/api/paste", `{"data":"hello public world","ttl":"1h","public":true}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("public create: got %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	rec = get(h, "/api/paste/"+created.ID)
	var meta struct {
		Data   string `json:"data"`
		Salt   string `json:"salt"`
		Public bool   `json:"public"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if rec.Code != 200 || meta.Data != "hello public world" || !meta.Public || meta.Salt != "" {
		t.Fatalf("public meta: got %d %+v", rec.Code, meta)
	}

	// the dashboard row carries the public marker (accounts-only surface)
	req := httptest.NewRequest("GET", "/api/shares", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), created.ID) || !strings.Contains(rec.Body.String(), `"public":true`) {
		t.Fatalf("share row missing public flag: %s", rec.Body)
	}

	// public + burn: read-then-delete still applies
	rec = postAs(t, h, "/api/paste", `{"data":"burn me","ttl":"1h","public":true,"burn":true}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("public burn create: got %d %s", rec.Code, rec.Body)
	}
	var burned struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &burned)
	if rec := get(h, "/api/paste/"+burned.ID); rec.Code != 200 {
		t.Fatalf("public burn first read: got %d", rec.Code)
	}
	if rec := get(h, "/api/paste/"+burned.ID); rec.Code != 404 {
		t.Fatalf("public burn second read: got %d, want 404", rec.Code)
	}
}

func TestPublicGuards(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	// abuse case: anonymous public create - the plaintext lane is accounts-only
	if rec := postAs(t, h, "/api/paste", `{"data":"x","ttl":"1h","public":true}`, ""); rec.Code != 403 {
		t.Fatalf("anon public create: got %d, want 403", rec.Code)
	}
	// passphrase + public is a contradiction
	if rec := postAs(t, h, "/api/paste", `{"data":"x","ttl":"1h","public":true,"salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, cookie); rec.Code != 400 {
		t.Fatalf("public with salt: got %d, want 400", rec.Code)
	}
	// empty text
	if rec := postAs(t, h, "/api/paste", `{"data":"","ttl":"1h","public":true}`, cookie); rec.Code != 400 {
		t.Fatalf("empty public text: got %d, want 400", rec.Code)
	}
	// oversize plaintext: same 64 KiB cap as ciphertext
	big := `{"data":"` + strings.Repeat("a", 64<<10+1) + `","ttl":"1h","public":true}`
	if rec := postAs(t, h, "/api/paste", big, cookie); rec.Code != 400 {
		t.Fatalf("oversize public text: got %d, want 400", rec.Code)
	}
	// data that would fail the base64url check is fine on the plaintext lane
	rec := postAs(t, h, "/api/paste", `{"data":"not base64url at all!","ttl":"1h","public":true}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("plaintext with spaces/punct: got %d %s", rec.Code, rec.Body)
	}
}

// custom slugs: public-only, validID-shaped (they become /p/ path segments),
// atomically claimed - a lost race is 409, never a silent overwrite
func TestPublicSlug(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	rec := postAs(t, h, "/api/paste", `{"data":"slugged paste","ttl":"1h","public":true,"slug":"my-notes-42"}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("slug create: got %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID != "my-notes-42" {
		t.Fatalf("slug ignored: %q", created.ID)
	}
	if rec := get(h, "/api/paste/my-notes-42"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "slugged paste") {
		t.Fatalf("slug meta read: got %d %s", rec.Code, rec.Body)
	}
	// the /p/ page itself serves (validID passes for the slug)
	if rec := get(h, "/p/my-notes-42"); rec.Code != 200 {
		t.Fatalf("slug page: got %d, want 200", rec.Code)
	}

	// duplicate slug -> 409, original untouched
	if rec := postAs(t, h, "/api/paste", `{"data":"hijack","ttl":"1h","public":true,"slug":"my-notes-42"}`, cookie); rec.Code != 409 {
		t.Fatalf("duplicate slug: got %d, want 409", rec.Code)
	}
	if rec := get(h, "/api/paste/my-notes-42"); !strings.Contains(rec.Body.String(), "slugged paste") {
		t.Fatalf("original paste clobbered: %s", rec.Body)
	}

	// bad shapes: too short, bad charset, too long
	for _, bad := range []string{"short", "has/slash", "way-way-way-too-long-slug"} {
		body := fmt.Sprintf(`{"data":"x","ttl":"1h","public":true,"slug":%q}`, bad)
		if rec := postAs(t, h, "/api/paste", body, cookie); rec.Code != 400 {
			t.Fatalf("bad slug %q: got %d, want 400", bad, rec.Code)
		}
	}
	// slugs are public-only
	if rec := postAs(t, h, "/api/paste", fmt.Sprintf(`{"data":%q,"ttl":"1h","slug":"enc-slug-1"}`, fakePayload()), cookie); rec.Code != 400 {
		t.Fatalf("slug on encrypted paste: got %d, want 400", rec.Code)
	}
}

// public bundles: plaintext envelope through the STANDARD chunked upload
// endpoints, accounts-only, optional custom slug claimed at finish
func TestPublicUpload(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	payload := []byte("hello public file content") // raw bytes, nothing encrypted
	rec := postAs(t, h, "/api/uploads", fmt.Sprintf(`{"len":%d,"ttl":"1h","public":true,"slug":"files-42"}`, len(payload)), cookie)
	if rec.Code != 200 {
		t.Fatalf("public init: got %d %s", rec.Code, rec.Body)
	}
	var init struct {
		ID        string `json:"id"`
		ChunkSize int64  `json:"chunkSize"`
		Chunks    int64  `json:"chunks"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &init)
	for n := int64(0); n < init.Chunks; n++ {
		off := n * init.ChunkSize
		end := min(off+init.ChunkSize, int64(len(payload)))
		if rec := put(t, h, fmt.Sprintf("/api/uploads/%s/%d", init.ID, n), payload[off:end], ""); rec.Code != 204 {
			t.Fatalf("chunk %d: got %d", n, rec.Code)
		}
	}
	rec = postAs(t, h, "/api/uploads/"+init.ID+"/finish", "", cookie)
	if rec.Code != 200 {
		t.Fatalf("public finish: got %d %s", rec.Code, rec.Body)
	}
	var fin struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &fin)
	if fin.ID != "files-42" {
		t.Fatalf("slug ignored: %q", fin.ID)
	}

	// meta: len, public, no salt, no data
	rec = get(h, "/api/paste/files-42")
	var meta struct {
		Len    int64  `json:"len"`
		Public bool   `json:"public"`
		Salt   string `json:"salt"`
		Data   string `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if rec.Code != 200 || meta.Len != int64(len(payload)) || !meta.Public || meta.Salt != "" || meta.Data != "" {
		t.Fatalf("public bundle meta: got %d %+v", rec.Code, meta)
	}
	// range reads return the raw plaintext bytes (paginated at CHUNK)
	var got []byte
	for off := int64(0); off < int64(len(payload)); {
		rec = get(h, "/api/paste/files-42/blob?offset="+fmt.Sprint(off))
		if rec.Code != 200 || rec.Body.Len() == 0 {
			t.Fatalf("public range read at %d: got %d %q", off, rec.Code, rec.Body.String())
		}
		got = append(got, rec.Body.Bytes()...)
		off += int64(rec.Body.Len())
	}
	if string(got) != string(payload) {
		t.Fatalf("public range reads lonely: got %q, want %q", got, payload)
	}
	// the /p/ page serves and double finish is idempotent under the slug
	if rec := get(h, "/p/files-42"); rec.Code != 200 {
		t.Fatalf("slug page: got %d, want 200", rec.Code)
	}
	if rec := postAs(t, h, "/api/uploads/"+init.ID+"/finish", "", cookie); rec.Code != 200 {
		t.Fatalf("double finish: got %d, want 200", rec.Code)
	}

	// abuse cases: anonymous, passphrase pairing, bad slug
	if rec := postAs(t, h, "/api/uploads", `{"len":10,"ttl":"1h","public":true}`, ""); rec.Code != 403 {
		t.Fatalf("anon public init: got %d, want 403", rec.Code)
	}
	if rec := postAs(t, h, "/api/uploads", `{"len":10,"ttl":"1h","public":true,"salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, cookie); rec.Code != 400 {
		t.Fatalf("public init with salt: got %d, want 400", rec.Code)
	}
	if rec := postAs(t, h, "/api/uploads", `{"len":10,"ttl":"1h","public":true,"slug":"nope"}`, cookie); rec.Code != 400 {
		t.Fatalf("bad slug init: got %d, want 400", rec.Code)
	}
	if rec := postAs(t, h, "/api/uploads", `{"len":10,"ttl":"1h","slug":"enc-up-42"}`, cookie); rec.Code != 400 {
		t.Fatalf("slug on encrypted init: got %d, want 400", rec.Code)
	}

	// duplicate slug: a second session finishing under a taken name -> 409,
	// original paste untouched
	rec = postAs(t, h, "/api/uploads", `{"len":3,"ttl":"1h","public":true,"slug":"files-42"}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("dup init: got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &init)
	if rec := put(t, h, fmt.Sprintf("/api/uploads/%s/0", init.ID), []byte{1, 2, 3}, ""); rec.Code != 204 {
		t.Fatalf("dup chunk: got %d", rec.Code)
	}
	if rec := postAs(t, h, "/api/uploads/"+init.ID+"/finish", "", cookie); rec.Code != 409 {
		t.Fatalf("dup finish: got %d, want 409", rec.Code)
	}
	if rec := get(h, "/api/paste/files-42"); !strings.Contains(rec.Body.String(), `"len":25`) || !strings.Contains(rec.Body.String(), `"public":true`) {
		t.Fatalf("original paste clobbered: %s", rec.Body)
	}
	// its blob is still readable and intact
	if rec := get(h, "/api/paste/files-42/blob?offset=0"); rec.Code != 200 || rec.Body.String() != string(payload[:8]) {
		t.Fatalf("original blob damaged: got %d %q", rec.Code, rec.Body.String())
	}
	// the aborted session dies cleanly
	req2 := httptest.NewRequest("DELETE", "/api/uploads/"+init.ID, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req2)
	if rec.Code != 200 {
		t.Fatalf("abort dup session: got %d", rec.Code)
	}
}

func TestPublicDisabled(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)
	t.Setenv("PUBLIC_PASTES", "false")

	// signed-in or not: the plaintext lane is off, generic 400
	if rec := postAs(t, h, "/api/paste", `{"data":"x","ttl":"1h","public":true}`, cookie); rec.Code != 400 {
		t.Fatalf("disabled public create: got %d, want 400", rec.Code)
	}
	// capability probe carries the switch so the client hides the slider
	rec := get(h, "/api/gate")
	if !strings.Contains(rec.Body.String(), `"public":false`) {
		t.Fatalf("gate public flag: %s", rec.Body)
	}
	// the bundle lane is dead too
	if rec := postAs(t, h, "/api/uploads", `{"len":10,"ttl":"1h","public":true}`, cookie); rec.Code != 400 {
		t.Fatalf("disabled public upload init: got %d, want 400", rec.Code)
	}
}

func TestUploadRoundTrip(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	// len 21 with chunks of 8: three chunks 8/8/5
	payload := make([]byte, 21)
	for i := range payload {
		payload[i] = byte(i)
	}
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h","burn":false}`)
	if rec.Code != 200 || ids.Chunks != 3 || ids.ChunkSze != 8 {
		t.Fatalf("init: got %d %s %+v", rec.Code, rec.Body, ids)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", payload[0:8], ""); rec.Code != 204 {
		t.Fatalf("chunk0: got %d %s", rec.Code, rec.Body)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/1", payload[8:16], ""); rec.Code != 204 {
		t.Fatalf("chunk1: got %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/2", payload[16:], ""); rec.Code != 204 {
		t.Fatalf("chunk2: got %d", rec.Code)
	}
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("finish: got %d %s", rec.Code, rec.Body)
	}
	rec = get(h, "/api/paste/"+ids.ID)
	var meta struct {
		Len    int64  `json:"len"`
		Data   string `json:"data"`
		Burn   bool   `json:"burn"`
		Expiry int64  `json:"expires"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &meta) != nil {
		t.Fatalf("meta parse: %s", rec.Body)
	}
	if meta.Len != 21 || meta.Data != "" || meta.Burn || meta.Expiry == 0 {
		t.Fatalf("meta wrong: %+v", meta)
	}
	// reader paginates: range GETs at most chunkBytes each
	full := make([]byte, 0, 21)
	for off := int64(0); off < 21; off += 8 {
		rec = get(h, fmt.Sprintf("/api/paste/%s/blob?offset=%d", ids.ID, off))
		if rec.Code != 200 {
			t.Fatalf("blob range %d: got %d", off, rec.Code)
		}
		full = append(full, rec.Body.Bytes()...)
	}
	if !bytes.Equal(full, payload) {
		t.Fatalf("blob full: got %v want %v", full, payload)
	}
}

func TestUploadResumeOverwrite(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", []byte("11111111"), ""); rec.Code != 204 {
		t.Fatalf("first write: %d", rec.Code)
	}
	// resume: same index overwritten with the real chunk
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", []byte("22222222"), ""); rec.Code != 204 {
		t.Fatalf("resume write: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/1", []byte("33333333"), ""); rec.Code != 204 {
		t.Fatalf("chunk1: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/2", []byte("44444"), ""); rec.Code != 204 {
		t.Fatalf("chunk2: %d", rec.Code)
	}
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("finish: %d %s", rec.Code, rec.Body)
	}
	// paginate like the reader does
	full := make([]byte, 0, 21)
	for off := int64(0); off < 21; off += 8 {
		if rec := get(h, fmt.Sprintf("/api/paste/%s/blob?offset=%d", ids.ID, off)); rec.Code != 200 {
			t.Fatalf("blob range %d: got %d", off, rec.Code)
		} else {
			full = append(full, rec.Body.Bytes()...)
		}
	}
	if string(full) != "222222223333333344444" {
		t.Fatalf("blob content: %q", string(full))
	}
}

func TestUploadFinishMissingPart(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), ""); rec.Code != 204 {
		t.Fatalf("chunk0: %d", rec.Code)
	}
	// parts 1 and 2 missing: finish fails but parts survive for retry
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 400 {
		t.Fatalf("partial finish: got %d, want 400", rec.Code)
	}
	// a stray oversized chunk must be rejected
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 9), ""); rec.Code != 400 {
		t.Fatalf("oversize chunk: got %d, want 400", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 8), ""); rec.Code != 204 {
		t.Fatalf("chunk1: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/2", make([]byte, 5), ""); rec.Code != 204 {
		t.Fatalf("chunk2: %d", rec.Code)
	}
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("retry finish: %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/paste/"+ids.ID); rec.Code != 200 {
		t.Fatalf("meta after retry finish: %d", rec.Code)
	}
	// double finish is idempotent
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("double finish: %d", rec.Code)
	}
}

func TestUploadAbortCleans(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/uploads/"+ids.ID, nil))
	if rec.Code != 200 {
		t.Fatalf("abort: %d", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), ""); rec.Code != 404 {
		t.Fatalf("chunk after abort: got %d, want 404", rec.Code)
	}
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 404 {
		t.Fatalf("finish after abort: got %d, want 404", rec.Code)
	}
	// second abort is a benign no-op
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/uploads/"+ids.ID, nil))
	if rec.Code != 200 {
		t.Fatalf("second abort: %d", rec.Code)
	}
}

func TestUploadBadRequests(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	for _, body := range []string{
		`{"len":0,"ttl":"1d"}`,                // empty
		`{"len":-1,"ttl":"1d"}`,               // negative
		`{"len":65,"ttl":"1d"}`,               // above cap
		`{"len":21,"ttl":"2w"}`,               // bad ttl
		`{"len":21}`,                          // empty ttl
		`{"len":21,"ttl":"1d","salt":"AA=="}`, // short salt
	} {
		rec := postTo(t, h, "/api/uploads", body, "")
		if rec.Code != 400 {
			t.Fatalf("init %q: got %d, want 400", body, rec.Code)
		}
	}
	// chunk path checks
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	for _, p := range []string{
		"/api/uploads/" + ids.ID + "/3",  // beyond chunk count
		"/api/uploads/" + ids.ID + "/-1", // negative
		"/api/uploads/" + ids.ID + "/xx", // junk
		"/api/uploads/abcdefgh:!/0",      // bad id charset (traversal gate)
	} {
		if rec := put(t, h, p, make([]byte, 8), ""); rec.Code == 204 {
			t.Fatalf("PUT %q: got 204, want 4xx", p)
		}
	}
}

func TestUploadSweep(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	h := build(dir, "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
	// newborn session survives a normal sweep
	sweep(dir)
	if _, err := os.Stat(filepath.Join(dir, "uploads", ids.ID)); err != nil {
		t.Fatalf("fresh upload swept: %v", err)
	}
	// age the manifest past 2h: sweep removes the whole session
	mf := filepath.Join(dir, "uploads", ids.ID, "upload.json")
	if err := os.WriteFile(mf, []byte(`{"len":21,"ttl":"1h","created":`+fmt.Sprint(time.Now().Unix()-7200)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sweep(dir)
	if _, err := os.Stat(filepath.Join(dir, "uploads", ids.ID)); !os.IsNotExist(err) {
		t.Fatalf("stale upload survived: %v", err)
	}
}

func TestBlobBurnExpiresOnRead(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	h := build(dir, "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1d","burn":true}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/2", make([]byte, 5), "")
	postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", "")
	// first meta read must flip burn into the grace window, not nuke the blob mid-download
	if rec := get(h, "/api/paste/"+ids.ID); rec.Code != 200 {
		t.Fatalf("burn meta read: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, ids.ID+".blob")); err != nil {
		t.Fatalf("blob vanished at meta read: %v", err)
	}
	if rec := get(h, "/api/paste/"+ids.ID+"/blob?offset=0"); rec.Code != 200 {
		t.Fatalf("blob in window: %d", rec.Code)
	}
	// expired meta + sweep reaps blob and meta
	reap := filepath.Join(dir, ids.ID+".json")
	if err := os.WriteFile(reap, []byte(`{"len":21,"burn":true,"expires":`+fmt.Sprint(time.Now().Unix()-1)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sweep(dir)
	if rec := get(h, "/api/paste/"+ids.ID+"/blob?offset=0"); rec.Code != 404 {
		t.Fatalf("blob after sweep: got %d, want 404", rec.Code)
	}
	// meta is gone too
	if rec := get(h, "/api/paste/"+ids.ID); rec.Code != 404 {
		t.Fatalf("meta after sweep: got %d, want 404", rec.Code)
	}
}

func TestAuthGateUpload(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "secret")
	rec := postTo(t, h, "/api/uploads", `{"len":21,"ttl":"1h"}`, "")
	if rec.Code != 401 {
		t.Fatalf("no key: got %d, want 401", rec.Code)
	}
	rec = postTo(t, h, "/api/uploads", `{"len":21,"ttl":"1h"}`, "wrong")
	if rec.Code != 401 {
		t.Fatalf("wrong key: got %d, want 401", rec.Code)
	}
	rec = postTo(t, h, "/api/uploads", `{"len":21,"ttl":"1h"}`, "secret")
	if rec.Code != 200 {
		t.Fatalf("good key: got %d %s, want 200", rec.Code, rec.Body)
	}
	var gated struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &gated) != nil || gated.ID == "" {
		t.Fatalf("no id with key: %s", rec.Body)
	}
	// chunks behind the gate too: no header -> 401, correct one -> 204
	if rec := put(t, h, "/api/uploads/"+gated.ID+"/0", make([]byte, 8), ""); rec.Code != 401 {
		t.Fatalf("ungated chunk: got %d, want 401", rec.Code)
	}
	if rec := put(t, h, "/api/uploads/"+gated.ID+"/0", make([]byte, 8), "secret"); rec.Code != 204 {
		t.Fatalf("gated chunk: got %d %s, want 204", rec.Code, rec.Body)
	}
}

// --- phase 2: identity sessions + active-shares dashboard ---
// (the webauthn ceremony itself needs a browser authenticator; these tests
// cover session-cookie auth, recording, and the dashboard listing.)

func testSession(t *testing.T, dir string) *sessions {
	t.Helper()
	s, _ := testAdmin(t, dir)
	return s
}

// testAdmin stores the owner identity and returns its id (multi-identity tests
// must not rely on ReadDir order)
func testAdmin(t *testing.T, dir string) (*sessions, string) {
	t.Helper()
	s := newSessions(dir)
	ident := identity{
		ID:    newSessionID(),
		Name:  "friend-of-tobias",
		Admin: true, // the admin surface (config, invites) tests assume an owner session
	}
	if err := s.saveIdentity(&ident); err != nil {
		t.Fatal(err)
	}
	return s, ident.ID
}

func sessionCookieFor(s *sessions) string {
	return "zp.session=" + s.sign(sessionClaims{
		Sub: func() string {
			// resolve the stored identity id
			// (only one identity was stored for this dir)
			entries, _ := os.ReadDir(filepath.Join(s.dir, "identities"))
			return strings.TrimSuffix(entries[0].Name(), ".json")
		}(),
		Exp: time.Now().Add(time.Hour).Unix(),
	})
}

// sessionCookieForID mints a cookie for a specific identity (multi-identity tests)
func sessionCookieForID(s *sessions, id string) string {
	return "zp.session=" + s.sign(sessionClaims{Sub: id, Exp: time.Now().Add(time.Hour).Unix()})
}

func TestMeEndpoint(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")

	if rec := get(h, "/api/me"); rec.Code != 200 || strings.Contains(rec.Body.String(), `"name":"friend`) {
		t.Fatalf("anon me: got %d %s, want empty name", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/me"); rec.Code == 200 {
		var me struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &me)
		if me.Name != "" {
			t.Fatalf("anon me leaked a name: %s", rec.Body)
		}
	}

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Cookie", sessionCookieFor(s))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "friend-of-tobias") {
		t.Fatalf("ident me: got %d %s", rec.Code, rec.Body)
	}
}

func TestFeatureSwitches(t *testing.T) {
	t.Run("accounts off", func(t *testing.T) {
		old := accountsOn
		accountsOn = false
		t.Cleanup(func() { accountsOn = old })
		h := build(t.TempDir(), "")

		rec := get(h, "/api/me")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"accounts":false`) {
			t.Fatalf("accounts flag: got %d %s", rec.Code, rec.Body)
		}
		// the ceremony routes disappear: dropped POSTs hit the GET / catch-all
		// and become 405 (method not allowed) - nothing identity-shaped answers
		if rec := postTo(t, h, "/api/identity/register/begin", `{"name":"x"}`, ""); rec.Code != 405 {
			t.Fatalf("register begin with accounts off: got %d, want 405", rec.Code)
		}
		if rec := postTo(t, h, "/api/identity/login/begin", "", ""); rec.Code != 405 {
			t.Fatalf("login begin with accounts off: got %d, want 405", rec.Code)
		}
		if rec := postTo(t, h, "/api/identity/logout", "", ""); rec.Code != 405 {
			t.Fatalf("logout with accounts off: got %d, want 405", rec.Code)
		}
	})

	t.Run("max ttl days", func(t *testing.T) {
		old := maxTTL
		maxTTL = 7
		t.Cleanup(func() { maxTTL = old })
		h := build(t.TempDir(), "")

		body := `{"data":"` + strings.Repeat("A", 40) + `","ttl":"8d"}`
		if rec := postTo(t, h, "/api/paste", body, ""); rec.Code != 400 {
			t.Fatalf("8d beyond 7d ceiling: got %d, want 400", rec.Code)
		}
		if rec := postTo(t, h, "/api/paste", `{"data":"`+strings.Repeat("A", 40)+`","ttl":"7d"}`, ""); rec.Code != 200 {
			t.Fatalf("7d within ceiling: got %d %s", rec.Code, rec.Body)
		}
		// /api/gate carries the ceiling for the client label
		rec := get(h, "/api/gate")
		if !strings.Contains(rec.Body.String(), `"maxTtlDays":7`) {
			t.Fatalf("gate payload: %s", rec.Body)
		}
	})

	t.Run("first user only", func(t *testing.T) {
		oldFirst, oldAlways := regFirstOnly, func() {}
		_ = oldAlways
		regFirstOnly = true
		t.Cleanup(func() { regFirstOnly = oldFirst })
		dir := t.TempDir()
		h := build(dir, "")

		// no identity yet: door open
		if rec := postTo(t, h, "/api/identity/register/begin", `{"name":"first"}`, ""); rec.Code != 200 {
			t.Fatalf("first-user bootstrap begin: got %d %s", rec.Code, rec.Body)
		}
		// one identity exists: door shut (seed directly, no ceremony needed)
		idents := filepath.Join(dir, "identities")
		if err := os.MkdirAll(idents, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(idents, "someone.json"), []byte(`{"id":"someone","name":"someone","creds":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if rec := postTo(t, h, "/api/identity/register/begin", `{"name":"late"}`, ""); rec.Code != 403 {
			t.Fatalf("registration after first user: got %d, want 403", rec.Code)
		}
		// /api/me reports registration closed
		if rec := get(h, "/api/me"); !strings.Contains(rec.Body.String(), `"open":false`) {
			t.Fatalf("me open flag: %s", rec.Body)
		}
	})

	t.Run("share cap", func(t *testing.T) {
		old := maxShares
		maxShares = 2
		t.Cleanup(func() { maxShares = old })
		dir := t.TempDir()
		s := testSession(t, dir)
		owns := newShareIndex(dir, s)
		h := build(dir, "")
		ident := t.TempDir() // reuse: make the ownership row live under the real ident id
		_ = ident

		// gadget: write the ownership rows the way record() would
		id := func(ident string, pasteID string, days int64) {
			t.Helper()
			if err := os.MkdirAll(filepath.Join(dir, "shares", ident), 0o700); err != nil {
				t.Fatal(err)
			}
			rows := filepath.Join(dir, "shares", ident, pasteID+".json")
			_ = os.WriteFile(rows, []byte(`{"created":0}`), 0o600)
			pb := filepath.Join(dir, pasteID+".json")
			_ = os.WriteFile(pb, []byte(fmt.Sprintf(`{"expires":%d}`, time.Now().Add(time.Duration(days)*24*time.Hour).Unix())), 0o600)
		}
		// what ident id does the test session carry?
		cookie := sessionCookieFor(s)
		req := httptest.NewRequest("GET", "/api/me", nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var me struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.ID == "" {
			t.Fatalf("session ident: %s %s", err, rec.Body)
		}
		id(me.ID, "act1", 1)
		if !owns.mayCreate(mustReq(cookie)) {
			t.Fatal("one active below cap: create should be allowed")
		}
		id(me.ID, "act2", 1)
		if owns.mayCreate(mustReq(cookie)) {
			t.Fatal("two actives at cap: create should be refused")
		}
		id(me.ID, "act2", -1) // same row now expired -> under cap again
		if !owns.mayCreate(mustReq(cookie)) {
			t.Fatal("expired rows do not count: create allowed again")
		}
	})
}

// mustReq: a request carrying the given cookie, for mayCreate assertions.
func mustReq(cookie string) *http.Request {
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Cookie", cookie)
	return r
}

func TestReverseShares(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)
	pget := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	pdel := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("DELETE", path, nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	ppost := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// create: happy path + validation (every drop link carries its proof)
	if rec := ppost("/api/rshare", inboxBody("trip-photos", "7d", 104857600, testProof)); rec.Code != 200 {
		t.Fatalf("create inbox: got %d %s", rec.Code, rec.Body)
	}
	if rec := ppost("/api/rshare", inboxBody("trip-photos", "7d", 1, testProof)); rec.Code != 409 {
		t.Fatalf("slug collision: got %d, want 409", rec.Code)
	}
	if rec := ppost("/api/rshare", inboxBody("ab", "7d", 1, testProof)); rec.Code != 400 {
		t.Fatalf("short slug: got %d, want 400", rec.Code)
	}
	if rec := ppost("/api/rshare", inboxBody("wrong!slug", "7d", 1, testProof)); rec.Code != 400 {
		t.Fatalf("bad slug charset: got %d, want 400", rec.Code)
	}
	if rec := ppost("/api/rshare", inboxBody("week", "31d", 1, testProof)); rec.Code != 400 {
		t.Fatalf("ttl beyond ceiling: got %d, want 400", rec.Code)
	}
	if rec := ppost("/api/rshare", inboxBody("huge", "1d", 68719476736, testProof)); rec.Code != 400 {
		t.Fatalf("maxSize beyond blob cap: got %d, want 400", rec.Code)
	}
	// list shows the owned inbox
	rec := pget("/api/rshares")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"slug":"trip-photos"`) || !strings.Contains(rec.Body.String(), `"uploads":0`) {
		t.Fatalf("list: got %d %s", rec.Code, rec.Body)
	}

	// a friend without an account sends files through the drop link: the
	// upload binds to the inbox at init and the server registers it at finish
	tripPaste := dropUpload(t, h, "trip-photos", testProof, bytes.Repeat([]byte("x"), 40))
	rec = pget("/api/rshares")
	if !strings.Contains(rec.Body.String(), `"uploads":1`) || !strings.Contains(rec.Body.String(), tripPaste) {
		t.Fatalf("list upload count: %s", rec.Body)
	}
	// public meta hides inventory, owner and the proof hash
	rec = get(h, "/api/rshare/trip-photos")
	if b := rec.Body.String(); !strings.Contains(b, `"maxSize"`) || strings.Contains(b, "owner") || strings.Contains(b, "proof") {
		t.Fatalf("public meta leak: %s", rec.Body)
	}
	// oversized upload rejected by the inbox cap at init: MAX_UPLOAD override + fresh inbox
	oldCap := maxBlobBytes
	maxBlobBytes = 1 << 20
	t.Cleanup(func() { maxBlobBytes = oldCap })
	if rec := ppost("/api/rshare", inboxBody("small", "1d", 65536, testProof)); rec.Code != 200 {
		t.Fatalf("small inbox create: %d %s", rec.Code, rec.Body)
	}
	if _, rec := initUpload(t, h, `{"len":65537,"ttl":"1h","inbox":"small","proof":"`+testProof+`"}`); rec.Code != 403 {
		t.Fatalf("oversized upload: got %d, want 403", rec.Code)
	}

	// delete with contents wipes the inbox and the registered paste
	if rec := pdel("/api/rshare/trip-photos"); rec.Code != 200 {
		t.Fatalf("delete inbox: got %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(dir, "inboxes", "trip-photos.json")); !os.IsNotExist(err) {
		t.Fatalf("inbox file survived delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, tripPaste+".json")); !os.IsNotExist(err) {
		t.Fatalf("registered paste survived inbox delete: %v", err)
	}
	if rec := pget("/api/rshares"); strings.Contains(rec.Body.String(), "trip-photos") {
		t.Fatalf("deleted inbox still listed: %s", rec.Body)
	}
	// own second inbox deletes; a missing one 404s
	if rec := pdel("/api/rshare/small"); rec.Code != 200 {
		t.Fatalf("delete own second inbox: %d %s", rec.Code, rec.Body)
	}
	if rec := pdel("/api/rshare/small"); rec.Code != 404 {
		t.Fatalf("double delete: got %d, want 404", rec.Code)
	}
	rec = postTo(t, h, "/api/rshare", `{"slug":"anontry","ttl":"1d","maxSize":1}`, "")
	if rec.Code != 401 {
		t.Fatalf("anon create: got %d, want 401", rec.Code)
	}
}

func TestSharesRecordAndList(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)
	// signed-in create records a row
	req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(fmt.Sprintf(`{"data":%q,"ttl":"1h"}`, fakePayload())))
	req.Header.Add("Cookie", cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("create: %d", rec.Code)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// record kind text: row appears, kind from meta; no data leak
	req = httptest.NewRequest("GET", "/api/shares", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var rows []struct {
		ID      string `json:"id"`
		Kind    string `json:"kind"`
		Data    string `json:"data,omitempty"`
		Expires int64  `json:"expires"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &rows) != nil {
		t.Fatalf("shares parse: %s", rec.Body)
	}
	if len(rows) != 1 || rows[0].ID != created.ID || rows[0].Kind != "text" || rows[0].Data != "" {
		t.Fatalf("rows: %+v", rows)
	}

	// anon create records nothing
	rec = post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1h"}`, fakePayload()))
	if rec.Code != 200 {
		t.Fatalf("anon create: %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/api/shares", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &rows)
	if len(rows) != 1 {
		t.Fatalf("anon create leaked into shares: %d rows", len(rows))
	}

	// expired shares self-prune from the listing
	if err := os.WriteFile(filepath.Join(dir, created.ID+".json"),
		[]byte(`{"data":"x","expires":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/api/shares", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &rows)
	if len(rows) != 0 {
		t.Fatalf("expired row survived: %+v", rows)
	}
	if _, err := os.Stat(filepath.Join(dir, "shares", func() string {
		entries, _ := os.ReadDir(filepath.Join(dir, "identities"))
		return strings.TrimSuffix(entries[0].Name(), ".json")
	}(), created.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("ownership row was not pruned with the paste")
	}
}

func TestRegistrationClosed(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	t.Setenv("REG_OPEN", "false")
	h := build(dir, "")

	// anonymous register -> 403
	rec := postTo(t, h, "/api/identity/register/begin", `{"name":"x"}`, "")
	if rec.Code != 403 {
		t.Fatalf("closed register: got %d, want 403", rec.Code)
	}
	// login stays open (nothing registered -> 404 from begin... served as 404-shaped error)
	rec = postTo(t, h, "/api/identity/login/begin", "", "")
	if rec.Code != 200 && rec.Code != 404 {
		t.Fatalf("login begin when closed: got %d, want 200 (allowlist may be empty)", rec.Code)
	}
	// signed-in attach allowed even when closed
	cookie := sessionCookieFor(s)
	req := httptest.NewRequest("POST", "/api/identity/register/begin", strings.NewReader(`{}`))
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("attach register when closed: got %d %s, want options", rec.Code, rec.Body)
	}
	// me advertises openness
	req = httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var me map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if me["open"] != false {
		t.Fatalf("open flag: %+v", me)
	}
}

// skill gate: session cookie carries Secure on HTTPS origins, stays usable
// on deliberate plain-HTTP LAN deployments (SameSite/HttpOnly asserted too).
func TestSessionCookieFlags(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	call := func(headers map[string]string) map[string]*http.Cookie {
		req := httptest.NewRequest("POST", "/api/identity/logout", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		out := map[string]*http.Cookie{}
		for _, c := range rec.Result().Cookies() {
			out[c.Name] = c
		}
		return out
	}

	// logout over plain http: clears cookie without Secure, flags intact
	got := call(nil)
	if c := got[sessionCookie]; c == nil {
		t.Fatal("no clearing cookie returned")
	} else if c.Secure {
		t.Fatal("Secure set on plain http origin")
	} else if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", c)
	}

	// proxied https: Secure present
	got = call(map[string]string{"X-Forwarded-Proto": "https"})
	if c := got[sessionCookie]; c == nil {
		t.Fatal("no cookie for https origin")
	} else if !c.Secure {
		t.Fatal("Secure missing on X-Forwarded-Proto https")
	}
}

// The finish endpoints must read the request body exactly once: sessionId
// extraction and the ceremony parser used to race over r.Body, so the second
// reader hit EOF ('registration failed' / 'invalid login response').
func TestCeremonyBodySingleRead(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")

	// begin caches the ceremony in memory
	begun, rec := func() (string, *httptest.ResponseRecorder) {
		rec := postTo(t, h, "/api/identity/register/begin", `{"name":"t"}`, "")
		if rec.Code != 200 {
			t.Fatalf("begin: %d %s", rec.Code, rec.Body)
		}
		var out struct {
			SessionID string `json:"sessionId"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.SessionID == "" {
			t.Fatalf("begin: no session id: %s", rec.Body)
		}
		return out.SessionID, rec
	}()

	// finish without a sessionId -> invalid request body, not unknown session
	rec = postTo(t, h, "/api/identity/register/finish", `{"response":{}}`, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid request body") {
		t.Fatalf("no sessionId: %d %s", rec.Code, rec.Body)
	}
	// finish with a junk (not-begun) session id -> unknown session
	rec = postTo(t, h, "/api/identity/register/finish", `{"sessionId":"nope"}`, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown session") {
		t.Fatalf("junk sessionId: %d %s", rec.Code, rec.Body)
	}
	// finish with the begun id + a non-credential payload -> parser error,
	// which proves the body reached the ceremony parser in full
	rec = postTo(t, h, "/api/identity/register/finish", `{"sessionId":"`+begun+`"}`, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "registration failed") {
		t.Fatalf("junk credential: %d %s", rec.Code, rec.Body)
	}
	// login finish behaves the same
	rec = postTo(t, h, "/api/identity/login/finish", `{"response":{}}`, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid request body") {
		t.Fatalf("login no sessionId: %d %s", rec.Code, rec.Body)
	}
	rec = postTo(t, h, "/api/identity/login/finish", `{"sessionId":"nope"}`, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown session") {
		t.Fatalf("login junk sessionId: %d %s", rec.Code, rec.Body)
	}
}

// aggregated opens counter: two meta reads = views 2, and the counter must
// survive burn-flip rewrites but NOT text-burn deletion
func TestViewsCounter(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1h","burn":true}`, fakePayload()))
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	_ = get(h, "/api/paste/"+created.ID)
	var meta struct {
		Views int `json:"views"`
	}
	_ = json.Unmarshal(get(h, "/api/paste/"+created.ID).Body.Bytes(), &meta)
	if meta.Views > 2 {
		t.Fatalf("burned text counted on deletion path: %d", meta.Views)
	}

	// non-burned bundle: meta read increments persist per open
	tinyChunks(t)
	s := testSession(t, dir)
	cookie := sessionCookieFor(s)
	// signed-in upload so the dash row records with a session cookie
	upReq := httptest.NewRequest("POST", "/api/uploads", strings.NewReader(`{"len":21,"ttl":"1h"}`))
	upReq.Header.Add("Cookie", cookie)
	urec := httptest.NewRecorder()
	h.ServeHTTP(urec, upReq)
	if urec.Code != 200 {
		t.Fatalf("signed init: %d", urec.Code)
	}
	ids := struct {
		ID       string `json:"id"`
		Chunks   int64  `json:"chunks"`
		ChunkSze int64  `json:"chunkSize"`
	}{}
	if json.Unmarshal(urec.Body.Bytes(), &ids) != nil {
		t.Fatalf("signed init body: %s", urec.Body)
	}
	put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/2", make([]byte, 5), "")
	// finish under the same cookie so the share row lands
	req := httptest.NewRequest("POST", "/api/uploads/"+ids.ID+"/finish", nil)
	req.Header.Add("Cookie", cookie)
	frec := httptest.NewRecorder()
	h.ServeHTTP(frec, req)
	if frec.Code != 200 {
		t.Fatalf("signed finish: %d", frec.Code)
	}
	var views int64
	for i := 0; i < 3; i++ {
		get(h, "/api/paste/"+ids.ID)
		_ = json.Unmarshal(get(h, "/api/paste/"+ids.ID).Body.Bytes(), &meta)
		if meta.Views < int(views) {
			t.Fatalf("views went backwards: %d -> %d", views, meta.Views)
		}
		views = int64(meta.Views)
	}
	if views < 5 {
		t.Fatalf("expected >=5 opens (1 upload + 6 meta reads), got %d", views)
	}
	// shares listing carries the counter (with the session cookie)
	dreq := httptest.NewRequest("GET", "/api/shares", nil)
	dreq.Header.Add("Cookie", cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, dreq)
	var rows []map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &rows)
	if len(rows) == 0 || rows[0]["views"] == nil {
		t.Fatalf("shares rows missing views: %v", rows)
	}
}

// display-name edit: signed-in persistence, anon rejected
func TestNameEdit(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	rec := postTo(t, h, "/api/identity/name", `{"name":"tobby"}`, "")
	if rec.Code != 401 {
		t.Fatalf("anon name edit: got %d, want 401", rec.Code)
	}
	req := httptest.NewRequest("POST", "/api/identity/name", strings.NewReader(`{"name":"tobias "}`))
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "tobias") {
		t.Fatalf("name edit: %d %s", rec.Code, rec.Body)
	}
	// me reflects the new name (session claims unchanged; identity file updated)
	req = httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Add("Cookie", cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "tobias") {
		t.Fatalf("me after rename: %s", rec.Body)
	}
	// blank/oversized names rejected
	for _, n := range []string{`{"name":""}`, `{"name":"` + strings.Repeat("x", 65) + `"}`} {
		req = httptest.NewRequest("POST", "/api/identity/name", strings.NewReader(n))
		req.Header.Add("Cookie", cookie)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("bad name %q: got %d, want 400", n, rec.Code)
		}
	}
}

// ---- admin config tab: session-gated view/patch/apply over data/config.json ----

func adminDo(h http.Handler, method, path, body, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type cfgKnob struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Set    bool   `json:"set"`
	Value  any    `json:"value"`
}
type adminView struct {
	Knobs         []cfgKnob `json:"knobs"`
	RestartNeeded bool      `json:"restartNeeded"`
}

func knobOf(t *testing.T, body []byte, name string) cfgKnob {
	t.Helper()
	var v adminView
	if json.Unmarshal(body, &v) != nil {
		t.Fatalf("unparseable admin view: %s", body)
	}
	for _, k := range v.Knobs {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("knob %q missing from view: %s", name, body)
	return cfgKnob{}
}

func TestAdminConfigGate(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	// abuse case: anonymous visitors must draw blank on all three verbs
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/admin/config", ""},
		{"PUT", "/api/admin/config", `{"maxTtlDays":10}`},
		{"POST", "/api/admin/apply", ""},
	} {
		if rec := adminDo(h, c.method, c.path, c.body, ""); rec.Code != 403 {
			t.Fatalf("anon %s %s: got %d, want 403", c.method, c.path, rec.Code)
		}
	}

	if rec := adminDo(h, "GET", "/api/admin/config", "", cookie); rec.Code != 200 {
		t.Fatalf("signed GET: got %d %s", rec.Code, rec.Body)
	} else {
		var v adminView
		if json.Unmarshal(rec.Body.Bytes(), &v) != nil {
			t.Fatalf("unparseable view: %s", rec.Body)
		}
		if len(v.Knobs) != 8 {
			t.Fatalf("want the full knob set, got %d: %s", len(v.Knobs), rec.Body)
		}
		if k := knobOf(t, rec.Body.Bytes(), "CREATE_KEY"); k.Kind != "secret" || k.Set || k.Value != nil {
			t.Fatalf("CREATE_KEY must be an unset secret, got %+v", k)
		}
		if k := knobOf(t, rec.Body.Bytes(), "PASTE_ACCESS"); k.Kind != "choice" || k.Value != "open" || k.Source != "default" {
			t.Fatalf("PASTE_ACCESS default echo wrong: %+v", k)
		}
		if k := knobOf(t, rec.Body.Bytes(), "REGISTRATION"); k.Kind != "choice" || k.Value != "open" {
			t.Fatalf("REGISTRATION default echo wrong: %+v", k)
		}
		if k := knobOf(t, rec.Body.Bytes(), "MAX_TTL_DAYS"); k.Value != float64(30) || k.Source != "default" {
			t.Fatalf("MAX_TTL_DAYS default echo wrong: %+v", k)
		}
		if v.RestartNeeded {
			t.Fatal("fresh boot must not claim a pending restart")
		}
	}
}

func TestAdminConfigPrecedence(t *testing.T) {
	// env layer (compose): reg closed through env
	t.Setenv("REG_OPEN", "false")
	dir := t.TempDir()

	// file layer overrides env for the knob it names and leaves the rest
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"registration":"open","maxTtlDays":20}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"maxTtlDays":20`) {
		t.Fatalf("file must beat env for the ceiling: %s", rec.Body)
	}
	s := testSession(t, dir) // identity belongs to the SAME dir; loaded AFTER build above
	cookie := sessionCookieFor(s)
	rec := adminDo(h, "GET", "/api/admin/config", "", cookie)
	if k := knobOf(t, rec.Body.Bytes(), "REGISTRATION"); k.Source != "file" || k.Value != "open" {
		t.Fatalf("registration file layer lost: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "PUBLIC_PASTES"); k.Source != "default" || k.Value != true {
		t.Fatalf("unnamed knob must fall through to env/default: %+v", k)
	}
	// first-user bootstrap UNCHANGED by the file (env default: no close)
	var me struct {
		Open bool `json:"open"`
	}
	json.Unmarshal(adminDo(h, "GET", "/api/me", "", cookie).Body.Bytes(), &me)
	if !me.Open {
		t.Fatal("registration file layer says open - /api/me open must stay true")
	}

	// invite close via file: registration=invite closes fresh sign-up
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"registration":"invite"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	json.Unmarshal(adminDo(h, "GET", "/api/me", "", cookie).Body.Bytes(), &me)
	if me.Open {
		t.Fatal("registration file invite must close fresh registration for /api/me")
	}

	// env-only fallback: no file -> the boot layer resurfaces (REG_OPEN env
	// read lives at the guard; int ceiling returns to the init()-default 30)
	if err := os.Remove(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"maxTtlDays":30`) {
		t.Fatalf("boot ceiling must resurface without the file: %s", rec.Body)
	}
	json.Unmarshal(adminDo(h, "GET", "/api/me", "", cookie).Body.Bytes(), &me)
	if me.Open {
		t.Fatal("env REG_OPEN=false must resurface without the file")
	}
}

func TestAdminConfigValidation(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)
	bad := []string{
		`{"maxTtlDays":0}`,             // below floor
		`{"maxTtlDays":400}`,           // above ceiling
		`{"maxShares":-1}`,             // negative
		`{"maxUpload":100}`,            // below 1 MiB
		`{"chunk":1024}`,               // below 64 KiB
		`{"chunk":67108865}`,           // above 64 MiB
		`{"chunk":68719476736}`,        // chunk above maxUpload headroom
		`{"regOpen":"yes"}`,            // wrong type
		`{"accountsOff":true}`,         // unknown field: USER_ACCOUNTS is env-only on purpose
		`{"pasteAccess":"chaos"}`,      // invalid mode
		`{"registration":"chaos"}`,     // invalid mode
		`{"pasteAccess":"passphrase"}`, // passphrase with no key anywhere
		`not-json`,                     // undecodable
	}
	for _, b := range bad {
		if rec := adminDo(h, "PUT", "/api/admin/config", b, cookie); rec.Code != 400 {
			t.Fatalf("bad patch %s: got %d, want 400", b, rec.Code)
		}
	}
	// the file must be untouched by the whole failed batch
	if _, err := os.Stat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Fatal("failed puts must not have written a config file")
	}
}

func TestAdminConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	rec := adminDo(h, "PUT", "/api/admin/config", `{"maxTtlDays":200,"createKey":"gate-pass","pasteAccess":"passphrase","registration":"invite"}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("PUT: got %d %s", rec.Code, rec.Body)
	}
	if k := knobOf(t, rec.Body.Bytes(), "MAX_TTL_DAYS"); k.Source != "file" || k.Value != float64(200) {
		t.Fatalf("view after PUT: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "PASTE_ACCESS"); k.Source != "file" || k.Value != "passphrase" {
		t.Fatalf("PASTE_ACCESS view after PUT: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "REGISTRATION"); k.Source != "file" || k.Value != "invite" {
		t.Fatalf("REGISTRATION view after PUT: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "CREATE_KEY"); !k.Set || k.Value != nil {
		t.Fatalf("CREATE_KEY masked in view: %+v", k)
	}
	if !strings.Contains(rec.Body.String(), `"restartNeeded":true`) {
		t.Fatalf("PUT after boot must flag restart: %s", rec.Body)
	}
	// frozen contract: the RUNNING process must not adopt the file values -
	// a mid-boot ceiling change would strand in-flight chunked uploads
	if rec := get(h, "/api/gate"); strings.Contains(rec.Body.String(), `"maxTtlDays":200`) {
		t.Fatalf("running knobs must stay frozen until the apply-restart: %s", rec.Body)
	}
	// storage: 0600, masked secret readable, but never echoed
	fi, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode: %v %v", err, fi)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if !strings.Contains(string(raw), `"createKey":"gate-pass"`) {
		t.Fatalf("gate key not persisted: %s", raw)
	}

	// the boot applies the file: a pristine process shows the saved state live
	h2 := build(dir, "")
	rec2 := adminDo(h2, "GET", "/api/admin/config", "", cookie)
	if k := knobOf(t, rec2.Body.Bytes(), "MAX_TTL_DAYS"); k.Source != "file" || k.Value != float64(200) {
		t.Fatalf("fresh boot lost the file layer: %+v", k)
	}
	if strings.Contains(rec2.Body.String(), `"restartNeeded":true`) {
		t.Fatal("a boot that loaded the file must not claim a pending restart", rec2.Body)
	}
	if rec := get(h2, "/api/gate"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"maxTtlDays":200`) {
		t.Fatalf("gate echo after boot: got %d %s", rec.Code, rec.Body)
	}

	// the create-gate must follow the file key: anon 401, bearer 200
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())
	if rec := adminDo(h2, "POST", "/api/paste", body, ""); rec.Code != 401 {
		t.Fatalf("create without gate key: got %d, want 401", rec.Code)
	}
	req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer gate-pass")
	recOk := httptest.NewRecorder()
	h2.ServeHTTP(recOk, req)
	if recOk.Code != 200 {
		t.Fatalf("create with file gate key: got %d %s", recOk.Code, recOk.Body)
	}
}

func TestAdminConfigRestartFlow(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	var calls atomic.Int32 // the hook fires on adminApply's goroutine
	restartServer = func() { calls.Add(1) }
	defer func() { restartServer = nil }()

	if rec := adminDo(h, "POST", "/api/admin/apply", "", cookie); rec.Code != 200 {
		t.Fatalf("apply: got %d %s", rec.Code, rec.Body)
	}
	// second apply while the first drain is pending must 409
	if rec := adminDo(h, "POST", "/api/admin/apply", "", cookie); rec.Code != 409 {
		t.Fatalf("double apply: got %d, want 409", rec.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("restart hook fired before its 300ms grace window")
	}
	time.Sleep(600 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("restart hook fired %d times, want exactly 1", n)
	}
}

// ---- v0.12.1: exclusive paste-access + registration modes ----

// old config files migrate: the legacy locked/createKey and
// regOpen/userRegistration encodings resolve to the exclusive modes without
// an admin visit, and a new-shape PUT clears the legacy fields it supersedes
func TestAdminConfigMigration(t *testing.T) {
	dir := t.TempDir()
	// legacy: locked=true wins the stricter slot; the key stays set in the file
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"locked":true,"createKey":"old-key"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":true`) || strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("legacy locked file must migrate to members mode, gate off: %s", rec.Body)
	}
	s := testSession(t, dir)
	cookie := sessionCookieFor(s)
	rec := adminDo(h, "GET", "/api/admin/config", "", cookie)
	if k := knobOf(t, rec.Body.Bytes(), "PASTE_ACCESS"); k.Value != "members" || k.Source != "file" {
		t.Fatalf("legacy locked must echo as members/file: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "CREATE_KEY"); !k.Set {
		t.Fatalf("legacy key must stay masked-set: %+v", k)
	}

	// legacy: regOpen=false migrates to invite; a new-shape PUT replaces it
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"regOpen":false,"locked":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	rec = adminDo(h, "GET", "/api/admin/config", "", cookie)
	if k := knobOf(t, rec.Body.Bytes(), "REGISTRATION"); k.Value != "invite" || k.Source != "file" {
		t.Fatalf("legacy regOpen=false must echo as invite/file: %+v", k)
	}
	if k := knobOf(t, rec.Body.Bytes(), "PASTE_ACCESS"); k.Value != "open" {
		t.Fatalf("legacy locked=false must echo as open: %+v", k)
	}
	if rec := adminDo(h, "PUT", "/api/admin/config", `{"pasteAccess":"open","registration":"open"}`, cookie); rec.Code != 200 {
		t.Fatalf("PUT over legacy file: got %d %s", rec.Code, rec.Body)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(raw), `"regOpen"`) || strings.Contains(string(raw), `"locked"`) {
		t.Fatalf("new-shape PUT must clear the legacy fields it supersedes: %s", raw)
	}
	if k := knobOf(t, adminDo(h, "GET", "/api/admin/config", "", cookie).Body.Bytes(), "REGISTRATION"); k.Value != "open" || k.Source != "file" {
		t.Fatal("new registration field did not persist")
	}
}

// the three paste-access modes are exclusive: open ignores a stale key,
// passphrase gates by bearer, members by session
func TestPasteAccessModes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"pasteAccess":"passphrase","createKey":"mode-pass"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"enabled":true`) || strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("passphrase mode probe: %s", rec.Body)
	}
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())
	if rec := adminDo(h, "POST", "/api/paste", body, ""); rec.Code != 401 {
		t.Fatalf("passphrase mode anon create: got %d, want 401", rec.Code)
	}
	req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer mode-pass")
	recOk := httptest.NewRecorder()
	h.ServeHTTP(recOk, req)
	if recOk.Code != 200 {
		t.Fatalf("passphrase mode bearer create: got %d %s", recOk.Code, recOk.Body)
	}

	// members mode: the session is the only gate; a stale key must not demand a bearer
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"pasteAccess":"members","createKey":"stale-key"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	if rec := get(h, "/api/gate"); strings.Contains(rec.Body.String(), `"enabled":true`) || !strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("members mode probe: %s", rec.Body)
	}
	if rec := adminDo(h, "POST", "/api/paste", body, ""); rec.Code != 403 {
		t.Fatalf("members mode anon create: got %d, want 403", rec.Code)
	}
	s := testSession(t, dir)
	if rec := adminDo(h, "POST", "/api/paste", body, sessionCookieFor(s)); rec.Code != 200 {
		t.Fatalf("members mode signed create: got %d %s", rec.Code, rec.Body)
	}

	// open mode with a stale key in the file: no gate at all
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"pasteAccess":"open","createKey":"stale-key"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	if rec := get(h, "/api/gate"); strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("open mode must not enable the gate: %s", rec.Body)
	}
	if rec := adminDo(h, "POST", "/api/paste", body, ""); rec.Code != 200 {
		t.Fatalf("open mode anon create: got %d %s", rec.Code, rec.Body)
	}
}

// the admin surface is admin-only: a signed-in member WITHOUT the flag gets
// 403 on the config, the identities list and invites, and /api/me carries the
// flag so the client can hide the tab
func TestAdminOnlySurface(t *testing.T) {
	dir := t.TempDir()
	s, ownerID := testAdmin(t, dir)
	h := build(dir, "")

	second := identity{ID: newSessionID(), Name: "friend-two"}
	if err := s.saveIdentity(&second); err != nil {
		t.Fatal(err)
	}
	member := sessionCookieForID(s, second.ID)

	var me struct {
		Admin bool `json:"admin"`
		Name  string
	}
	json.Unmarshal(get(h, "/api/me").Body.Bytes(), &me) // anon: no admin key
	json.Unmarshal(adminDo(h, "GET", "/api/me", "", member).Body.Bytes(), &me)
	if me.Admin || me.Name != "friend-two" {
		t.Fatalf("member me must be non-admin: %s", me.Name)
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/admin/config", ""},
		{"PUT", "/api/admin/config", `{"maxTtlDays":10}`},
		{"GET", "/api/admin/identities", ""},
		{"PUT", "/api/admin/identities/" + second.ID, `{"admin":true}`},
		{"POST", "/api/admin/invites", `{}`},
	} {
		if rec := adminDo(h, c.method, c.path, c.body, member); rec.Code != 403 {
			t.Fatalf("member %s %s: got %d, want 403", c.method, c.path, rec.Code)
		}
	}
	// the admin session still reaches everything
	if rec := adminDo(h, "GET", "/api/admin/identities", "", sessionCookieForID(s, ownerID)); rec.Code != 200 {
		t.Fatalf("admin identities list: got %d %s", rec.Code, rec.Body)
	}
}

// promotion: the admin grants and revokes the flag; the last admin can never
// be demoted, so the instance never loses its door
func TestAdminPromoteDemote(t *testing.T) {
	dir := t.TempDir()
	s, ownerID := testAdmin(t, dir)
	h := build(dir, "")
	adminCookie := sessionCookieForID(s, ownerID)

	second := identity{ID: newSessionID(), Name: "friend-two"}
	if err := s.saveIdentity(&second); err != nil {
		t.Fatal(err)
	}
	member := sessionCookieForID(s, second.ID)

	// promote the member
	rec := adminDo(h, "PUT", "/api/admin/identities/"+second.ID, `{"admin":true}`, adminCookie)
	if rec.Code != 200 {
		t.Fatalf("promote: got %d %s", rec.Code, rec.Body)
	}
	var me struct {
		Admin bool `json:"admin"`
	}
	json.Unmarshal(adminDo(h, "GET", "/api/me", "", member).Body.Bytes(), &me)
	if !me.Admin {
		t.Fatal("promoted member must read admin:true on /api/me")
	}

	// demote again (owner remains) - then the last-admin guard applies
	if rec := adminDo(h, "PUT", "/api/admin/identities/"+second.ID, `{"admin":false}`, adminCookie); rec.Code != 200 {
		t.Fatalf("demote member: got %d %s", rec.Code, rec.Body)
	}

	// the last admin cannot be demoted (self-demotion lockout guard)
	if rec := adminDo(h, "PUT", "/api/admin/identities/"+ownerID, `{"admin":false}`, adminCookie); rec.Code != 400 {
		t.Fatalf("demote last admin: got %d, want 400", rec.Code)
	}

	// handover works once another admin exists
	if rec := adminDo(h, "PUT", "/api/admin/identities/"+second.ID, `{"admin":true}`, adminCookie); rec.Code != 200 {
		t.Fatalf("promote for handover: got %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "PUT", "/api/admin/identities/"+ownerID, `{"admin":false}`, adminCookie); rec.Code != 200 {
		t.Fatalf("handover demote: got %d %s", rec.Code, rec.Body)
	}
	// the demoted admin loses the surface
	if rec := adminDo(h, "GET", "/api/admin/config", "", adminCookie); rec.Code != 403 {
		t.Fatalf("demoted admin config: got %d, want 403", rec.Code)
	}
	// the new admin holds the door
	if rec := adminDo(h, "GET", "/api/admin/config", "", member); rec.Code != 200 {
		t.Fatalf("new admin config: got %d %s", rec.Code, rec.Body)
	}

	// abuse: unknown and malformed ids -> 404 (ServeMux path-cleaning answers
	// dot-segment traversal with its own redirect before any handler runs)
	for _, path := range []string{
		"/api/admin/identities/AAAAAAAAAAAAAAAAAAAAAA", // 22 b64url chars, no such identity
		"/api/admin/identities/bad!!id",                // not base64url
		"/api/admin/identities/short",                  // not an identity id
	} {
		if rec := adminDo(h, "PUT", path, `{"admin":true}`, member); rec.Code != 404 {
			t.Fatalf("promote %s: got %d, want 404", path, rec.Code)
		}
	}
}

// instances predating the admin field keep their door: the oldest identity
// file is promoted at boot; ADMIN_ID names the admin explicitly and wins
func TestAdminMigration(t *testing.T) {
	dir := t.TempDir()
	s := newSessions(dir)
	first := identity{ID: newSessionID(), Name: "first-friend"}
	second := identity{ID: newSessionID(), Name: "second-friend"}
	if err := s.saveIdentity(&first); err != nil {
		t.Fatal(err)
	}
	if err := s.saveIdentity(&second); err != nil {
		t.Fatal(err)
	}
	// deterministic mtimes: the first file is the oldest
	old := time.Now().Add(-48 * time.Hour)
	for _, id := range []string{first.ID, second.ID} {
		if err := os.Chtimes(filepath.Join(dir, "identities", id+".json"), old, old); err != nil {
			t.Fatal(err)
		}
	}
	oldSecond := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "identities", second.ID+".json"), oldSecond, oldSecond); err != nil {
		t.Fatal(err)
	}
	build(dir, "")
	var firstFlag struct {
		Admin bool `json:"admin"`
	}
	b, _ := os.ReadFile(filepath.Join(dir, "identities", first.ID+".json"))
	json.Unmarshal(b, &firstFlag)
	if !firstFlag.Admin {
		t.Fatal("oldest identity must be promoted to admin at boot")
	}
	b, _ = os.ReadFile(filepath.Join(dir, "identities", second.ID+".json"))
	var secondFlag struct {
		Admin bool `json:"admin"`
	}
	json.Unmarshal(b, &secondFlag)
	if secondFlag.Admin {
		t.Fatal("only the oldest identity may be promoted")
	}

	// ADMIN_ID overrides the mtime pick (idempotent when an admin exists)
	t.Setenv("ADMIN_ID", second.ID)
	h := build(dir, "")
	b, _ = os.ReadFile(filepath.Join(dir, "identities", second.ID+".json"))
	secondFlag = struct {
		Admin bool `json:"admin"`
	}{}
	json.Unmarshal(b, &secondFlag)
	if secondFlag.Admin {
		t.Fatal("ADMIN_ID must not fire while an admin exists")
	}
	if rec := adminDo(h, "GET", "/api/admin/identities", "", sessionCookieForID(s, first.ID)); rec.Code != 200 {
		t.Fatal("existing admin keeps the surface")
	}

	// a fresh store without any admin: ADMIN_ID promotes the named identity
	dir2 := t.TempDir()
	s2 := newSessions(dir2)
	third := identity{ID: newSessionID(), Name: "named-admin"}
	if err := s2.saveIdentity(&third); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMIN_ID", third.ID)
	build(dir2, "")
	b, _ = os.ReadFile(filepath.Join(dir2, "identities", third.ID+".json"))
	thirdFlag := struct {
		Admin bool `json:"admin"`
	}{}
	json.Unmarshal(b, &thirdFlag)
	if !thirdFlag.Admin {
		t.Fatal("ADMIN_ID must promote the named identity when no admin exists")
	}
}

// the janitor must not eat the admin config: a bare {"maxTtlDays":14} parses
// as an all-zero paste (expires 0 < now) and would otherwise vanish on the
// very first sweep
func TestSweepKeepsConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"maxTtlDays":14}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sweep(dir)
	if _, err := os.Stat(p); os.IsNotExist(err) {
		t.Fatal("sweep deleted data/config.json")
	}
}

// ---- v0.11: locked compose lane + invite links ----

func TestLockedCompose(t *testing.T) {
	t.Setenv("LOCKED", "true")
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())

	// the gate probe carries the posture so the client can render the lock card
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("gate probe locked flag: %s", rec.Body)
	}

	// abuse case: anonymous visitors must not create anything
	if rec := adminDo(h, "POST", "/api/paste", body, ""); rec.Code != 403 {
		t.Fatalf("anon create locked: got %d, want 403", rec.Code)
	}
	if rec := adminDo(h, "POST", "/api/uploads", `{"len":100,"ttl":"1d"}`, ""); rec.Code != 403 {
		t.Fatalf("anon upload init locked: got %d, want 403", rec.Code)
	}
	if rec := adminDo(h, "POST", "/api/uploads/abcdefghijk/finish", "", ""); rec.Code != 403 {
		t.Fatalf("anon upload finish locked: got %d, want 403", rec.Code)
	}

	// reads stay open for anonymous visitors - the zero-knowledge contract
	// never depends on an account
	if rec := get(h, "/api/gate"); rec.Code != 200 {
		t.Fatalf("gate probe: got %d", rec.Code)
	}

	// signed-in identities create freely
	if rec := adminDo(h, "POST", "/api/paste", body, cookie); rec.Code != 200 {
		t.Fatalf("signed create locked: got %d %s", rec.Code, rec.Body)
	}
}

func TestLockedConfigKnob(t *testing.T) {
	// file layer beats env for the lock switch
	t.Setenv("LOCKED", "true")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"locked":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":false`) {
		t.Fatalf("file lock=false must beat env=true: %s", rec.Body)
	}
	if err := os.Remove(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	h = build(dir, "")
	if rec := get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("env lock resurfaces without the file: %s", rec.Body)
	}
}

func TestInviteLifecycle(t *testing.T) {
	// a closed instance is the invite mode's home turf
	t.Setenv("REG_OPEN", "false")
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	// anonymous admin surface is closed
	if rec := adminDo(h, "POST", "/api/admin/invites", `{}`, ""); rec.Code != 403 {
		t.Fatalf("anon invite create: got %d, want 403", rec.Code)
	}
	if rec := adminDo(h, "GET", "/api/admin/invites", "", ""); rec.Code != 403 {
		t.Fatalf("anon invite list: got %d, want 403", rec.Code)
	}

	// mint: default single use
	rec := adminDo(h, "POST", "/api/admin/invites", `{"uses":2}`, cookie)
	if rec.Code != 200 {
		t.Fatalf("invite create: got %d %s", rec.Code, rec.Body)
	}
	var minted struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &minted) != nil || len(minted.Token) != 22 {
		t.Fatalf("invite token shape: %s", rec.Body)
	}

	// list shows it
	rec = adminDo(h, "GET", "/api/admin/invites", "", cookie)
	if !strings.Contains(rec.Body.String(), `"uses":0`) || !strings.Contains(rec.Body.String(), `"maxUses":2`) {
		t.Fatalf("invite list missing row: %s", rec.Body)
	}

	// unit-level gate: closed registration rejects no-token anon, accepts the live token
	if ok, why := s.inviteGate(""); ok {
		t.Fatal("closed instance must reject an absent token")
	} else if !strings.Contains(why, "closed") {
		t.Fatalf("why: %q", why)
	}
	if ok, _ := s.inviteGate(minted.Token); !ok {
		t.Fatal("live invite must pass the gate")
	}
	if ok, _ := s.inviteGate("!!bad-token-shape!!"); ok {
		t.Fatal("malformed token must fail")
	}
	if ok, _ := s.inviteGate(strings.Repeat("A", 22)); ok {
		t.Fatal("unknown token must fail")
	}

	// consume: two uses allowed, third rejected, file gone at exhaustion
	s.inviteConsume(minted.Token)
	if ok, _ := s.inviteGate(minted.Token); !ok {
		t.Fatal("second use still valid")
	}
	s.inviteConsume(minted.Token)
	if ok, _ := s.inviteGate(minted.Token); ok {
		t.Fatal("exhausted invite must fail the gate")
	}
	if _, err := os.Stat(filepath.Join(invitesDir(dir), minted.Token+".json")); !os.IsNotExist(err) {
		t.Fatal("exhausted invite file not removed")
	}

	// revoke: delete endpoint removes the invite file
	rec = adminDo(h, "POST", "/api/admin/invites", `{}`, cookie)
	json.Unmarshal(rec.Body.Bytes(), &minted)
	if rec := adminDo(h, "DELETE", "/api/admin/invites/"+minted.Token, "", cookie); rec.Code != 200 {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	if ok, _ := s.inviteGate(minted.Token); ok {
		t.Fatal("revoked invite must fail")
	}
	// idempotent second revoke
	if rec := adminDo(h, "DELETE", "/api/admin/invites/"+minted.Token, "", cookie); rec.Code != 200 {
		t.Fatalf("second revoke: got %d", rec.Code)
	}
	// bad token charset on the delete path
	if rec := adminDo(h, "DELETE", "/api/admin/invites/bad!!", "", cookie); rec.Code != 404 {
		t.Fatalf("bad revoke token: got %d, want 404", rec.Code)
	}
}

func TestInviteRegisterFlow(t *testing.T) {
	// closed instance: begin carries the invite; finish re-validates and
	// consumes only on success. The webauthn ceremony itself cannot run on an
	// IP-literal httptest host (begin 400s) - the invite gate logic around it
	// is what these assertions cover.
	t.Setenv("REG_OPEN", "false")
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")

	rec := adminDo(h, "POST", "/api/admin/invites", `{}`, sessionCookieFor(s))
	var minted struct {
		Token string `json:"token"`
	}
	json.Unmarshal(rec.Body.Bytes(), &minted)

	// anon begin WITHOUT token -> 403 closed (pre-existing posture)
	if rec := adminDo(h, "POST", "/api/identity/register/begin", `{"name":"x"}`, ""); rec.Code != 403 {
		t.Fatalf("anon begin closed: got %d, want 403", rec.Code)
	}
	// anon begin with a MALFORMED token -> 403 with the malformed message
	if rec := adminDo(h, "POST", "/api/identity/register/begin", `{"name":"x","invite":"bad!!"}`, ""); rec.Code != 403 || !strings.Contains(rec.Body.String(), "malformed") {
		t.Fatalf("anon begin malformed invite: got %d %s", rec.Code, rec.Body)
	}
	// anon begin with a LIVE token passes the invite gate and reaches the
	// ceremony (httptest.NewRequest carries Host example.com - a domain, so
	// webauthn builds fine and the begin answers with real options)
	rec = adminDo(h, "POST", "/api/identity/register/begin", `{"name":"invited","invite":"`+minted.Token+`"}`, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"sessionId"`) {
		t.Fatalf("invited begin should run the ceremony: got %d %s", rec.Code, rec.Body)
	}
	// the invite is NOT consumed by a begin that never finishes
	if ok, _ := s.inviteGate(minted.Token); !ok {
		t.Fatal("abandoned ceremony must not burn the invite")
	}
}

func TestLockedAdminPersistence(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	cookie := sessionCookieFor(s)

	// PUT members mode via the admin API and verify the file layer reflects it
	body := `{"pasteAccess":"members"}`
	rec := adminDo(h, "PUT", "/api/admin/config", body, cookie)
	if rec.Code != 200 {
		t.Fatalf("members put: got %d %s", rec.Code, rec.Body)
	}
	if k := knobOf(t, rec.Body.Bytes(), "PASTE_ACCESS"); k.Source != "file" || k.Value != "members" {
		t.Fatalf("paste access knob must be file members after put: %+v", k)
	}

	// A fresh boot must load the file layer and enforce the lock
	h = build(dir, "")
	if rec = get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("fresh boot must see file members mode: %s", rec.Body)
	}
	if rec = adminDo(h, "POST", "/api/paste", fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload()), ""); rec.Code != 403 {
		t.Fatalf("anon create must be locked after reboot: got %d", rec.Code)
	}

	// Clearing the mode via UI persists the unlock
	if rec = adminDo(h, "PUT", "/api/admin/config", `{"pasteAccess":"open"}`, cookie); rec.Code != 200 {
		t.Fatalf("pasteAccess=open put: got %d %s", rec.Code, rec.Body)
	}
	h = build(dir, "")
	if rec = get(h, "/api/gate"); !strings.Contains(rec.Body.String(), `"locked":false`) {
		t.Fatalf("fresh boot must see file open mode: %s", rec.Body)
	}
}

// ---- security hardening suite: abuse cases first (AGENTS.md §10) ----

// softKey is a software passkey (ECDSA P-256, "none" attestation) so the real
// go-webauthn registration ceremony runs in-process.
type softKey struct {
	priv   *ecdsa.PrivateKey
	credID []byte
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &softKey{priv: priv, credID: id}
}

// finishBody answers a register/begin challenge for RP "localhost".
func (k *softKey) finishBody(t *testing.T, sid, challenge string) string {
	t.Helper()
	pub, err := k.priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("localhost"))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, 0x45, 0, 0, 0, 0) // UP|UV|AT, signCount 0
	auth = append(auth, make([]byte, 16)...)
	auth = append(auth, byte(len(k.credID)>>8), byte(len(k.credID)))
	auth = append(auth, k.credID...)
	auth = append(auth, cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		t.Fatal(err)
	}
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": challenge, "origin": "http://localhost"})
	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{
		"sessionId": sid, "id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64(cdj), "attestationObject": b64(att)},
	})
	return string(body)
}

// ceremonyPost: passkey ceremonies need a domain RP ID (IP hosts are refused)
func ceremonyPost(h http.Handler, path, body, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Host = "localhost"
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func regBegin(t *testing.T, h http.Handler, body, cookie string) (sid, challenge string) {
	t.Helper()
	rec := ceremonyPost(h, "/api/identity/register/begin", body, cookie)
	if rec.Code != 200 {
		t.Fatalf("register begin: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		SessionID string `json:"sessionId"`
		Options   struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.SessionID == "" || out.Options.PublicKey.Challenge == "" {
		t.Fatalf("register begin: bad options %s", rec.Body)
	}
	return out.SessionID, out.Options.PublicKey.Challenge
}

func regFinish(h http.Handler, body, cookie string) *httptest.ResponseRecorder {
	return ceremonyPost(h, "/api/identity/register/finish", body, cookie)
}

// raceFinishes releases all finishes at once and returns their status codes.
func raceFinishes(h http.Handler, bodies []string) []int {
	codes := make([]int, len(bodies))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, b := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = regFinish(h, b, "").Code
		}()
	}
	close(start)
	wg.Wait()
	return codes
}

// F1: attaching a passkey must not clear admin nor write back the stale
// begin-time snapshot (a rename mid-ceremony survives)
func TestAttachKeepsAdmin(t *testing.T) {
	dir := t.TempDir()
	s, ownerID := testAdmin(t, dir)
	owner := loadIdentity(filepath.Join(dir, "identities"), ownerID)
	owner.Creds = []webauthn.Credential{{ID: []byte("seed-credential-0001")}}
	if err := s.saveIdentity(owner); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	cookie := sessionCookieForID(s, ownerID)
	sid, ch := regBegin(t, h, `{}`, cookie)
	if rec := postAs(t, h, "/api/identity/name", `{"name":"renamed-mid-ceremony"}`, cookie); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := regFinish(h, newSoftKey(t).finishBody(t, sid, ch), cookie); rec.Code != 200 {
		t.Fatalf("attach finish: %d %s", rec.Code, rec.Body)
	}
	got := loadIdentity(filepath.Join(dir, "identities"), ownerID)
	if got == nil || !got.Admin {
		t.Fatalf("attach cleared admin: %+v", got)
	}
	if got.Name != "renamed-mid-ceremony" {
		t.Fatalf("attach wrote back the begin snapshot: name %q", got.Name)
	}
	if len(got.Creds) != 2 {
		t.Fatalf("want both credentials, got %d", len(got.Creds))
	}
}

// identity-store mutex: concurrent first registrations elect exactly one admin
func TestConcurrentFirstRegistrationOneAdmin(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")
	bodies := make([]string, 8)
	for i := range bodies {
		sid, ch := regBegin(t, h, `{"name":"racer"}`, "")
		bodies[i] = newSoftKey(t).finishBody(t, sid, ch)
	}
	codes := raceFinishes(h, bodies)
	admins := 0
	for _, i := range listIdentities(filepath.Join(dir, "identities")) {
		if i.Admin {
			admins++
		}
	}
	if admins != 1 {
		t.Fatalf("%d admins after concurrent first registrations (codes %v), want 1", admins, codes)
	}
}

// identity-store mutex: mutual demotion never leaves the instance without an admin
func TestConcurrentDemotionKeepsAdmin(t *testing.T) {
	dir := t.TempDir()
	s, a := testAdmin(t, dir)
	b := identity{ID: newSessionID(), Name: "second-admin", Admin: true}
	if err := s.saveIdentity(&b); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	ca, cb := sessionCookieForID(s, a), sessionCookieForID(s, b.ID)
	idents := filepath.Join(dir, "identities")
	for round := 0; round < 50; round++ {
		for _, id := range []string{a, b.ID} {
			i := loadIdentity(idents, id)
			i.Admin = true
			if err := s.saveIdentity(i); err != nil {
				t.Fatal(err)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, c := range []struct{ target, cookie string }{{b.ID, ca}, {a, cb}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				adminDo(h, "PUT", "/api/admin/identities/"+c.target, `{"admin":false}`, c.cookie)
			}()
		}
		close(start)
		wg.Wait()
		admins := 0
		for _, i := range listIdentities(idents) {
			if i.Admin {
				admins++
			}
		}
		if admins == 0 {
			t.Fatalf("round %d: mutual demotion left zero admins", round)
		}
	}
}

// F4: a single-use invite yields exactly one identity under concurrent finishes
func TestInviteSingleUseUnderRace(t *testing.T) {
	t.Setenv("REG_OPEN", "false")
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	rec := adminDo(h, "POST", "/api/admin/invites", `{"uses":1}`, sessionCookieFor(s))
	var minted struct {
		Token string `json:"token"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &minted) != nil {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	bodies := make([]string, 8)
	for i := range bodies {
		sid, ch := regBegin(t, h, `{"name":"invited","invite":"`+minted.Token+`"}`, "")
		bodies[i] = newSoftKey(t).finishBody(t, sid, ch)
	}
	codes := raceFinishes(h, bodies)
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("single-use invite: %d successful registrations (codes %v), want 1", ok, codes)
	}
	if n := s.identCount(); n != 2 {
		t.Fatalf("identities: %d, want 2", n)
	}
	if _, found := loadInvite(dir, minted.Token); found {
		t.Fatal("exhausted invite file survived")
	}
}

// F5: a credential id that already belongs to an identity is refused
func TestDuplicateCredentialRejected(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")
	k := newSoftKey(t)
	sid, ch := regBegin(t, h, `{"name":"first"}`, "")
	if rec := regFinish(h, k.finishBody(t, sid, ch), ""); rec.Code != 200 {
		t.Fatalf("first registration: %d %s", rec.Code, rec.Body)
	}
	sid, ch = regBegin(t, h, `{"name":"impostor"}`, "")
	rec := regFinish(h, k.finishBody(t, sid, ch), "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("duplicate credential (fresh): got %d %s, want 400", rec.Code, rec.Body)
	}
	idents := listIdentities(filepath.Join(dir, "identities"))
	if len(idents) != 1 {
		t.Fatalf("duplicate registration stored an identity: %d", len(idents))
	}
	// the owner re-attaching the same key is refused too
	s := newSessions(dir)
	cookie := sessionCookieForID(s, idents[0].ID)
	sid, ch = regBegin(t, h, `{}`, cookie)
	if rec := regFinish(h, k.finishBody(t, sid, ch), cookie); rec.Code != 400 {
		t.Fatalf("duplicate credential (attach): got %d %s, want 400", rec.Code, rec.Body)
	}
	if got := loadIdentity(filepath.Join(dir, "identities"), idents[0].ID); len(got.Creds) != 1 {
		t.Fatalf("attach duplicated the credential: %d creds", len(got.Creds))
	}
}

// F2: pending ceremonies are capped
func TestCeremonyCap(t *testing.T) {
	old := ceremonyCap
	ceremonyCap = 2
	t.Cleanup(func() { ceremonyCap = old })
	h := build(t.TempDir(), "")
	regBegin(t, h, `{}`, "")
	if rec := ceremonyPost(h, "/api/identity/login/begin", `{}`, ""); rec.Code != 200 {
		t.Fatalf("login begin: %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/api/identity/register/begin", "/api/identity/login/begin"} {
		if rec := ceremonyPost(h, path, `{}`, ""); rec.Code != 429 || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("%s over cap: got %d %s, want 429", path, rec.Code, rec.Body)
		}
	}
}

// F2: stale entries are pruned by the next begin, so the cap frees up
func TestCeremonyPrune(t *testing.T) {
	old, oldCap := ceremonyNow, ceremonyCap
	ceremonyCap = 1
	t.Cleanup(func() { ceremonyNow, ceremonyCap = old, oldCap })
	h := build(t.TempDir(), "")
	regBegin(t, h, `{}`, "")
	ceremonyNow = func() time.Time { return time.Now().Add(3 * time.Minute) }
	if rec := ceremonyPost(h, "/api/identity/login/begin", `{}`, ""); rec.Code != 200 {
		t.Fatalf("begin after the stale entry aged out: got %d %s, want 200", rec.Code, rec.Body)
	}
}

// F2: a finish past the 2-minute window is rejected and the session is gone
func TestCeremonyStaleFinish(t *testing.T) {
	dir := t.TempDir()
	h := build(dir, "")
	k := newSoftKey(t)
	sid, ch := regBegin(t, h, `{"name":"slow"}`, "")
	old := ceremonyNow
	ceremonyNow = func() time.Time { return time.Now().Add(3 * time.Minute) }
	t.Cleanup(func() { ceremonyNow = old })
	body := k.finishBody(t, sid, ch)
	if rec := regFinish(h, body, ""); rec.Code != 400 {
		t.Fatalf("stale finish: got %d %s, want 400", rec.Code, rec.Body)
	}
	ceremonyNow = old
	if rec := regFinish(h, body, ""); rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown session") {
		t.Fatalf("replay after stale finish: got %d %s, want 400 unknown session", rec.Code, rec.Body)
	}
	if n := len(listIdentities(filepath.Join(dir, "identities"))); n != 0 {
		t.Fatalf("stale ceremony stored %d identities", n)
	}
}

// limitedCode: one rate-limited call (gate verify answers 401 without a key)
func limitedCode(h http.Handler, remote string, xff ...string) int {
	req := httptest.NewRequest("POST", "/api/gate", nil)
	req.RemoteAddr = remote
	for _, v := range xff {
		req.Header.Add("X-Forwarded-For", v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// F3: a public peer cannot rotate X-Forwarded-For to dodge the limiter
func TestRateLimitXFFSpoof(t *testing.T) {
	h := build(t.TempDir(), "")
	for i := 0; i < 30; i++ {
		if c := limitedCode(h, "203.0.113.7:1234", fmt.Sprintf("198.51.100.%d", i)); c == 429 {
			t.Fatalf("call %d limited early", i+1)
		}
	}
	if c := limitedCode(h, "203.0.113.7:1234", "198.51.100.200"); c != 429 {
		t.Fatalf("spoofed XFF from a public peer: got %d, want 429", c)
	}
}

// F3: loopback/private peers are the reverse proxy - the last XFF entry is the client
func TestRateLimitTrustedProxy(t *testing.T) {
	h := build(t.TempDir(), "")
	for i := 0; i < 40; i++ {
		if c := limitedCode(h, "10.0.0.2:5555", fmt.Sprintf("spoofed, 198.51.100.%d", i)); c == 429 {
			t.Fatalf("distinct clients behind a private proxy shared a bucket at %d", i+1)
		}
	}
	for i := 0; i < 30; i++ {
		limitedCode(h, "127.0.0.1:5555", "203.0.113.50")
	}
	if c := limitedCode(h, "127.0.0.1:5555", "203.0.113.50"); c != 429 {
		t.Fatalf("one client behind loopback proxy: got %d, want 429", c)
	}
	// junk XFF from a private peer falls back to the peer's own bucket
	for i := 0; i < 30; i++ {
		limitedCode(h, "10.0.0.3:5555", fmt.Sprintf("junk-%d", i))
	}
	if c := limitedCode(h, "10.0.0.3:5555", "junk-final"); c != 429 {
		t.Fatalf("junk XFF from private peer: got %d, want 429", c)
	}
}

// F3: one client controls a whole IPv6 /64
func TestRateLimitIPv6Slash64(t *testing.T) {
	h := build(t.TempDir(), "")
	for i := 0; i < 15; i++ {
		limitedCode(h, "[2001:db8::1]:1234")
		limitedCode(h, "[2001:db8::2]:1234")
	}
	if c := limitedCode(h, "[2001:db8::3]:1234"); c != 429 {
		t.Fatalf("same /64: got %d, want 429", c)
	}
	if c := limitedCode(h, "[2001:db8:0:1::1]:1234"); c == 429 {
		t.Fatal("a different /64 shared the bucket")
	}
}

// F6: short SESSION_SECRET is refused; a set SESSION_SECRET beats the key file
func TestSessionSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SESSION_SECRET", "too-short")
	if _, err := loadSessionSecret(dir); err == nil {
		t.Fatal("short SESSION_SECRET accepted")
	}
	file := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(filepath.Join(dir, ".session.key"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	env := strings.Repeat("e", 40)
	t.Setenv("SESSION_SECRET", env)
	if got, err := loadSessionSecret(dir); err != nil || string(got) != env {
		t.Fatalf("SESSION_SECRET must win over the key file: %q %v", got, err)
	}
	t.Setenv("SESSION_SECRET", "")
	if got, err := loadSessionSecret(dir); err != nil || !bytes.Equal(got, file) {
		t.Fatalf("unset SESSION_SECRET must use the key file: %v", err)
	}
}

// F7: cookie-authenticated POSTs refuse cross-origin and same-site senders
func TestCrossOriginProtection(t *testing.T) {
	h := build(t.TempDir(), "")
	body := fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())
	send := func(hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/paste", strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, c := range []struct {
		hdr  map[string]string
		want int
	}{
		{map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{map[string]string{"Origin": "http://evil.example"}, 403},
		{map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{nil, 200}, // curl / scripts send neither header
	} {
		rec := send(c.hdr)
		if rec.Code != c.want {
			t.Fatalf("%v: got %d %s, want %d", c.hdr, rec.Code, rec.Body, c.want)
		}
		if c.want == 403 && (!strings.Contains(rec.Body.String(), "cross-origin request blocked") || rec.Header().Get("Content-Security-Policy") == "") {
			t.Fatalf("deny must be a secure() JSON error: %v %s", rec.Header(), rec.Body)
		}
	}
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(send(nil).Body.Bytes(), &created)
	req := httptest.NewRequest("GET", "/api/paste/"+created.ID, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("cross-site read: got %d, want 200", rec.Code)
	}
}

// S1: writes refuse to eat the last free bytes of the disk
func TestDiskFloor(t *testing.T) {
	tinyChunks(t)
	h := build(t.TempDir(), "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d %s", rec.Code, rec.Body)
	}
	for n, part := range [][]byte{make([]byte, 8), make([]byte, 8), make([]byte, 5)} {
		if rec := put(t, h, fmt.Sprintf("/api/uploads/%s/%d", ids.ID, n), part, ""); rec.Code != 204 {
			t.Fatalf("chunk %d: %d", n, rec.Code)
		}
	}
	old := minFreeBytes
	minFreeBytes = 1 << 62
	t.Cleanup(func() { minFreeBytes = old })
	full := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != 507 || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("%s on a full disk: got %d %s, want 507", what, rec.Code, rec.Body)
		}
	}
	full("text create", post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload())))
	full("upload init", postTo(t, h, "/api/uploads", `{"len":21,"ttl":"1h"}`, ""))
	full("chunk put", put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), ""))
	full("finish", postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""))
	minFreeBytes = old
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("finish after space returned: %d %s", rec.Code, rec.Body)
	}
}

// S2: oversize chunks are refused and leave neither a part nor a temp file
func TestUploadChunkOversize(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	h := build(dir, "")
	ids, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
	if rec.Code != 200 {
		t.Fatalf("init: %d", rec.Code)
	}
	for _, size := range []int{9, 4096} {
		if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, size), ""); rec.Code != 400 {
			t.Fatalf("chunk of %d bytes: got %d, want 400", size, rec.Code)
		}
	}
	if rec := put(t, h, "/api/uploads/"+ids.ID+"/0", nil, ""); rec.Code != 400 {
		t.Fatalf("empty chunk: got %d, want 400", rec.Code)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "uploads", ids.ID))
	if len(ents) != 1 || ents[0].Name() != "upload.json" {
		names := []string{}
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("rejected chunks left files: %v", names)
	}
}

// S3: reverse-share slugs are validated before they touch the filesystem
func TestRshareSlugTraversal(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	rec := post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload()))
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)
	slug := "/api/rshare/..%2F" + created.ID
	if rec := get(h, slug); rec.Code != 404 {
		t.Fatalf("traversal meta: got %d %s, want 404", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "DELETE", slug, "", sessionCookieFor(s)); rec.Code != 404 {
		t.Fatalf("traversal delete: got %d %s, want 404", rec.Code, rec.Body)
	}
}

// S4: a view-count rewrite never resurrects a concurrently deleted paste
func TestRewriteIfExistsNoResurrect(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gone1234.json")
	if err := rewriteIfExists(p, []byte(`{"expires":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("rewrite recreated a deleted paste: %v", err)
	}
}

// S5: polling a burn bundle's meta never extends its life
func TestBurnGraceOnlyShortens(t *testing.T) {
	tinyChunks(t)
	burnWindowSec = 30
	dir := t.TempDir()
	h := build(dir, "")
	ids, _ := initUpload(t, h, `{"len":21,"ttl":"1d","burn":true}`)
	put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 8), "")
	put(t, h, "/api/uploads/"+ids.ID+"/2", make([]byte, 5), "")
	if rec := postTo(t, h, "/api/uploads/"+ids.ID+"/finish", "", ""); rec.Code != 200 {
		t.Fatalf("finish: %d", rec.Code)
	}
	if rec := get(h, "/api/paste/"+ids.ID); rec.Code != 200 {
		t.Fatalf("first meta read: %d", rec.Code)
	}
	limit := time.Now().Unix() + 5
	if err := os.WriteFile(filepath.Join(dir, ids.ID+".json"), []byte(fmt.Sprintf(`{"len":21,"burn":true,"expires":%d}`, limit)), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := get(h, "/api/paste/"+ids.ID)
	var meta struct {
		Expires int64 `json:"expires"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &meta) != nil {
		t.Fatalf("second meta read: %d %s", rec.Code, rec.Body)
	}
	if meta.Expires > limit {
		t.Fatalf("meta read extended the burn window: %d > %d", meta.Expires, limit)
	}
}

// S6: anonymous rshare DELETE answers like the other owner routes, no panic
func TestRshareDeleteAnon(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	if rec := postAs(t, h, "/api/rshare", inboxBody("anon-target", "1d", 1024, testProof), sessionCookieFor(s)); rec.Code != 200 {
		t.Fatalf("create inbox: %d %s", rec.Code, rec.Body)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/rshare/anon-target", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("anon delete dropped the connection: %v", err)
	}
	defer res.Body.Close()
	var e struct {
		Error string `json:"error"`
	}
	if res.StatusCode != 401 || json.NewDecoder(res.Body).Decode(&e) != nil || e.Error == "" {
		t.Fatalf("anon delete: got %d, want 401 JSON", res.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(dir, "inboxes", "anon-target.json")); err != nil {
		t.Fatal("anon delete removed the inbox")
	}
}

// S7: inbox creation claims the file exclusively - a racing rival is never overwritten
func TestRshareCreateExclusive(t *testing.T) {
	dir := t.TempDir()
	s := testSession(t, dir)
	h := build(dir, "")
	if err := os.MkdirAll(filepath.Join(dir, "inboxes"), 0o700); err != nil {
		t.Fatal(err)
	}
	// a rival claimed the name but has not written its body yet
	if err := os.WriteFile(filepath.Join(dir, "inboxes", "claimed.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rec := postAs(t, h, "/api/rshare", inboxBody("claimed", "1d", 1024, testProof), sessionCookieFor(s))
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "taken") {
		t.Fatalf("racing claim: got %d %s, want 409", rec.Code, rec.Body)
	}
}

// public pastes: only the owning identity may DELETE; encrypted pastes stay open
func TestPublicPasteDeleteOwnerOnly(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	s, ownerID := testAdmin(t, dir)
	other := identity{ID: newSessionID(), Name: "other-member"}
	if err := s.saveIdentity(&other); err != nil {
		t.Fatal(err)
	}
	h := build(dir, "")
	owner, member := sessionCookieForID(s, ownerID), sessionCookieForID(s, other.ID)
	rec := postAs(t, h, "/api/paste", `{"data":"public words","ttl":"1h","public":true,"slug":"guessable"}`, owner)
	if rec.Code != 200 {
		t.Fatalf("public create: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "DELETE", "/api/paste/guessable", "", ""); rec.Code != 403 {
		t.Fatalf("anon delete of public paste: got %d, want 403", rec.Code)
	}
	if rec := get(h, "/api/paste/guessable"); rec.Code != 200 {
		t.Fatalf("public paste gone after refused delete: %d", rec.Code)
	}
	if rec := adminDo(h, "DELETE", "/api/paste/guessable", "", member); rec.Code != 403 {
		t.Fatalf("non-owner delete of public paste: got %d, want 403", rec.Code)
	}
	if rec := adminDo(h, "DELETE", "/api/paste/guessable", "", owner); rec.Code != 200 {
		t.Fatalf("owner delete: got %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/paste/guessable"); rec.Code != 404 {
		t.Fatalf("owner delete left the paste: %d", rec.Code)
	}
	// public bundle: same rule, the blob survives a refused delete
	rec = postAs(t, h, "/api/uploads", `{"len":5,"ttl":"1h","public":true}`, owner)
	var up struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &up)
	put(t, h, "/api/uploads/"+up.ID+"/0", []byte("hello"), "")
	if rec := postAs(t, h, "/api/uploads/"+up.ID+"/finish", "", owner); rec.Code != 200 {
		t.Fatalf("public bundle finish: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "DELETE", "/api/paste/"+up.ID, "", ""); rec.Code != 403 {
		t.Fatalf("anon delete of public bundle: got %d, want 403", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, up.ID+".blob")); err != nil {
		t.Fatalf("public blob removed by refused delete: %v", err)
	}
	// public burn bundle: reading already destroys it, so the reader's DELETE
	// (fired after the manifest opens) must land - else it outlives the burn
	rec = postAs(t, h, "/api/uploads", `{"len":5,"ttl":"1h","public":true,"burn":true}`, owner)
	json.Unmarshal(rec.Body.Bytes(), &up)
	put(t, h, "/api/uploads/"+up.ID+"/0", []byte("hello"), "")
	if rec := postAs(t, h, "/api/uploads/"+up.ID+"/finish", "", owner); rec.Code != 200 {
		t.Fatalf("public burn bundle finish: %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/paste/"+up.ID); rec.Code != 200 {
		t.Fatalf("public burn bundle read: %d", rec.Code)
	}
	if rec := adminDo(h, "DELETE", "/api/paste/"+up.ID, "", ""); rec.Code != 200 {
		t.Fatalf("reader delete of public burn bundle: got %d, want 200", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, up.ID+".blob")); !os.IsNotExist(err) {
		t.Fatalf("public burn blob survived the reader's delete: %v", err)
	}
	// encrypted pastes keep the open DELETE (passphrase burn needs it)
	rec = post(t, h, fmt.Sprintf(`{"data":%q,"ttl":"1d"}`, fakePayload()))
	var enc struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &enc)
	if rec := adminDo(h, "DELETE", "/api/paste/"+enc.ID, "", ""); rec.Code != 200 {
		t.Fatalf("anon delete of encrypted paste: got %d, want 200", rec.Code)
	}
}

// orphan blobs (no meta) are reaped once aged; fresh ones may be mid-finish
func TestSweepOrphanBlobs(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-2 * time.Hour)
	write := func(name, body string, mtime time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	orphan := write("AAAAAAAAAAA.blob", "x", old)
	fresh := write("BBBBBBBBBBB.blob", "x", time.Now())
	paired := write("CCCCCCCCCCC.blob", "x", old)
	write("CCCCCCCCCCC.json", fmt.Sprintf(`{"len":1,"expires":%d}`, time.Now().Add(time.Hour).Unix()), old)
	sweep(dir)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("aged orphan blob survived the sweep")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh orphan blob swept (could be an in-flight finish)")
	}
	if _, err := os.Stat(paired); err != nil {
		t.Fatal("blob with a live meta swept")
	}
}

// racing finishes of one session: the loser's cleanup must not eat the winner's blob
func TestUploadFinishConcurrent(t *testing.T) {
	tinyChunks(t)
	dir := t.TempDir()
	h := build(dir, "")
	for round := 0; round < 5; round++ { // 5 inits + 20 finishes stay under the 30/min limiter
		ids, _ := initUpload(t, h, `{"len":21,"ttl":"1h"}`)
		put(t, h, "/api/uploads/"+ids.ID+"/0", make([]byte, 8), "")
		put(t, h, "/api/uploads/"+ids.ID+"/1", make([]byte, 8), "")
		put(t, h, "/api/uploads/"+ids.ID+"/2", make([]byte, 5), "")
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/uploads/"+ids.ID+"/finish", nil))
			}()
		}
		close(start)
		wg.Wait()
		_, metaErr := os.Stat(filepath.Join(dir, ids.ID+".json"))
		st, err := os.Stat(filepath.Join(dir, ids.ID+".blob"))
		if metaErr == nil && (err != nil || st.Size() != 21) {
			t.Fatalf("round %d: meta without an intact blob after concurrent finishes: %v", round, err)
		}
	}
}

// --- drop links: the link (or its passphrase) is the upload capability ---

// testProof stands in for the browser's drop proof (SHA-256 over the uplink
// key bytes): the server only compares hashes, so any 32 bytes do
var testProof = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func inboxBody(slug, ttl string, maxSize int64, proof string) string {
	return fmt.Sprintf(`{"slug":%q,"ttl":%q,"maxSize":%d,"proof":%q}`, slug, ttl, maxSize, proof)
}

// dropUpload is a sender without any credentials: init bound to the inbox,
// every chunk, finish. Returns the finished paste id.
func dropUpload(t *testing.T, h http.Handler, slug, proof string, blob []byte) string {
	t.Helper()
	up, rec := initUpload(t, h, fmt.Sprintf(`{"len":%d,"ttl":"7d","inbox":%q,"proof":%q}`, len(blob), slug, proof))
	if rec.Code != 200 {
		t.Fatalf("drop init: got %d %s", rec.Code, rec.Body)
	}
	for n, off := 0, 0; off < len(blob); n, off = n+1, off+int(up.ChunkSze) {
		end := min(off+int(up.ChunkSze), len(blob))
		if rec := put(t, h, fmt.Sprintf("/api/uploads/%s/%d", up.ID, n), blob[off:end], ""); rec.Code != 204 {
			t.Fatalf("drop chunk %d: got %d %s", n, rec.Code, rec.Body)
		}
	}
	rec = postTo(t, h, "/api/uploads/"+up.ID+"/finish", "", "")
	var out struct {
		ID string `json:"id"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.ID == "" {
		t.Fatalf("drop finish: got %d %s", rec.Code, rec.Body)
	}
	return out.ID
}

// a drop link works for senders without an account whatever the paste
// access mode; the plain create lane stays shut on the closed modes
func TestDropLinkLane(t *testing.T) {
	tinyChunks(t)
	for _, mode := range []string{"open", "passphrase", "members"} {
		t.Run(mode, func(t *testing.T) {
			key, closed := "", 0
			switch mode {
			case "passphrase":
				key, closed = "site-secret", 401
			case "members":
				t.Setenv("LOCKED", "true")
				closed = 403
			}
			dir := t.TempDir()
			s := testSession(t, dir)
			h := build(dir, key)
			owner := sessionCookieFor(s)
			if rec := postAs(t, h, "/api/rshare", inboxBody("trip-photos", "1h", 32, testProof), owner); rec.Code != 200 {
				t.Fatalf("create inbox: %d %s", rec.Code, rec.Body)
			}
			if closed != 0 {
				if _, rec := initUpload(t, h, `{"len":21,"ttl":"1h"}`); rec.Code != closed {
					t.Fatalf("plain lane: got %d, want %d", rec.Code, closed)
				}
			}
			id := dropUpload(t, h, "trip-photos", testProof, bytes.Repeat([]byte("x"), 21))
			if rec := adminDo(h, "GET", "/api/rshares", "", owner); !strings.Contains(rec.Body.String(), `"uploads":1`) || !strings.Contains(rec.Body.String(), id) {
				t.Fatalf("arrival not registered: %s", rec.Body)
			}
			// arrivals die with their inbox: 7d asked, the drop link lives 1h
			bi := loadInbox(dir, "trip-photos")
			var p paste
			b, _ := os.ReadFile(filepath.Join(dir, id+".json"))
			if json.Unmarshal(b, &p) != nil || bi == nil || p.Expires > bi.Expires {
				t.Fatalf("arrival outlives its inbox: paste %+v inbox %+v", p, bi)
			}
			// reads stay open: the collector opens the arrival like any share
			if rec := get(h, "/api/paste/"+id); rec.Code != 200 {
				t.Fatalf("arrival read: got %d", rec.Code)
			}
		})
	}
}

// abuse cases on a locked instance: a drop link opens its own inbox and
// nothing else - proof, cap, lifetime and identity of the inbox all hold
func TestDropLinkGuards(t *testing.T) {
	tinyChunks(t)
	t.Setenv("LOCKED", "true")
	dir := t.TempDir()
	s, ownerID := testAdmin(t, dir)
	h := build(dir, "")
	owner := sessionCookieForID(s, ownerID)
	if rec := postAs(t, h, "/api/rshare", inboxBody("trip-photos", "1h", 16, testProof), owner); rec.Code != 200 {
		t.Fatalf("create inbox: %d %s", rec.Code, rec.Body)
	}
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"wrong proof", `{"len":8,"ttl":"1h","inbox":"trip-photos","proof":"` + other + `"}`, 403},
		{"no proof", `{"len":8,"ttl":"1h","inbox":"trip-photos"}`, 403},
		{"unknown inbox", `{"len":8,"ttl":"1h","inbox":"nobody-here","proof":"` + testProof + `"}`, 404},
		{"traversal", `{"len":8,"ttl":"1h","inbox":"../x","proof":"` + testProof + `"}`, 404},
		{"public lane", `{"len":8,"ttl":"1h","public":true,"inbox":"trip-photos","proof":"` + testProof + `"}`, 400},
		{"over the cap", `{"len":17,"ttl":"1h","inbox":"trip-photos","proof":"` + testProof + `"}`, 403},
	} {
		if _, rec := initUpload(t, h, c.body); rec.Code != c.want {
			t.Fatalf("%s: got %d %s, want %d", c.name, rec.Code, rec.Body, c.want)
		}
	}
	// creating a drop link requires a well-formed proof
	for _, body := range []string{`{"slug":"no-proof","ttl":"1h","maxSize":16}`, inboxBody("short-proof", "1h", 16, "AAAA")} {
		if rec := postAs(t, h, "/api/rshare", body, owner); rec.Code != 400 {
			t.Fatalf("create %s: got %d, want 400", body, rec.Code)
		}
	}
	bound := func() string { // init + the single chunk of an 8-byte bundle
		up, rec := initUpload(t, h, `{"len":8,"ttl":"1h","inbox":"trip-photos","proof":"`+testProof+`"}`)
		if rec.Code != 200 {
			t.Fatalf("bound init: %d %s", rec.Code, rec.Body)
		}
		if rec := put(t, h, "/api/uploads/"+up.ID+"/0", make([]byte, 8), ""); rec.Code != 204 {
			t.Fatalf("bound chunk: %d %s", rec.Code, rec.Body)
		}
		return up.ID
	}
	// the inbox dies mid-upload: finish fails and leaves no paste behind
	id := bound()
	if rec := adminDo(h, "DELETE", "/api/rshare/trip-photos", "", owner); rec.Code != 200 {
		t.Fatalf("delete inbox: %d %s", rec.Code, rec.Body)
	}
	if rec := postTo(t, h, "/api/uploads/"+id+"/finish", "", ""); rec.Code != 404 {
		t.Fatalf("finish into a deleted inbox: got %d, want 404", rec.Code)
	}
	for _, ext := range []string{".json", ".blob"} {
		if _, err := os.Stat(filepath.Join(dir, id+ext)); !os.IsNotExist(err) {
			t.Fatalf("finish into a deleted inbox left %s behind", ext)
		}
	}
	// slugs are global: a recreated inbox is a different one, an in-flight
	// upload bound to its predecessor must not land in it
	if rec := postAs(t, h, "/api/rshare", inboxBody("trip-photos", "1h", 16, testProof), owner); rec.Code != 200 {
		t.Fatalf("recreate inbox: %d %s", rec.Code, rec.Body)
	}
	id = bound()
	bi := loadInbox(dir, "trip-photos")
	bi.Created++ // the recreation, compressed into the session window
	if err := saveInbox(dir, bi); err != nil {
		t.Fatal(err)
	}
	if rec := postTo(t, h, "/api/uploads/"+id+"/finish", "", ""); rec.Code != 404 {
		t.Fatalf("finish into a recreated inbox: got %d, want 404", rec.Code)
	}
	// an expired inbox opens nothing
	bi.Expires = time.Now().Unix() - 1
	if err := saveInbox(dir, bi); err != nil {
		t.Fatal(err)
	}
	if _, rec := initUpload(t, h, `{"len":8,"ttl":"1h","inbox":"trip-photos","proof":"`+testProof+`"}`); rec.Code != 404 {
		t.Fatalf("expired inbox: got %d, want 404", rec.Code)
	}
	// ponytail: inboxes from before the drop proof carry no hash and accept
	// any sender until they expire
	legacy := &inbox{Slug: "legacy", Owner: ownerID, MaxSize: 16, Expires: time.Now().Add(time.Hour).Unix(), Created: time.Now().Unix(), Uploads: []inboxItem{}}
	if err := saveInbox(dir, legacy); err != nil {
		t.Fatal(err)
	}
	id = dropUpload(t, h, "legacy", "", make([]byte, 8))
	if bi := loadInbox(dir, "legacy"); bi == nil || len(bi.Uploads) != 1 || bi.Uploads[0].ID != id {
		t.Fatalf("legacy arrival not registered: %+v", bi)
	}
}
