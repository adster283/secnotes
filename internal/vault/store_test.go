package vault

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adster283/secnotes-2.0/internal/security"
)

func testHex(ch string) string {
	return strings.Repeat(ch, 64)
}

func doVault(s *Store, method, vaultID, token, inm, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://localhost:8080/api/vault/"+vaultID, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Write-Token", token)
	}
	if inm != "" {
		req.Header.Set("If-None-Match", inm)
	}
	rec := httptest.NewRecorder()
	s.ServeVault(rec, req, vaultID)
	return rec
}

func TestVaultLifecycleAndSecurity(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, security.NewRateLimiter(), nil, false)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cur := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return cur }

	vid := testHex("a")
	ownerToken := testHex("b")
	attackerToken := testHex("c")
	iv := "AAAAAAAAAAAAAAAA"
	ct1 := strings.Repeat("B", 32)
	ct2 := strings.Repeat("C", 32)

	// Invalid vault ID -> 400
	if res := doVault(s, http.MethodGet, "../evil", "", "", ""); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid vaultID, got %d", res.Code)
	}

	// Oversized payload -> 413
	huge := `{"expectedVersion":0,"iv":"` + iv + `","ciphertext":"` + strings.Repeat("A", 33*1024) + `"}`
	if res := doVault(s, http.MethodPut, vid, ownerToken, "", huge); res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", res.Code)
	}

	// Missing writeToken -> 401
	v1Body := `{"expectedVersion":0,"iv":"` + iv + `","ciphertext":"` + ct1 + `"}`
	if res := doVault(s, http.MethodPut, vid, "", "", v1Body); res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.Code)
	}

	// Create v1 -> 200
	r1 := doVault(s, http.MethodPut, vid, ownerToken, "", v1Body)
	if r1.Code != http.StatusOK {
		t.Fatalf("expected 200 create, got %d: %s", r1.Code, r1.Body.String())
	}
	var putResp map[string]any
	if err := json.Unmarshal(r1.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("decode putResp: %v", err)
	}
	etag := putResp["etag"].(string)
	if r1.Header().Get("ETag") != `"`+etag+`"` {
		t.Fatalf("unexpected ETag header: %q", r1.Header().Get("ETag"))
	}

	// Verify only writeTokenHash is persisted on disk
	diskBytes, err := os.ReadFile(filepath.Join(dir, "vaults", vid+".json"))
	if err != nil {
		t.Fatalf("read vault file: %v", err)
	}
	if strings.Contains(string(diskBytes), ownerToken) {
		t.Fatal("raw writeToken must never be stored on disk")
	}
	if !strings.Contains(string(diskBytes), security.SHA256Hex(ownerToken)) {
		t.Fatal("expected SHA-256 writeTokenHash on disk")
	}

	// GET 200 (must not expose writeTokenHash)
	rg := doVault(s, http.MethodGet, vid, "", "", "")
	if rg.Code != http.StatusOK {
		t.Fatalf("expected 200 GET, got %d", rg.Code)
	}
	if strings.Contains(rg.Body.String(), "writeTokenHash") {
		t.Fatal("GET response must never expose writeTokenHash")
	}

	// Conditional GET -> 304
	r304 := doVault(s, http.MethodGet, vid, "", `"`+etag+`"`, "")
	if r304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", r304.Code)
	}

	// Wrong writeToken on PUT & DELETE -> 403
	if res := doVault(s, http.MethodPut, vid, attackerToken, "", `{"expectedVersion":1,"iv":"`+iv+`","ciphertext":"`+ct2+`"}`); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT, got %d", res.Code)
	}
	if res := doVault(s, http.MethodDelete, vid, attackerToken, "", ""); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DELETE, got %d", res.Code)
	}

	// Update v2 -> 200
	r2 := doVault(s, http.MethodPut, vid, ownerToken, "", `{"expectedVersion":1,"iv":"`+iv+`","ciphertext":"`+ct2+`"}`)
	if r2.Code != http.StatusOK {
		t.Fatalf("expected 200 update v2, got %d", r2.Code)
	}

	// Stale expectedVersion=1 -> 409 Conflict with latest v2 blob
	rc := doVault(s, http.MethodPut, vid, ownerToken, "", `{"expectedVersion":1,"iv":"`+iv+`","ciphertext":"`+ct1+`"}`)
	if rc.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %d", rc.Code)
	}
	var conflict map[string]any
	_ = json.Unmarshal(rc.Body.Bytes(), &conflict)
	if int(conflict["version"].(float64)) != 2 || conflict["ciphertext"].(string) != ct2 {
		t.Fatalf("expected latest v2 blob on 409, got %+v", conflict)
	}

	// DELETE -> 200, then GET -> 404
	rd := doVault(s, http.MethodDelete, vid, ownerToken, "", "")
	if rd.Code != http.StatusOK {
		t.Fatalf("expected 200 DELETE, got %d", rd.Code)
	}
	if rg2 := doVault(s, http.MethodGet, vid, "", "", ""); rg2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rg2.Code)
	}
}

func TestVault90DayExpirationAndConcurrentPuts(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, security.NewRateLimiter(), nil, false)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cur := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return cur }

	vid1 := testHex("1")
	vid2 := testHex("2")
	tok := testHex("f")
	body := `{"expectedVersion":0,"iv":"AAAAAAAAAAAAAAAA","ciphertext":"` + strings.Repeat("Z", 32) + `"}`

	if res := doVault(s, http.MethodPut, vid1, tok, "", body); res.Code != http.StatusOK {
		t.Fatalf("create vid1 failed: %d", res.Code)
	}
	if res := doVault(s, http.MethodPut, vid2, tok, "", body); res.Code != http.StatusOK {
		t.Fatalf("create vid2 failed: %d", res.Code)
	}

	// Advance 91 days -> both expire
	cur = cur.Add(91 * 24 * time.Hour)
	// Lazy expiry on GET
	if res := doVault(s, http.MethodGet, vid1, "", "", ""); res.Code != http.StatusNotFound {
		t.Fatalf("expected lazy 404 after 90 days, got %d", res.Code)
	}
	// Active sweep removes vid2
	if removed := s.SweepExpired(); removed != 1 {
		t.Fatalf("expected SweepExpired to remove 1 file, got %d", removed)
	}

	// Concurrent PUTs at expectedVersion=0: exactly 1 succeeds (200), rest get 409.
	vid3 := testHex("3")
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount, conflictCount := 0, 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := doVault(s, http.MethodPut, vid3, tok, "", body)
			mu.Lock()
			defer mu.Unlock()
			switch res.Code {
			case http.StatusOK:
				okCount++
			case http.StatusConflict:
				conflictCount++
			}
		}()
	}
	wg.Wait()
	if okCount != 1 || conflictCount != 5 {
		t.Fatalf("expected 1x200 and 5x409, got ok=%d conflict=%d", okCount, conflictCount)
	}
}

func TestVaultReadActivityRefreshesTTL(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, security.NewRateLimiter(), nil, false)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cur := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return cur }

	vid := testHex("9")
	tok := testHex("8")
	body := `{"expectedVersion":0,"iv":"AAAAAAAAAAAAAAAA","ciphertext":"` + strings.Repeat("Q", 32) + `"}`
	if res := doVault(s, http.MethodPut, vid, tok, "", body); res.Code != http.StatusOK {
		t.Fatalf("create failed: %d", res.Code)
	}

	// Day 45: active GET touches LastTouchedAt (>=7d threshold) without exposing it in JSON
	cur = cur.Add(45 * 24 * time.Hour)
	r45 := doVault(s, http.MethodGet, vid, "", "", "")
	if r45.Code != http.StatusOK {
		t.Fatalf("expected 200 on day 45, got %d", r45.Code)
	}
	if strings.Contains(r45.Body.String(), "lastTouchedAt") {
		t.Fatal("GET response must never expose lastTouchedAt")
	}

	// Day 100 (55 days after touch, >90 days after PUT): still alive and not swept!
	cur = cur.Add(55 * 24 * time.Hour)
	if removed := s.SweepExpired(); removed != 0 {
		t.Fatalf("expected 0 expired on day 100 after day-45 GET, got %d", removed)
	}
	r100 := doVault(s, http.MethodGet, vid, "", "", "")
	if r100.Code != http.StatusOK {
		t.Fatalf("expected 200 on day 100, got %d", r100.Code)
	}

	// Advance 91 days without any GET/PUT -> now expires
	cur = cur.Add(91 * 24 * time.Hour)
	if removed := s.SweepExpired(); removed != 1 {
		t.Fatalf("expected 1 expired after 91 days of silence, got %d", removed)
	}
}
