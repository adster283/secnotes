package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/adster283/secnotes-2.0/internal/security"
)

const (
	// MaxVaultBytes enforces the 32 KB envelope cap (HTTP 413 Payload Too Large).
	MaxVaultBytes = 32 * 1024
	// VaultTTL expires inactive vaults after 90 days (7,776,000s), refreshed on PUT and active GET (>=7d).
	VaultTTL = 90 * 24 * time.Hour
	// TTLRefreshThreshold controls how often GET refreshes LastTouchedAt on disk.
	TTLRefreshThreshold = 7 * 24 * time.Hour
)

type storedRecord struct {
	Version        int    `json:"version"`
	ETag           string `json:"etag"`
	IV             string `json:"iv"`
	Ciphertext     string `json:"ciphertext"`
	UpdatedAt      string `json:"updatedAt"`
	LastTouchedAt  string `json:"lastTouchedAt,omitempty"`
	WriteTokenHash string `json:"writeTokenHash"`
}

type putRequest struct {
	ExpectedVersion *int   `json:"expectedVersion"`
	IV              string `json:"iv"`
	Ciphertext      string `json:"ciphertext"`
}

// Store persists opaque E2EE vault blobs in <dataDir>/vaults/<vaultID>.json.
type Store struct {
	mu             sync.Mutex
	vaultsDir      string
	limiter        *security.RateLimiter
	allowedOrigins map[string]struct{}
	trustProxy     bool
	now            func() time.Time
}

// NewStore initializes the vaults directory under dataDir.
func NewStore(dataDir string, limiter *security.RateLimiter, allowedOrigins map[string]struct{}, trustProxy bool) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data_dir_empty")
	}
	vaultsDir := filepath.Join(dataDir, "vaults")
	if err := os.MkdirAll(vaultsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create vaults dir: %w", err)
	}
	if limiter == nil {
		limiter = security.NewRateLimiter()
	}
	return &Store{
		vaultsDir:      vaultsDir,
		limiter:        limiter,
		allowedOrigins: allowedOrigins,
		trustProxy:     trustProxy,
		now:            time.Now,
	}, nil
}

// ServeVault handles GET, PUT, and DELETE for /api/vault/:id.
func (s *Store) ServeVault(w http.ResponseWriter, r *http.Request, vaultID string) {
	if !security.VaultIDRegex.MatchString(vaultID) {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Invalid vault ID format"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	clientIP := security.ClientIP(r, s.trustProxy)

	switch r.Method {
	case http.MethodGet:
		s.handleGet(w, r, vaultID, clientIP)
	case http.MethodPut:
		s.handlePut(w, r, vaultID, clientIP)
	case http.MethodDelete:
		s.handleDelete(w, r, vaultID, clientIP)
	default:
		security.WriteJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
	}
}

func (s *Store) handleGet(w http.ResponseWriter, r *http.Request, vaultID, clientIP string) {
	allowed, retry := s.limiter.Allow("vault-read:"+clientIP, 90, time.Minute)
	if !allowed {
		security.WriteJSON(w, r, http.StatusTooManyRequests, map[string]any{"error": "Rate limit exceeded", "retryAfter": retry}, "no-store", map[string]string{"Retry-After": security.RetryAfterHeader(retry)}, s.allowedOrigins, s.trustProxy)
		return
	}

	s.mu.Lock()
	rec, found, err := s.readRecordLocked(vaultID)
	if err == nil && found {
		now := s.now()
		if ts, ok := lastActivityTime(rec); ok && now.Sub(ts) >= TTLRefreshThreshold {
			rec.LastTouchedAt = now.UTC().Format("2006-01-02T15:04:05.000Z")
			_ = s.writeRecordLocked(vaultID, rec)
		}
	}
	s.mu.Unlock()
	if err != nil {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Vault record corrupted"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if !found {
		security.WriteJSON(w, r, http.StatusNotFound, map[string]any{"error": "Vault not found"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	etag := rec.ETag
	if etag == "" {
		etag = computeVaultETag(rec.Version, rec.IV, rec.Ciphertext)
	}
	inm := normalizeIfNoneMatch(r.Header.Get("If-None-Match"))
	if inm != "" && inm == etag {
		security.WriteSecurityHeaders(w, r, "no-store", map[string]string{"ETag": `"` + etag + `"`}, s.allowedOrigins, s.trustProxy)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	// Never expose writeTokenHash or lastTouchedAt.
	security.WriteJSON(w, r, http.StatusOK, map[string]any{
		"version":    rec.Version,
		"etag":       etag,
		"iv":         rec.IV,
		"ciphertext": rec.Ciphertext,
		"updatedAt":  rec.UpdatedAt,
	}, "no-store", map[string]string{"ETag": `"` + etag + `"`}, s.allowedOrigins, s.trustProxy)
}

func (s *Store) handlePut(w http.ResponseWriter, r *http.Request, vaultID, clientIP string) {
	ipOK, ipRetry := s.limiter.Allow("vault-write-ip:"+clientIP, 30, time.Minute)
	idOK, idRetry := s.limiter.Allow("vault-write-id:"+vaultID, 45, time.Minute)
	if !ipOK || !idOK {
		retry := max(ipRetry, idRetry, 1)
		security.WriteJSON(w, r, http.StatusTooManyRequests, map[string]any{"error": "Vault write rate limit exceeded", "retryAfter": retry}, "no-store", map[string]string{"Retry-After": security.RetryAfterHeader(retry)}, s.allowedOrigins, s.trustProxy)
		return
	}

	if r.ContentLength > MaxVaultBytes {
		security.WriteJSON(w, r, http.StatusRequestEntityTooLarge, map[string]any{"error": "Vault payload exceeds 32 KB limit"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	writeToken := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Vault-Write-Token")))
	if !security.WriteTokenRegex.MatchString(writeToken) {
		security.WriteJSON(w, r, http.StatusUnauthorized, map[string]any{"error": "Missing or invalid X-Vault-Write-Token"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxVaultBytes+1))
	if err != nil {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Failed to read request body"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if len(raw) > MaxVaultBytes {
		security.WriteJSON(w, r, http.StatusRequestEntityTooLarge, map[string]any{"error": "Vault payload exceeds 32 KB limit"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	var req putRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Invalid JSON body"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if req.ExpectedVersion == nil || *req.ExpectedVersion < 0 {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "expectedVersion must be a non-negative integer"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if !isValidIVBase64URL(req.IV) {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Invalid IV (expected 96-bit base64url)"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if !isValidCiphertextBase64URL(req.Ciphertext) {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Invalid ciphertext payload"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	incomingHash := security.SHA256Hex(writeToken)
	expectedVersion := *req.ExpectedVersion

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, found, err := s.readRecordLocked(vaultID)
	if err != nil {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Vault record corrupted"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	nextVersion := 1
	if found {
		if !security.TimingSafeEqualHex(incomingHash, existing.WriteTokenHash) {
			security.WriteJSON(w, r, http.StatusForbidden, map[string]any{"error": "Forbidden: invalid write token"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
			return
		}
		if expectedVersion != existing.Version {
			curETag := existing.ETag
			if curETag == "" {
				curETag = computeVaultETag(existing.Version, existing.IV, existing.Ciphertext)
			}
			security.WriteJSON(w, r, http.StatusConflict, map[string]any{
				"error":      "Version conflict",
				"version":    existing.Version,
				"etag":       curETag,
				"iv":         existing.IV,
				"ciphertext": existing.Ciphertext,
				"updatedAt":  existing.UpdatedAt,
			}, "no-store", map[string]string{"ETag": `"` + curETag + `"`}, s.allowedOrigins, s.trustProxy)
			return
		}
		nextVersion = existing.Version + 1
	} else if expectedVersion != 0 {
		security.WriteJSON(w, r, http.StatusConflict, map[string]any{
			"error":   "Vault does not exist at expectedVersion",
			"version": 0,
		}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	updatedAt := s.now().UTC().Format("2006-01-02T15:04:05.000Z")
	etag := computeVaultETag(nextVersion, req.IV, req.Ciphertext)
	rec := storedRecord{
		Version:        nextVersion,
		ETag:           etag,
		IV:             req.IV,
		Ciphertext:     req.Ciphertext,
		UpdatedAt:      updatedAt,
		WriteTokenHash: incomingHash,
	}

	if err := s.writeRecordLocked(vaultID, rec); err != nil {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Failed to persist vault"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	security.WriteJSON(w, r, http.StatusOK, map[string]any{
		"version":   nextVersion,
		"etag":      etag,
		"updatedAt": updatedAt,
	}, "no-store", map[string]string{"ETag": `"` + etag + `"`}, s.allowedOrigins, s.trustProxy)
}

func (s *Store) handleDelete(w http.ResponseWriter, r *http.Request, vaultID, clientIP string) {
	ipOK, retry := s.limiter.Allow("vault-write-ip:"+clientIP, 30, time.Minute)
	if !ipOK {
		security.WriteJSON(w, r, http.StatusTooManyRequests, map[string]any{"error": "Vault write rate limit exceeded", "retryAfter": retry}, "no-store", map[string]string{"Retry-After": security.RetryAfterHeader(retry)}, s.allowedOrigins, s.trustProxy)
		return
	}

	writeToken := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Vault-Write-Token")))
	if !security.WriteTokenRegex.MatchString(writeToken) {
		security.WriteJSON(w, r, http.StatusUnauthorized, map[string]any{"error": "Missing or invalid X-Vault-Write-Token"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	incomingHash := security.SHA256Hex(writeToken)

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, found, err := s.readRecordLocked(vaultID)
	if err != nil {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Vault record corrupted"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if !found {
		security.WriteJSON(w, r, http.StatusNotFound, map[string]any{"error": "Vault not found"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if !security.TimingSafeEqualHex(incomingHash, existing.WriteTokenHash) {
		security.WriteJSON(w, r, http.StatusForbidden, map[string]any{"error": "Forbidden: invalid write token"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	p, err := s.vaultPath(vaultID)
	if err != nil {
		security.WriteJSON(w, r, http.StatusBadRequest, map[string]any{"error": "Invalid vault ID format"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Failed to delete vault"}, "no-store", nil, s.allowedOrigins, s.trustProxy)
		return
	}

	security.WriteJSON(w, r, http.StatusOK, map[string]any{"deleted": true}, "no-store", nil, s.allowedOrigins, s.trustProxy)
}

// SweepExpired removes vault files that have been inactive for at least VaultTTL (90 days).
func (s *Store) SweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.vaultsDir)
	if err != nil {
		return 0
	}
	cutoff := s.now().Add(-VaultTTL)
	removed := 0
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		vaultID := strings.TrimSuffix(name, ".json")
		if !security.VaultIDRegex.MatchString(vaultID) {
			continue
		}
		p := filepath.Join(s.vaultsDir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec storedRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		if ts, ok := lastActivityTime(rec); ok {
			if !ts.After(cutoff) {
				if os.Remove(p) == nil {
					removed++
				}
			}
		} else if info, err := ent.Info(); err == nil && !info.ModTime().After(cutoff) {
			if os.Remove(p) == nil {
				removed++
			}
		}
	}
	return removed
}

// StartCleanupLoop periodically removes vaults inactive for >= 90 days until ctx is canceled.
func (s *Store) StartCleanupLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	go func() {
		s.SweepExpired()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.SweepExpired()
			}
		}
	}()
}

func (s *Store) vaultPath(vaultID string) (string, error) {
	if !security.VaultIDRegex.MatchString(vaultID) || filepath.Base(vaultID) != vaultID {
		return "", errors.New("invalid_vault_id")
	}
	return filepath.Join(s.vaultsDir, vaultID+".json"), nil
}

func (s *Store) readRecordLocked(vaultID string) (storedRecord, bool, error) {
	p, err := s.vaultPath(vaultID)
	if err != nil {
		return storedRecord{}, false, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storedRecord{}, false, nil
		}
		return storedRecord{}, false, err
	}
	var rec storedRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return storedRecord{}, false, err
	}
	if ts, ok := lastActivityTime(rec); ok && !ts.After(s.now().Add(-VaultTTL)) {
		_ = os.Remove(p)
		return storedRecord{}, false, nil
	}
	return rec, true, nil
}

func (s *Store) writeRecordLocked(vaultID string, rec storedRecord) error {
	p, err := s.vaultPath(vaultID)
	if err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.vaultsDir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isValidIVBase64URL(iv string) bool {
	return len(iv) == 16 && security.B64URLRegex.MatchString(iv)
}

func isValidCiphertextBase64URL(ct string) bool {
	return len(ct) >= 22 && len(ct) <= MaxVaultBytes && security.B64URLRegex.MatchString(ct)
}

func normalizeIfNoneMatch(headerVal string) string {
	s := strings.TrimSpace(headerVal)
	if strings.HasPrefix(strings.ToLower(s), "w/") {
		s = s[2:]
	}
	return strings.Trim(s, `"`)
}

func computeVaultETag(version int, iv, ciphertext string) string {
	h := security.SHA256Hex(fmt.Sprintf("v1:%d:%s:%s", version, iv, ciphertext))
	return h[:32]
}

func lastActivityTime(rec storedRecord) (time.Time, bool) {
	ut, uok := parseUpdatedAt(rec.UpdatedAt)
	lt, lok := parseUpdatedAt(rec.LastTouchedAt)
	if uok && lok {
		if lt.After(ut) {
			return lt, true
		}
		return ut, true
	}
	if lok {
		return lt, true
	}
	return ut, uok
}

func parseUpdatedAt(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}
