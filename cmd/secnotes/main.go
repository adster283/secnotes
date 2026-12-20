package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	secnotes "github.com/adster283/secnotes-2.0"
	"github.com/adster283/secnotes-2.0/internal/cache"
	"github.com/adster283/secnotes-2.0/internal/config"
	"github.com/adster283/secnotes-2.0/internal/intel"
	"github.com/adster283/secnotes-2.0/internal/radar"
	"github.com/adster283/secnotes-2.0/internal/security"
	"github.com/adster283/secnotes-2.0/internal/server"
	"github.com/adster283/secnotes-2.0/internal/vault"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe local /api/health and exit 0 if healthy")
	flag.Parse()

	cfg := config.Load()

	if *healthcheck {
		if err := runHealthcheck(cfg.Port); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	publicFS, err := secnotes.PublicFS()
	if err != nil {
		log.Fatalf("load embedded static site: %v", err)
	}

	limiter := security.NewRateLimiter()
	vaultStore, err := vault.NewStore(cfg.DataDir, limiter, cfg.AllowedOrigins, cfg.TrustProxy)
	if err != nil {
		log.Fatalf("init vault store at %s: %v", cfg.DataDir, err)
	}

	sharedCache := cache.New(cache.DefaultMaxEntries, cache.DefaultMaxBytes)
	safeClient := security.NewSafeClient()
	radarMgr := radar.NewManager(safeClient, cfg.DisableBackgroundFetch)
	intelHandler := intel.NewHandler(safeClient, cfg)
	srv := server.New(cfg, publicFS, sharedCache, limiter, vaultStore, radarMgr, intelHandler)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Active 90-day vault cleanup & 30-minute in-process radar feed fetcher.
	vaultStore.StartCleanupLoop(ctx, 6*time.Hour)
	radarMgr.StartScheduler(ctx, func() {
		sharedCache.Delete(server.RadarCacheKey)
	})

	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	log.Printf("secnotes-2.0 listening on http://%s (dataDir=%s)", addr, cfg.DataDir)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server failed: %v", err)
	}
}

func runHealthcheck(port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/api/health", nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("unexpected redirect")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var payload struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}
	if !payload.OK {
		return errors.New("health payload ok=false")
	}
	return nil
}
