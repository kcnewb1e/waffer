package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/waffer/waffer"
	"github.com/waffer/waffer/internal/master"
)

func main() {
	listenAddr := flag.String("listen", envOr("WAFFER_LISTEN", ":9090"), "HTTP listen address")
	dataDir := flag.String("data", envOr("WAFFER_DATA_DIR", "./data"), "Data directory for SQLite DB")
	downloadsDir := flag.String("downloads", envOr("WAFFER_DOWNLOADS_DIR", "./dist"), "Directory with compiled agent binaries")
	publicURL := flag.String("public-url", envOr("WAFFER_PUBLIC_URL", ""), "Public URL of Master Panel")
	initPass := flag.String("admin-pass", envOr("WAFFER_ADMIN_PASS", ""), "Optional initial admin password")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0755); err != nil {
		log.Fatalf("mkdir data dir: %v", err)
	}
	if err := os.MkdirAll(*downloadsDir, 0755); err != nil {
		log.Fatalf("mkdir downloads dir: %v", err)
	}

	dbPath := filepath.Join(*dataDir, "waffer.db")
	store, err := master.NewStore(dbPath)
	if err != nil {
		log.Fatalf("init store: %v", err)
	}
	defer store.Close()

	retention := master.DefaultRetentionPolicy()
	retention.TrafficMaxAgeDays = envInt("WAFFER_TRAFFIC_RETENTION_DAYS", retention.TrafficMaxAgeDays)
	retention.TrafficMaxRows = envInt("WAFFER_TRAFFIC_MAX_ROWS", retention.TrafficMaxRows)
	retention.FindingsMaxAgeDays = envInt("WAFFER_FINDINGS_RETENTION_DAYS", retention.FindingsMaxAgeDays)
	retention.FindingsMaxRows = envInt("WAFFER_FINDINGS_MAX_ROWS", retention.FindingsMaxRows)

	runPrune := func() {
		stats, err := store.PruneOldData(retention)
		if err != nil {
			log.Printf("[retention] prune warning: %v", err)
			return
		}
		if stats.TotalDeleted() > 0 {
			log.Printf("[retention] pruned traffic=%d findings=%d incidents=%d notifs=%d ai_usage=%d vacuumed=%v",
				stats.TrafficDeleted, stats.FindingsDeleted, stats.IncidentsDeleted, stats.NotifsDeleted, stats.AIUsageDeleted, stats.Vacuumed)
		}
	}
	runPrune()
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			runPrune()
		}
	}()

	if strings.TrimSpace(*initPass) != "" {
		if existing, _ := store.GetSetting("admin_pass_hash"); existing == "" {
			_ = store.SetSetting("admin_pass_hash", master.HashString(*initPass))
			log.Println("[master] Initial admin password configured from WAFFER_ADMIN_PASS")
		}
	}
	if strings.TrimSpace(*publicURL) != "" {
		if existing, _ := store.GetSetting("public_url"); existing == "" {
			_ = store.SetSetting("public_url", strings.TrimRight(*publicURL, "/"))
		}
	}

	aiEngine := master.NewAIEngine()
	srv, err := master.NewServer(store, aiEngine, waffer.WebFS, *downloadsDir, os.Getenv("WAFFER_SESSION_SECRET"), *publicURL)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("Waffer Master Panel listening on %s (data: %s, downloads: %s)", *listenAddr, *dataDir, *downloadsDir)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
