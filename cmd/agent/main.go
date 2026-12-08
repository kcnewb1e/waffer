package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/waffer/waffer/internal/agent"
	"github.com/waffer/waffer/internal/shared"
)

func main() {
	cfgPath := flag.String("config", "./agent.json", "Path to agent JSON configuration")
	uninstallSensor := flag.Bool("uninstall-sensor", false, "Remove Waffer PHP runtime sensor from detected webroots and exit")
	flag.Parse()

	if *uninstallSensor {
		disc := agent.DiscoverHost(nil, nil)
		agent.UninstallPHPSensor(disc.Webroots)
		log.Printf("[agent] PHP runtime sensor removed cleanly from %v", disc.Webroots)
		return
	}

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", *cfgPath, err)
	}
	var cfg shared.AgentConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.AgentID == "" || cfg.AgentToken == "" || cfg.MasterURL == "" {
		log.Fatal("invalid agent config: agent_id, agent_token, and master_url are required")
	}

	runner, err := agent.NewRunner(cfg)
	if err != nil {
		log.Fatalf("init runner: %v", err)
	}

	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Println("[agent] shutting down gracefully...")
		close(stopCh)
	}()

	log.Printf("Waffer Agent v%s starting (id: %s, mode: %s, master: %s)", agent.AgentVersion, cfg.AgentID, cfg.Mode, cfg.MasterURL)
	runner.Start(stopCh)
}
