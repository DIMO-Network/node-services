package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/server"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/rs/zerolog"
)

func main() {
	// What runs in a pod or a Job starts the server, unless its first word says that
	// it is a command about the registry.
	if len(os.Args) > 1 && os.Args[1] == "registry" {
		os.Exit(newRegistryTool().run(context.Background(), os.Args[2:]))
	}
	serve()
}

func serve() {
	settingsFile := flag.String("settings", "settings.yaml", "path to settings file")
	flag.Parse()

	log := zerolog.New(os.Stdout).With().
		Timestamp().
		Str("app", "did-directory").
		Logger()

	cfg, err := config.LoadConfig(*settingsFile)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load config")
	}

	level, err := zerolog.ParseLevel(cfg.LogLevel)
	if err == nil {
		zerolog.SetGlobalLevel(level)
	}

	log.Info().
		Int("port", cfg.Port).
		Int("monitoring_port", cfg.MonitoringPort).
		Str("network", cfg.RegistryNetwork).
		Msg("Starting did-directory")

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	if cfg.ReceiptKey, err = receiptKey(ctx, cfg, kmsDecrypter); err != nil {
		log.Fatal().Err(err).Msg("Failed to unwrap the receipt key")
	}
	st, err := openStore(ctx, cfg, os.Getenv("ALLOW_MEMORY_STORE") == "true", log)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to open the store")
	}
	defer func() { _ = st.Close() }()
	if cfg.UpstreamURL == "" {
		if err := st.WriteReady(ctx); err != nil {
			log.Error().Err(err).Msg("The registry takes no writes until this is put right")
		}
	}

	// A mirror syncs from the central registry and serves only reads.
	var opts []server.Option
	if cfg.UpstreamURL != "" {
		m := mirror.New(st, mirror.Options{
			Upstream:     cfg.UpstreamURL,
			PageSize:     cfg.ExportPageSize,
			PollInterval: cfg.MirrorPollInterval,
			MaxLag:       cfg.MirrorMaxLag,
			Network:      cfg.RegistryNetwork,
			RootPins:     cfg.RootPins,
			MaxOps:       cfg.MaxOperationsPerDID,
		}, log)
		if err := m.Init(ctx); err != nil {
			log.Fatal().Err(err).Msg("Failed to start the mirror")
		}
		go m.Run(ctx)
		opts = append(opts, server.WithMirror(m))
		log.Info().
			Str("upstream", cfg.UpstreamURL).
			Dur("pollInterval", cfg.MirrorPollInterval).
			Dur("maxLag", cfg.MirrorMaxLag).
			Msg("Running as a verified read-only mirror")
	}

	// Create and start the HTTP server.
	app := server.New(cfg, st, log, opts...)

	// Start server in a goroutine.
	go func() {
		addr := fmt.Sprintf(":%d", cfg.Port)
		if err := app.Listen(addr); err != nil {
			log.Fatal().Err(err).Msg("Server failed")
		}
	}()

	log.Info().Int("port", cfg.Port).Msg("Server listening")

	// Wait for shutdown signal.
	<-ctx.Done()
	log.Info().Msg("Shutting down")

	if err := app.Shutdown(); err != nil {
		log.Error().Err(err).Msg("Server shutdown error")
	}
}

// openStore opens the store that cfg names, to write with cfg's receipt key and
// only while the store holds the entries cfg lists. A mirror does neither.
func openStore(ctx context.Context, cfg *config.Settings, allowMemory bool, log zerolog.Logger) (store.Store, error) {
	if cfg.UpstreamURL == "" && cfg.ReceiptKey == nil {
		return nil, errors.New("a registry needs a receipt key, which signs every record it stores: set RECEIPT_KEY_KMS_CIPHERTEXT, or RECEIPT_KEY_SEED_FILE on a network other than prod")
	}
	opts := store.Options{Network: cfg.RegistryNetwork, RootPins: cfg.RootPins, ReceiptKey: cfg.ReceiptKey, Required: cfg.RegistryEntries}
	if cfg.DatabaseURL != "" {
		st, err := store.NewPostgresStore(ctx, cfg.DatabaseURL, opts, log)
		if err != nil {
			return nil, fmt.Errorf("postgres: %w", err)
		}
		log.Info().Msg("Using PostgreSQL store")
		return st, nil
	}
	if !allowMemory {
		return nil, errors.New("DATABASE_URL is empty: refusing to start on an in-memory store, which loses every operation on restart; set ALLOW_MEMORY_STORE=true for local runs")
	}
	st, err := store.NewMemoryStore(opts)
	if err != nil {
		return nil, err
	}
	// No other process can reach this memory, so what applies the entries to a
	// database cannot do it here. A mirror gets them from the registry.
	if cfg.UpstreamURL == "" {
		for _, e := range cfg.RegistryEntries {
			if _, err := st.ApplyEntry(ctx, e, false); err != nil {
				return nil, fmt.Errorf("apply registry entry %d: %w", e.Entry.N, err)
			}
		}
	}
	log.Warn().Msg("Using in-memory store (ALLOW_MEMORY_STORE=true)")
	return st, nil
}
