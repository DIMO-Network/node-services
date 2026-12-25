// node-relay sends vehicles' data to the nodes their controllers chose. See
// ../../README.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DIMO-Network/server-garage/pkg/env"
	"golang.org/x/sync/errgroup"

	"github.com/DIMO-Network/node-services/relay/internal/app"
)

func main() {
	if err := run(); err != nil {
		logger(slog.LevelInfo).Error("node-relay stopped", "err", err)
		os.Exit(1)
	}
}

func logger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})).With("app", "node-relay")
}

func run() error {
	s, err := env.LoadSettings[app.Settings](".env")
	if err != nil {
		return err
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(s.LogLevel)); err != nil {
		return fmt.Errorf("LOG_LEVEL: %w", err)
	}
	log := logger(level)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := app.New(ctx, s, log)
	if err != nil {
		return err
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { a.Run(ctx); return nil })
	for port, h := range map[int]http.Handler{s.Port: a.API, s.OpsPort: a.Ops} {
		srv := &http.Server{Addr: fmt.Sprintf(":%d", port), Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: time.Minute, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
		g.Go(func() error {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
		g.Go(func() error {
			<-ctx.Done()
			end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			return srv.Shutdown(end)
		})
	}
	log.Info("node-relay started", "did", s.RelayDID, "port", s.Port)
	return g.Wait()
}
