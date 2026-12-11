// Command fdrop serves short-lived download links whose URLs are short
// enough to type by hand.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/config"
	"github.com/polimo-dev/fdrop/internal/quota"
	"github.com/polimo-dev/fdrop/internal/server"
	"github.com/polimo-dev/fdrop/internal/store"
	"github.com/polimo-dev/fdrop/internal/sweeper"
)

// shutdownGrace is how long in-flight transfers get to finish after SIGTERM.
const shutdownGrace = 30 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fdrop: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	// Logs go to stdout only; Docker owns collection and rotation.
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	blobs, err := blob.New(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("%w\n\n%s must be writable by uid %d, which is the user this "+
			"process runs as.\nWith a Docker bind mount, chown the directory on the host "+
			"to that uid.", err, cfg.DataDir, os.Getuid())
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "fdrop.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelStartup()

	qm := quota.New(cfg.MaxTotalBytes)
	used, err := st.TotalSize(startupCtx)
	if err != nil {
		return err
	}
	qm.SetCommitted(used)

	srv := server.New(cfg, st, blobs, qm, log)
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go sweeper.New(st, blobs, qm, log, cfg.SweepInterval).Run(ctx)

	httpSrv := &http.Server{
		Handler: srv.Handler(),
		// Only the header phase is bounded here. A 300MB upload from a phone
		// and a download to a machine on hotel wifi are both legitimately
		// slow, so there is no blanket read or write deadline; the handlers
		// that need one set their own (a rolling deadline on downloads, a
		// short one on JSON bodies).
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 16,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Addr(), err)
	}

	log.Info("fdrop started",
		"addr", cfg.Addr(),
		"base_url", cfg.BaseURL,
		"auth", cfg.AuthEnabled,
		"data_dir", cfg.DataDir,
		"id_length", cfg.IDLength,
		"max_file", cfg.MaxFileBytes,
		"max_total", cfg.MaxTotalBytes,
		"used", used,
		"default_downloads", cfg.DefaultDownloads,
		"default_expiry", cfg.DefaultExpiry.String())

	if !cfg.AuthEnabled {
		log.Warn("authentication is disabled: anyone who can reach this port can " +
			"upload and delete files")
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(ln) }()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}

	log.Info("shutdown requested, draining transfers", "grace", shutdownGrace.String())
	stop() // a second signal now kills the process instead of being swallowed

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("shutdown timed out, closing anyway", "error", err)
		_ = httpSrv.Close()
	}
	log.Info("fdrop stopped")
	return nil
}
