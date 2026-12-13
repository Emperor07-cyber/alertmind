// Command server runs the AlertMind API and processing pipeline.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/ai"
	"github.com/Emperor07-cyber/alertmind/backend/internal/api"
	"github.com/Emperor07-cyber/alertmind/backend/internal/bus"
	"github.com/Emperor07-cyber/alertmind/backend/internal/config"
	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
	"github.com/Emperor07-cyber/alertmind/backend/internal/engine"
	"github.com/Emperor07-cyber/alertmind/backend/internal/spool"
	"github.com/Emperor07-cyber/alertmind/backend/internal/store"
	"github.com/Emperor07-cyber/alertmind/backend/internal/stream"
	"github.com/Emperor07-cyber/alertmind/backend/internal/telemetry"
)

const version = "1.0.0"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, "alertmind-api", cfg.OTLPEndpoint, version)
	if err != nil {
		log.Warn("opentelemetry setup failed, continuing without export", "error", err)
	}

	st := openStore(ctx, cfg, log)
	defer st.Close()

	eventBus := openBus(cfg, log)
	defer eventBus.Close()

	sp, err := spool.Open(cfg.SpoolPath)
	if err != nil {
		log.Warn("spool unavailable, events will be rejected when the broker is down", "error", err)
	}

	hub := stream.NewHub()
	analyzer := ai.New(cfg.OpenAIBaseURL, cfg.OpenAIKey, cfg.OpenAIModel, log)
	if !analyzer.Enabled() {
		log.Info("no OPENAI_API_KEY set: using the rule based analyst")
	}

	eng := engine.New(st, analyzer, hub, cfg.CorrelationWindow, log)
	eng.StartAIAnalysis(ctx, 2)
	go func() {
		if err := eng.Run(ctx, eventBus); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("processing pipeline stopped", "error", err)
		}
	}()

	if sp.Enabled() {
		go replaySpool(ctx, sp, eventBus, log)
	}

	srv := api.New(cfg, st, eng, hub, eventBus, sp, log)
	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // SSE connections are long lived
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Info("alertmind listening", "addr", httpServer.Addr, "store", storeName(st), "bus", eventBus.Name())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Warn("http shutdown", "error", err)
	}
	if err := shutdownTelemetry(shutdownCtx); err != nil {
		log.Warn("telemetry shutdown", "error", err)
	}
}

func openStore(ctx context.Context, cfg config.Config, log *slog.Logger) store.Store {
	if cfg.ClickHouseURL == "" {
		log.Info("CLICKHOUSE_URL not set: using the in-memory store (data is not persisted)")
		return store.NewMemory()
	}
	ch, err := store.NewClickHouse(ctx, cfg.ClickHouseURL, cfg.ClickHouseDB)
	if err != nil {
		log.Error("clickhouse unavailable, falling back to the in-memory store", "error", err)
		return store.NewMemory()
	}
	log.Info("connected to clickhouse", "url", cfg.ClickHouseURL, "database", cfg.ClickHouseDB)
	return ch
}

func openBus(cfg config.Config, log *slog.Logger) bus.Bus {
	if cfg.NATSURL == "" {
		log.Info("NATS_URL not set: using the in-process queue")
		return bus.NewLocal(20000)
	}
	natsBus, err := bus.ConnectNATS(cfg.NATSURL)
	if err != nil {
		log.Error("nats unavailable, falling back to the in-process queue", "error", err)
		return bus.NewLocal(20000)
	}
	log.Info("connected to nats jetstream", "url", cfg.NATSURL)
	return natsBus
}

func replaySpool(ctx context.Context, sp *spool.Spool, b bus.Bus, log *slog.Logger) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if sp.Len() == 0 {
				continue
			}
			n, err := sp.Replay(ctx, func(ev domain.Event) error {
				return b.Publish(ctx, ev)
			})
			if err != nil {
				log.Warn("spool replay failed", "error", err)
			}
			if n > 0 {
				log.Info("replayed spooled events", "count", n)
			}
		}
	}
}

func storeName(st store.Store) string {
	if _, ok := st.(*store.ClickHouse); ok {
		return "clickhouse"
	}
	return "memory"
}
