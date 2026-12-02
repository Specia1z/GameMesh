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

	"lanmesh/internal/app"
	"lanmesh/internal/config"
	"lanmesh/internal/security/agentticket"
	"lanmesh/internal/store"
	identityusecase "lanmesh/internal/usecase/identity"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("配置加载失败", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	repo, closeRepo, err := store.Open(ctx, cfg)
	if err != nil {
		slog.Error("存储初始化失败", "error", err)
		os.Exit(1)
	}
	defer closeRepo()

	ticketIssuer, err := agentticket.New(cfg.AgentTicketSecret)
	if err != nil {
		slog.Error("设备票据服务初始化失败", "error", err)
		os.Exit(1)
	}
	deviceRepo, ok := repo.(identityusecase.DeviceRepository)
	if !ok {
		slog.Error("存储未实现设备接口")
		os.Exit(1)
	}
	deviceService := identityusecase.New(deviceRepo, ticketIssuer)
	api := app.New(cfg, repo, deviceService)
	server := &http.Server{Addr: cfg.HTTPAddr, Handler: api.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		slog.Info("Lanmesh API listening", "addr", cfg.HTTPAddr, "mode", cfg.Mode)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server stopped", "error", err)
			stop()
		}
	}()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
}
