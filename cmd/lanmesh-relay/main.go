package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"lanmesh/internal/config"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/packetagent"
	"lanmesh/internal/relay/sessionhub"
	"lanmesh/internal/store"
)

func main() {
	if err := config.LoadDotEnv(".env"); err != nil {
		slog.Error("load relay environment", "error", err)
		os.Exit(1)
	}
	certFile, keyFile := os.Getenv("RELAY_TLS_CERT_FILE"), os.Getenv("RELAY_TLS_KEY_FILE")
	if certFile == "" || keyFile == "" {
		slog.Error("RELAY_TLS_CERT_FILE and RELAY_TLS_KEY_FILE are required; enrollment is HTTPS-only")
		os.Exit(1)
	}
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(os.Getenv("AGENT_TICKET_PUBLIC_KEY")))
	if err != nil || len(publicKeyBytes) != ed25519.PublicKeySize {
		slog.Error("AGENT_TICKET_PUBLIC_KEY must be a base64url Ed25519 public key")
		os.Exit(1)
	}
	verifier, err := enrollment.NewEd25519TicketVerifier(ed25519.PublicKey(publicKeyBytes))
	if err != nil {
		slog.Error("ticket verifier setup failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	repository, closeRepository, err := store.OpenEnrollmentWithPacketKey(ctx, os.Getenv("DATABASE_URL"), os.Getenv("RELAY_PACKET_KEY_SECRET"))
	if err != nil {
		slog.Error("relay enrollment storage setup failed", "error", err)
		os.Exit(1)
	}
	defer closeRepository()
	if err = repository.ResetRelaySessions(ctx, time.Now().UTC()); err != nil {
		slog.Error("invalidate relay sessions from previous process", "error", err)
		os.Exit(1)
	}
	if err = repository.PruneEnrollment(ctx, time.Now().UTC()); err != nil {
		slog.Error("initial enrollment cleanup failed", "error", err)
		os.Exit(1)
	}

	hub := sessionhub.New()
	service := enrollment.New(verifier, repository)
	packetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 9900})
	if err != nil {
		slog.Error("relay datagram socket setup failed", "error", err)
		os.Exit(1)
	}
	defer packetConn.Close()
	agent, err := packetagent.New(packetConn, service, hub)
	if err != nil {
		slog.Error("relay packet agent setup failed", "error", err)
		os.Exit(1)
	}
	if err = agent.RefreshOnce(ctx); err != nil {
		slog.Error("initial relay session load failed", "error", err)
		os.Exit(1)
	}
	go func() {
		if runErr := agent.Run(ctx, packetConn); runErr != nil && !errors.Is(runErr, net.ErrClosed) {
			slog.Error("relay UDP agent stopped", "error", runErr)
			stop()
		}
	}()

	mux := http.NewServeMux()
	enrollmentHandler := enrollment.NewHandler(service, func(session enrollment.Session) error {
		if registerErr := hub.Register(session); registerErr != nil {
			slog.Error("register relay session in memory", "session_id", session.ID, "error", registerErr)
			return registerErr
		}
		return nil
	})
	mux.Handle("/v1/enroll", enrollmentHandler)
	addr := os.Getenv("RELAY_ENROLLMENT_ADDR")
	if addr == "" {
		addr = ":8443"
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if pruneErr := repository.PruneEnrollment(ctx, now.UTC()); pruneErr != nil {
					slog.Error("relay enrollment expiry cleanup failed", "error", pruneErr)
				}
			}
		}
	}()
	go func() {
		slog.Info("relay enrollment HTTPS endpoint listening", "addr", addr)
		if serveErr := server.ListenAndServeTLS(certFile, keyFile); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			slog.Error("relay enrollment server stopped", "error", serveErr)
			stop()
		}
	}()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
}
