package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/metrics"
	"ms-llm-proxy/internal/oidcui"
	"ms-llm-proxy/internal/patstore"
	"ms-llm-proxy/internal/proxy"
	"ms-llm-proxy/internal/ratelimit"
	"ms-llm-proxy/internal/tlsutil"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("subcommand required (serve | keygen | validate)")
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "audit-verify":
		return runAuditVerify(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  foundry-proxy serve --config <config.json>")
	fmt.Fprintln(w, "  foundry-proxy validate --config <config.json>")
	fmt.Fprintln(w, "  foundry-proxy keygen --user <user_id> --days <valid_days>")
	fmt.Fprintln(w, "  foundry-proxy audit-verify --log <layer1.jsonl|-> [--spool-dir <dir>] [--check-orphans] [--verify-chain] [--allow-chain-restart] [--chain-hmac-key-env <ENV>] [--json]")
}

func runAuditVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "-", "Path to Layer 1 JSONL audit log file (or '-' for stdin; single process run by default unless --allow-chain-restart is set)")
	spoolDir := fs.String("spool-dir", "", "Path to Layer 2 payload spool directory for SHA-256 and gzip verification")
	checkOrphans := fs.Bool("check-orphans", false, "Report .json.gz spool files not referenced by the supplied Layer 1 log (requires --spool-dir; provide complete log scope for shared spools)")
	verifyChain := fs.Bool("verify-chain", false, "Verify Layer 1 cryptographic hash/HMAC chain continuity (fails on empty logs)")
	allowChainRestart := fs.Bool("allow-chain-restart", false, "Allow verified chain session restarts across process boundaries when --verify-chain is enabled")
	chainKeyEnv := fs.String("chain-hmac-key-env", "", "Secret env/credential name for HMAC-SHA256 Layer 1 chain verification (requires --verify-chain)")
	jsonOut := fs.Bool("json", false, "Output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *checkOrphans && strings.TrimSpace(*spoolDir) == "" {
		return errors.New("--spool-dir is required when --check-orphans is set")
	}
	if !*verifyChain && strings.TrimSpace(*chainKeyEnv) != "" {
		return errors.New("--verify-chain is required when --chain-hmac-key-env is set")
	}
	if !*verifyChain && *allowChainRestart {
		return errors.New("--verify-chain is required when --allow-chain-restart is set")
	}

	var hmacKey []byte
	if strings.TrimSpace(*chainKeyEnv) != "" {
		secret, err := config.LoadSecret(*chainKeyEnv)
		if err != nil {
			return fmt.Errorf("load chain HMAC key (%s): %w", *chainKeyEnv, err)
		}
		hmacKey = []byte(secret)
	}

	var reader io.Reader
	if *logPath == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(*logPath)
		if err != nil {
			return fmt.Errorf("open audit log %q: %w", *logPath, err)
		}
		defer func() { _ = f.Close() }()
		reader = f
	}

	report, err := audit.Verify(reader, audit.VerifyOptions{
		SpoolDir:            *spoolDir,
		CheckOrphans:        *checkOrphans,
		VerifyChain:         *verifyChain,
		AllowSessionRestart: *allowChainRestart,
		ChainHMACKey:        hmacKey,
	})
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("write JSON verification report: %w", err)
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "audit-verify: lines=%d data_plane=%d control=%d verified_payloads=%d verified_chain=%d sessions=%d issues=%d orphans=%d\n",
			report.TotalLines,
			report.DataPlaneEvents,
			report.ControlEvents,
			report.VerifiedPayloads,
			report.VerifiedChainEntries,
			report.ChainSessions,
			len(report.Issues),
			len(report.OrphanFiles),
		); err != nil {
			return fmt.Errorf("write verification summary: %w", err)
		}
		for _, iss := range report.Issues {
			if _, err := fmt.Fprintf(stdout, "  [ISSUE] line=%d category=%s req=%s file=%s: %s\n",
				iss.Line, iss.Category, iss.RequestID, iss.File, iss.Message); err != nil {
				return fmt.Errorf("write verification issue: %w", err)
			}
		}
		for _, orph := range report.OrphanFiles {
			if _, err := fmt.Fprintf(stdout, "  [ORPHAN] %s\n", orph); err != nil {
				return fmt.Errorf("write verification orphan: %w", err)
			}
		}
	}

	if !report.OK() {
		return fmt.Errorf("audit verification failed: %d issue(s), %d orphan file(s)", len(report.Issues), len(report.OrphanFiles))
	}
	return nil
}

func runValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "config.json", "Path to JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "config valid: listen_addr=%s tls=%v models=%d users=%d router_strategy=%s guardrails=%v metrics=%v\n",
		cfg.Server.ListenAddr,
		cfg.Server.TLS.Enabled,
		len(cfg.Foundry.ModelMappings),
		len(cfg.Users),
		cfg.Router.Strategy,
		cfg.Guardrails.Enabled,
		cfg.Metrics.Enabled,
	)
	return nil
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	userID := fs.String("user", "", "User ID to associate with the generated key")
	days := fs.Int("days", 90, "Validity duration in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *userID == "" {
		return errors.New("--user is required")
	}
	if *days <= 0 {
		return errors.New("--days must be > 0")
	}

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		return err
	}
	expiresAt := time.Now().UTC().Add(time.Duration(*days) * 24 * time.Hour).Format(time.RFC3339)

	snippet, err := json.MarshalIndent(map[string]any{
		"user_id": *userID,
		"keys": []map[string]any{
			{
				"key_id":         keyID,
				"api_key_sha256": shaHex,
				"expires_at":     expiresAt,
				"revoked":        false,
			},
		},
	}, "", "  ")
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "API Key (store safely; shown once):\n%s\n\n", token)
	fmt.Fprintf(stdout, "Key ID:       %s\n", keyID)
	fmt.Fprintf(stdout, "SHA-256:      %s\n", shaHex)
	fmt.Fprintf(stdout, "Expires At:   %s\n\n", expiresAt)
	fmt.Fprintf(stdout, "Config JSON snippet:\n%s\n", string(snippet))
	return nil
}

func runServe(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "Path to JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	cfgHolder := config.NewHolder(cfg)

	slogger := slog.New(slog.NewJSONHandler(stdout, nil))
	auditLogger, err := audit.New(cfg.Audit, slogger)
	if err != nil {
		return fmt.Errorf("init audit logger: %w", err)
	}

	var store *patstore.Store
	if cfg.OIDC.PATStorePath != "" {
		store, err = patstore.Open(cfg.OIDC.PATStorePath)
		if err != nil {
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("open patstore: %w", err)
		}
	}

	foundryAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		_ = auditLogger.Shutdown(context.Background())
		return fmt.Errorf("init foundry auth: %w", err)
	}

	budgetTracker, err := budget.Open(cfg.Budget.StorePath)
	if err != nil {
		_ = auditLogger.Shutdown(context.Background())
		return fmt.Errorf("open budget store: %w", err)
	}

	var metricsReg *metrics.Registry
	var metricsAuthToken string
	if cfg.Metrics.Enabled {
		metricsReg = metrics.NewRegistry(auditLogger.IsHealthy, auditLogger.DroppedCount)
		if cfg.Metrics.AuthTokenEnv != "" {
			metricsAuthToken, err = config.LoadSecret(cfg.Metrics.AuthTokenEnv)
			if err != nil {
				_ = auditLogger.Shutdown(context.Background())
				return fmt.Errorf("load metrics auth token (%s): %w", cfg.Metrics.AuthTokenEnv, err)
			}
		}
	}

	authenticator := auth.NewAuthenticator(cfgHolder, store)
	limiter := ratelimit.New()
	proxyHandler, err := proxy.NewHandler(
		cfgHolder,
		authenticator,
		limiter,
		auditLogger,
		foundryAuth,
		proxy.WithBudgetTracker(budgetTracker),
		proxy.WithMetrics(metricsReg),
	)
	if err != nil {
		_ = auditLogger.Shutdown(context.Background())
		return fmt.Errorf("init proxy handler: %w", err)
	}

	mux := http.NewServeMux()
	proxyHandler.RegisterRoutes(mux)

	var metricsSrv *http.Server
	if cfg.Metrics.Enabled && metricsReg != nil {
		metricsHandler := metricsReg.HTTPHandler(metricsAuthToken, cfg.Server.AuthFailureRPM)
		if cfg.Metrics.ListenAddr == "" {
			mux.Handle("GET /metrics", metricsHandler)
		} else {
			metricsMux := http.NewServeMux()
			metricsMux.Handle("GET /metrics", metricsHandler)
			metricsSrv = &http.Server{
				Addr:              cfg.Metrics.ListenAddr,
				Handler:           proxy.SecurityMiddleware(metricsMux, false, auditLogger),
				ReadHeaderTimeout: time.Duration(cfg.Server.ReadHeaderTimeoutSec) * time.Second,
				IdleTimeout:       time.Duration(cfg.Server.IdleTimeoutSec) * time.Second,
				WriteTimeout:      15 * time.Second,
			}
		}
	}

	if cfg.OIDC.Enabled {
		initCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		uiHandler, err := oidcui.New(initCtx, cfgHolder, store, auditLogger, &oidcui.Options{
			BudgetTracker: budgetTracker,
		})
		cancel()
		if err != nil {
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("init OIDC Web UI: %w", err)
		}
		uiHandler.RegisterRoutes(mux)
	}

	// WriteTimeout MUST be 0 so long-running SSE streams are never severed mid-response.
	srv := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           proxy.SecurityMiddleware(mux, cfg.Server.TLS.Enabled, auditLogger),
		ReadHeaderTimeout: time.Duration(cfg.Server.ReadHeaderTimeoutSec) * time.Second,
		IdleTimeout:       time.Duration(cfg.Server.IdleTimeoutSec) * time.Second,
		WriteTimeout:      0,
	}

	var certReloader *tlsutil.CertReloader
	var ln net.Listener
	if cfg.Server.TLS.Enabled {
		tlsCfg, reloader, err := tlsutil.NewServerTLSConfig(cfg.Server.TLS)
		if err != nil {
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("init server TLS: %w", err)
		}
		certReloader = reloader
		srv.TLSConfig = tlsCfg
		ln, err = tls.Listen("tcp", cfg.Server.ListenAddr, tlsCfg)
		if err != nil {
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("tls listen %s: %w", cfg.Server.ListenAddr, err)
		}
	} else {
		ln, err = net.Listen("tcp", cfg.Server.ListenAddr)
		if err != nil {
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("listen %s: %w", cfg.Server.ListenAddr, err)
		}
	}

	var metricsLn net.Listener
	if metricsSrv != nil {
		metricsLn, err = net.Listen("tcp", cfg.Metrics.ListenAddr)
		if err != nil {
			_ = ln.Close()
			_ = auditLogger.Shutdown(context.Background())
			return fmt.Errorf("listen metrics %s: %w", cfg.Metrics.ListenAddr, err)
		}
		go func() {
			if mErr := metricsSrv.Serve(metricsLn); mErr != nil && !errors.Is(mErr, http.ErrServerClosed) {
				auditLogger.LogControl(slog.LevelError, "metrics_server", "system", "", "error", mErr.Error())
			}
		}()
	}

	auditLogger.LogControl(slog.LevelInfo, "server_start", "system", "", "success",
		fmt.Sprintf("listen_addr=%s tls=%v failure_mode=%s metrics=%v guardrails=%v",
			cfg.Server.ListenAddr, cfg.Server.TLS.Enabled, cfg.Audit.FailureMode, cfg.Metrics.Enabled, cfg.Guardrails.Enabled))

	// Watch SIGHUP for zero-downtime config and TLS certificate reload.
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	stopReload := make(chan struct{})
	go func() {
		for {
			select {
			case <-sighupCh:
				reloadAll(*configPath, cfgHolder, certReloader, auditLogger)
			case <-stopReload:
				return
			}
		}
	}()

	// Watch SIGINT / SIGTERM for graceful shutdown.
	sigTermCh := make(chan os.Signal, 1)
	signal.Notify(sigTermCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var serveErr error
	select {
	case sig := <-sigTermCh:
		auditLogger.LogControl(slog.LevelInfo, "server_stop", "system", "", "initiated", fmt.Sprintf("signal=%s", sig))
	case serveErr = <-errCh:
	}

	signal.Stop(sighupCh)
	signal.Stop(sigTermCh)
	close(stopReload)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		auditLogger.LogControl(slog.LevelError, "server_stop", "system", "", "http_shutdown_error", err.Error())
	}
	if metricsSrv != nil {
		if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
			auditLogger.LogControl(slog.LevelError, "metrics_stop", "system", "", "http_shutdown_error", err.Error())
		}
	}

	auditFlushCtx, flushCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer flushCancel()
	if err := auditLogger.Shutdown(auditFlushCtx); err != nil {
		return fmt.Errorf("audit shutdown: %w", err)
	}
	auditLogger.LogControl(slog.LevelInfo, "server_stop", "system", "", "completed", "")

	return serveErr
}

func reloadAll(configPath string, holder *config.Holder, certReloader *tlsutil.CertReloader, auditLogger *audit.Logger) {
	newCfg, err := config.Load(configPath)
	if err != nil {
		auditLogger.LogControl(slog.LevelError, "config_reload", "system", "", "failed", err.Error())
	} else if newCfg.Audit != auditLogger.Config() {
		auditLogger.LogControl(slog.LevelError, "config_reload", "system", "", "failed",
			"audit configuration changes (including hash chain settings) require a process restart")
	} else {
		holder.Store(newCfg)
		auditLogger.LogControl(slog.LevelInfo, "config_reload", "system", "", "success", fmt.Sprintf("users=%d models=%d", len(newCfg.Users), len(newCfg.Foundry.ModelMappings)))
	}

	if certReloader != nil {
		if err := certReloader.Reload(); err != nil {
			auditLogger.LogControl(slog.LevelError, "tls_reload", "system", "", "failed", err.Error())
		} else {
			auditLogger.LogControl(slog.LevelInfo, "tls_reload", "system", "", "success", "")
		}
	}
}
