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
	"path/filepath"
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

// Build metadata injected via -ldflags at build time.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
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
	case "pat":
		return runPAT(args[1:], stdout, stderr)
	case "budget":
		return runBudget(args[1:], stdout, stderr)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr)
	case "version":
		return runVersion(stdout)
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
	fmt.Fprintln(w, "  foundry-proxy validate --config <config.json> [--check-secrets] [--check-runtime]")
	fmt.Fprintln(w, "  foundry-proxy keygen --user <user_id> --days <valid_days>")
	fmt.Fprintln(w, "  foundry-proxy pat <list|revoke|revoke-user|prune> --store <pats.json> [flags]")
	fmt.Fprintln(w, "  foundry-proxy budget <list|reset> --store <budget.json> [flags]")
	fmt.Fprintln(w, "  foundry-proxy audit-verify --log <layer1.jsonl|-> [--spool-dir <dir>] [--check-orphans] [--verify-chain] [--allow-chain-restart] [--chain-hmac-key-env <ENV>[,<ENV>...]] [--json]")
	fmt.Fprintln(w, "  foundry-proxy healthcheck [--url <https://127.0.0.1:8443/readyz>] [--ca-file <ca.pem>] [--server-name <host>] [--client-cert <cert.pem> --client-key <key.pem>] [--timeout 5s]")
	fmt.Fprintln(w, "  foundry-proxy version")
}

type envListFlag []string

func (f *envListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *envListFlag) Set(val string) error {
	parts := strings.Split(val, ",")
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if name == "" {
			return errors.New("chain-hmac-key-env must not contain empty credential names")
		}
		*f = append(*f, name)
	}
	return nil
}

func runAuditVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "-", "Path to Layer 1 JSONL audit log file (or '-' for stdin; single process run by default unless --allow-chain-restart is set)")
	spoolDir := fs.String("spool-dir", "", "Path to Layer 2 payload spool directory for SHA-256 and gzip verification")
	checkOrphans := fs.Bool("check-orphans", false, "Report .json.gz spool files not referenced by the supplied Layer 1 log (requires --spool-dir; provide complete log scope for shared spools)")
	verifyChain := fs.Bool("verify-chain", false, "Verify Layer 1 cryptographic hash/HMAC chain continuity (fails on empty logs; requires chained entries throughout the input)")
	allowChainRestart := fs.Bool("allow-chain-restart", false, "Allow verified chain session restarts across process boundaries when --verify-chain is enabled")
	var chainKeyEnvs envListFlag
	fs.Var(&chainKeyEnvs, "chain-hmac-key-env", "Secret env/credential name for HMAC-SHA256 Layer 1 chain verification; repeatable or comma-separated for key rotation across sessions (requires --verify-chain)")
	jsonOut := fs.Bool("json", false, "Output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *checkOrphans && strings.TrimSpace(*spoolDir) == "" {
		return errors.New("--spool-dir is required when --check-orphans is set")
	}
	if !*verifyChain && len(chainKeyEnvs) > 0 {
		return errors.New("--verify-chain is required when --chain-hmac-key-env is set")
	}
	if !*verifyChain && *allowChainRestart {
		return errors.New("--verify-chain is required when --allow-chain-restart is set")
	}

	var hmacKeys [][]byte
	for _, envName := range chainKeyEnvs {
		secret, err := config.LoadSecret(envName)
		if err != nil {
			return fmt.Errorf("load chain HMAC key (%s): %w", envName, err)
		}
		hmacKeys = append(hmacKeys, []byte(secret))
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
		ChainHMACKeys:       hmacKeys,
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
	checkSecrets := fs.Bool("check-secrets", false, "Also verify that configured runtime secrets (e.g. Foundry API key, OIDC secrets, audit HMAC key) are loadable and valid")
	checkRuntime := fs.Bool("check-runtime", false, "Also verify TLS cert/key files, CA bundles, and required runtime secrets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *checkRuntime {
		if err := verifyRuntimeReadiness(cfg); err != nil {
			return fmt.Errorf("runtime check failed: %w", err)
		}
	} else if *checkSecrets {
		if err := validateRuntimeSecrets(cfg); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "config valid: listen_addr=%s tls=%v models=%d users=%d router_strategy=%s guardrails=%v metrics=%v hash_chain=%v\n",
		cfg.Server.ListenAddr,
		cfg.Server.TLS.Enabled,
		len(cfg.Foundry.ModelMappings),
		len(cfg.Users),
		cfg.Router.Strategy,
		cfg.Guardrails.Enabled,
		cfg.Metrics.Enabled,
		cfg.Audit.EnableHashChain,
	)
	return nil
}

func validateRuntimeSecrets(cfg *config.Config) error {
	var errs []error
	if cfg.Foundry.Auth.Mode == config.FoundryAuthModeAPIKey {
		for _, envName := range cfg.AllAPIKeyEnvs() {
			if _, err := config.LoadSecret(envName); err != nil {
				errs = append(errs, fmt.Errorf("foundry api key (%s): %w", envName, err))
			}
		}
	}
	if cfg.Audit.EnableHashChain && strings.TrimSpace(cfg.Audit.ChainHMACKeyEnv) != "" {
		if _, err := audit.LoadChainHMACKey(cfg.Audit.ChainHMACKeyEnv); err != nil {
			errs = append(errs, err)
		}
	}
	if cfg.Metrics.Enabled {
		if tokenEnv := strings.TrimSpace(cfg.Metrics.AuthTokenEnv); tokenEnv != "" {
			if _, err := config.LoadSecret(tokenEnv); err != nil {
				errs = append(errs, fmt.Errorf("metrics auth token (%s): %w", tokenEnv, err))
			}
		}
	}
	if cfg.OIDC.Enabled {
		if _, err := config.LoadSecret(cfg.OIDC.ClientSecretEnv); err != nil {
			errs = append(errs, fmt.Errorf("oidc client secret (%s): %w", cfg.OIDC.ClientSecretEnv, err))
		}
		if sessionSecret, err := config.LoadSecret(cfg.OIDC.SessionKeyEnv); err != nil || len(sessionSecret) < 32 {
			errs = append(errs, fmt.Errorf("oidc session key (%s) must be set and at least 32 characters", cfg.OIDC.SessionKeyEnv))
		}
	}
	return errors.Join(errs...)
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
		attachPATStoreAuditHook(store, auditLogger)
	}

	foundryAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		_ = auditLogger.Shutdown(context.Background())
		return fmt.Errorf("init foundry auth: %w", err)
	}
	if cfg.Foundry.Auth.Mode == config.FoundryAuthModeAPIKey {
		if keyReloader, ok := foundryAuth.(foundry.KeyReloader); ok {
			if err := keyReloader.Reload(cfg.Foundry.Auth.APIKeyEnv, cfg.AllAPIKeyEnvs()); err != nil {
				_ = auditLogger.Shutdown(context.Background())
				return fmt.Errorf("preload foundry API keys: %w", err)
			}
		}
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
		metricsReg.SetAuditSpoolMetricsFuncs(auditLogger.QueueLength, auditLogger.QueueCapacity, auditLogger.SpoolFreeBytes)
		if tokenEnv := strings.TrimSpace(cfg.Metrics.AuthTokenEnv); tokenEnv != "" {
			metricsAuthToken, err = config.LoadSecret(tokenEnv)
			if err != nil {
				_ = auditLogger.Shutdown(context.Background())
				return fmt.Errorf("load metrics auth token (%s): %w", tokenEnv, err)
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
		if metricsReg != nil {
			metricsReg.SetTLSCertExpiryFunc(certReloader.CertNotAfter)
		}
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
		fmt.Sprintf("version=%s listen_addr=%s tls=%v failure_mode=%s metrics=%v guardrails=%v",
			Version, cfg.Server.ListenAddr, cfg.Server.TLS.Enabled, cfg.Audit.FailureMode, cfg.Metrics.Enabled, cfg.Guardrails.Enabled))

	// Watch SIGHUP for zero-downtime config, PAT store, budget store, and TLS certificate reload.
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	stopReload := make(chan struct{})
	go func() {
		for {
			select {
			case <-sighupCh:
				reloadAll(*configPath, cfgHolder, store, budgetTracker, certReloader, foundryAuth, auditLogger)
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

func attachPATStoreAuditHook(store *patstore.Store, auditLogger *audit.Logger) {
	if store == nil || auditLogger == nil {
		return
	}
	store.SetExternalRevokeHook(func(rec patstore.Record) {
		auditLogger.LogControl(slog.LevelInfo, "pat_revoked", "admin_cli", rec.KeyID, "success",
			fmt.Sprintf("source=patstore_reload user_id=%s", rec.UserID))
	})
}

func cleanOptionalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

func reloadAll(
	configPath string,
	holder *config.Holder,
	store *patstore.Store,
	budgetTracker *budget.Tracker,
	certReloader *tlsutil.CertReloader,
	foundryAuth foundry.AuthProvider,
	auditLogger *audit.Logger,
) {
	newCfg, err := config.Load(configPath)
	if err != nil {
		auditLogger.LogControl(slog.LevelError, "config_reload", "system", "", "failed", err.Error())
		newCfg = nil
		// Even when config.Load fails, still attempt to refresh credentials for the currently active config.
		if activeCfg := holder.Get(); activeCfg != nil && activeCfg.Foundry.Auth.Mode == config.FoundryAuthModeAPIKey {
			if keyReloader, ok := foundryAuth.(foundry.KeyReloader); ok {
				envs := activeCfg.AllAPIKeyEnvs()
				if keyErr := keyReloader.Reload(activeCfg.Foundry.Auth.APIKeyEnv, envs); keyErr != nil {
					auditLogger.LogControl(slog.LevelError, "foundry_auth_reload", "system", "", "failed", keyErr.Error())
				} else {
					auditLogger.LogControl(slog.LevelInfo, "foundry_auth_reload", "system", "", "success", fmt.Sprintf("keys=%d", len(envs)))
				}
			}
		}
	} else {
		// Stage and validate replacement credentials BEFORE publishing newCfg so routes never
		// reference unreadable secrets if credential loading fails.
		var commitKeys func()
		var keyCount int
		reloadedKeys := false
		keysOK := true
		if newCfg.Foundry.Auth.Mode == config.FoundryAuthModeAPIKey {
			envs := newCfg.AllAPIKeyEnvs()
			keyCount = len(envs)
			if stagedReloader, ok := foundryAuth.(foundry.StagedKeyReloader); ok {
				commit, keyErr := stagedReloader.StageReload(newCfg.Foundry.Auth.APIKeyEnv, envs)
				if keyErr != nil {
					keysOK = false
					auditLogger.LogControl(slog.LevelError, "foundry_auth_reload", "system", "", "failed", keyErr.Error())
					auditLogger.LogControl(slog.LevelError, "config_reload", "system", "", "failed", fmt.Sprintf("foundry API key reload failed: %v", keyErr))
				} else {
					commitKeys = commit
					reloadedKeys = true
				}
			} else if keyReloader, ok := foundryAuth.(foundry.KeyReloader); ok {
				if keyErr := keyReloader.Reload(newCfg.Foundry.Auth.APIKeyEnv, envs); keyErr != nil {
					keysOK = false
					auditLogger.LogControl(slog.LevelError, "foundry_auth_reload", "system", "", "failed", keyErr.Error())
					auditLogger.LogControl(slog.LevelError, "config_reload", "system", "", "failed", fmt.Sprintf("foundry API key reload failed: %v", keyErr))
				} else {
					reloadedKeys = true
				}
			}
		}
		if keysOK {
			activeAudit := auditLogger.Config()
			if changedAuditFields := diffAuditConfig(activeAudit, newCfg.Audit); len(changedAuditFields) > 0 {
				effectiveCfg := *newCfg
				effectiveCfg.Audit = activeAudit
				holder.Store(&effectiveCfg)
				if commitKeys != nil {
					commitKeys()
				}
				auditLogger.LogControl(
					slog.LevelWarn,
					"config_reload",
					"system",
					"",
					"partial",
					fmt.Sprintf("applied reloadable config (users=%d models=%d); audit settings unchanged (%s) and require a process restart",
						len(effectiveCfg.Users), len(effectiveCfg.Foundry.ModelMappings), strings.Join(changedAuditFields, ",")),
				)
			} else {
				holder.Store(newCfg)
				if commitKeys != nil {
					commitKeys()
				}
				auditLogger.LogControl(slog.LevelInfo, "config_reload", "system", "", "success", fmt.Sprintf("users=%d models=%d", len(newCfg.Users), len(newCfg.Foundry.ModelMappings)))
			}
			if reloadedKeys {
				auditLogger.LogControl(slog.LevelInfo, "foundry_auth_reload", "system", "", "success", fmt.Sprintf("keys=%d", keyCount))
			}
		}
	}

	curPATPath := cleanOptionalPath(store.Path())
	if newCfg != nil && cleanOptionalPath(newCfg.OIDC.PATStorePath) != curPATPath {
		auditLogger.LogControl(slog.LevelError, "patstore_reload", "system", "", "failed",
			fmt.Sprintf("oidc.pat_store_path changed from %q to %q (restart required)", curPATPath, cleanOptionalPath(newCfg.OIDC.PATStorePath)))
	} else if store != nil {
		if err := store.Reload(); err != nil {
			auditLogger.LogControl(slog.LevelError, "patstore_reload", "system", "", "failed", err.Error())
		} else {
			auditLogger.LogControl(slog.LevelInfo, "patstore_reload", "system", "", "success", "")
		}
	}

	curBudgetPath := cleanOptionalPath(budgetTracker.Path())
	if newCfg != nil && cleanOptionalPath(newCfg.Budget.StorePath) != curBudgetPath {
		auditLogger.LogControl(slog.LevelError, "budget_reload", "system", "", "failed",
			fmt.Sprintf("budget.store_path changed from %q to %q (restart required)", curBudgetPath, cleanOptionalPath(newCfg.Budget.StorePath)))
	} else if budgetTracker != nil && curBudgetPath != "" {
		if err := budgetTracker.Reload(); err != nil {
			auditLogger.LogControl(slog.LevelError, "budget_reload", "system", "", "failed", err.Error())
		} else {
			auditLogger.LogControl(slog.LevelInfo, "budget_reload", "system", "", "success", "")
		}
	}

	if certReloader != nil {
		if err := certReloader.Reload(); err != nil {
			auditLogger.LogControl(slog.LevelError, "tls_reload", "system", "", "failed", err.Error())
		} else {
			auditLogger.LogControl(slog.LevelInfo, "tls_reload", "system", "", "success", "")
		}
	}
}

func diffAuditConfig(active, next config.AuditConfig) []string {
	var changed []string
	if active.EnablePayloadCapture != next.EnablePayloadCapture {
		changed = append(changed, "enable_payload_capture")
	}
	if active.PayloadSpoolDir != next.PayloadSpoolDir {
		changed = append(changed, "payload_spool_dir")
	}
	if active.AsyncQueueSize != next.AsyncQueueSize {
		changed = append(changed, "async_queue_size")
	}
	if active.WorkerCount != next.WorkerCount {
		changed = append(changed, "worker_count")
	}
	if active.FailureMode != next.FailureMode {
		changed = append(changed, "failure_mode")
	}
	if active.QueueWaitTimeoutSec != next.QueueWaitTimeoutSec {
		changed = append(changed, "queue_wait_timeout_sec")
	}
	if active.MinFreeBytes != next.MinFreeBytes {
		changed = append(changed, "min_free_bytes")
	}
	if active.MaxConsecutiveErrors != next.MaxConsecutiveErrors {
		changed = append(changed, "max_consecutive_errors")
	}
	if active.EnableHashChain != next.EnableHashChain {
		changed = append(changed, "enable_hash_chain")
	}
	if active.ChainHMACKeyEnv != next.ChainHMACKeyEnv {
		changed = append(changed, "chain_hmac_key_env")
	}
	if active.RetentionDays != next.RetentionDays {
		changed = append(changed, "retention_days")
	}
	if len(changed) == 0 && active != next {
		changed = append(changed, "audit")
	}
	return changed
}
