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
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
	"ms-llm-proxy/internal/tlsutil"
)

const (
	// maxPruneOlderThanDays is math.MaxInt64 / (24 * time.Hour) = 106751.
	// Larger values overflow time.Duration and would invert the cutoff into the future.
	maxPruneOlderThanDays = 106751

	envHealthcheckURL        = "FOUNDRY_PROXY_HEALTHCHECK_URL"
	envHealthcheckCAFile     = "FOUNDRY_PROXY_HEALTHCHECK_CA_FILE"
	envHealthcheckServerName = "FOUNDRY_PROXY_HEALTHCHECK_SERVER_NAME"
	envHealthcheckClientCert = "FOUNDRY_PROXY_HEALTHCHECK_CLIENT_CERT"
	envHealthcheckClientKey  = "FOUNDRY_PROXY_HEALTHCHECK_CLIENT_KEY"
	envHealthcheckTimeout    = "FOUNDRY_PROXY_HEALTHCHECK_TIMEOUT"
)

func emitCLIControlAudit(stderr io.Writer, action, actor, targetKeyID, result, detail string) {
	if stderr == nil {
		return
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	logger.Log(context.Background(), slog.LevelInfo, "control_event",
		slog.String("event_type", "control_event"),
		slog.String("action", action),
		slog.String("actor", actor),
		slog.String("target_key_id", targetKeyID),
		slog.String("result", result),
		slog.String("detail", detail),
	)
}

func runVersion(stdout io.Writer) error {
	fmt.Fprintf(stdout, "foundry-proxy version=%s commit=%s build_date=%s go=%s\n",
		Version, Commit, BuildDate, runtime.Version())
	return nil
}

func verifyRuntimeReadiness(cfg *config.Config) error {
	var errs []error
	if cfg.Server.TLS.Enabled {
		if _, _, err := tlsutil.NewServerTLSConfig(cfg.Server.TLS); err != nil {
			errs = append(errs, fmt.Errorf("server TLS: %w", err))
		}
	}
	if cfg.Foundry.RootCAFile != "" {
		if _, err := tlsutil.NewClientTLSConfig(cfg.Foundry.RootCAFile); err != nil {
			errs = append(errs, fmt.Errorf("foundry root CA: %w", err))
		}
	}
	if cfg.Foundry.Auth.Mode == config.FoundryAuthModeAPIKey {
		if _, err := config.LoadSecret(cfg.Foundry.Auth.APIKeyEnv); err != nil {
			errs = append(errs, fmt.Errorf("foundry API key: %w", err))
		}
	}
	if cfg.OIDC.Enabled {
		if _, err := config.LoadSecret(cfg.OIDC.ClientSecretEnv); err != nil {
			errs = append(errs, fmt.Errorf("oidc client secret: %w", err))
		}
		sessKey, err := config.LoadSecret(cfg.OIDC.SessionKeyEnv)
		if err != nil {
			errs = append(errs, fmt.Errorf("oidc session key: %w", err))
		} else if len(sessKey) < 32 {
			errs = append(errs, fmt.Errorf("oidc session key (%s) must be at least 32 characters", cfg.OIDC.SessionKeyEnv))
		}
	}
	if cfg.Metrics.Enabled && strings.TrimSpace(cfg.Metrics.AuthTokenEnv) != "" {
		if _, err := config.LoadSecret(cfg.Metrics.AuthTokenEnv); err != nil {
			errs = append(errs, fmt.Errorf("metrics auth token: %w", err))
		}
	}
	return errors.Join(errs...)
}

func splitCLIAction(args []string) (action string, rest []string, ok bool) {
	if len(args) == 0 {
		return "", nil, false
	}
	for i, arg := range args {
		if i == 0 {
			action = arg
			continue
		}
		rest = append(rest, arg)
	}
	return action, rest, true
}

func runPAT(args []string, stdout, stderr io.Writer) error {
	action, flagArgs, ok := splitCLIAction(args)
	if !ok {
		return errors.New("pat subcommand required (list | revoke | revoke-user | prune)")
	}
	fs := flag.NewFlagSet("pat "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	storePath := fs.String("store", "", "Path to PAT store JSON file (e.g. /var/lib/foundry-proxy/pats.json)")
	userID := fs.String("user", "", "User ID filter or target")
	keyID := fs.String("key-id", "", "Key ID to revoke")
	olderThanDays := fs.Int("older-than-days", 30, "Prune revoked/expired PATs older than this many days")
	jsonOut := fs.Bool("json", false, "Output in JSON format")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if strings.TrimSpace(*storePath) == "" {
		return errors.New("--store is required")
	}

	store, err := patstore.Open(*storePath)
	if err != nil {
		return err
	}
	now := time.Now().UTC()

	switch action {
	case "list":
		var recs []patstore.Record
		if strings.TrimSpace(*userID) != "" {
			recs = store.ListByUser(*userID)
		} else {
			recs = store.ListAll()
		}
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(recs)
		}
		for _, r := range recs {
			status := "active"
			if r.Revoked {
				status = "revoked"
			} else if !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
				status = "expired"
			}
			fmt.Fprintf(stdout, "%s\tuser=%s\tstatus=%s\texpires=%s\tlabel=%q\n",
				r.KeyID, r.UserID, status, r.ExpiresAt.UTC().Format(time.RFC3339), r.Label)
		}
		if len(recs) == 0 {
			fmt.Fprintln(stdout, "(no PAT records)")
		}
		return nil

	case "revoke":
		if strings.TrimSpace(*keyID) == "" {
			return errors.New("--key-id is required for pat revoke")
		}
		rec, found, err := store.RevokeByKeyID(*keyID, now)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("key_id %q not found", *keyID)
		}
		emitCLIControlAudit(stderr, "pat_revoked", "cli_admin", rec.KeyID, "success",
			fmt.Sprintf("user_id=%s store=%s", rec.UserID, *storePath))
		fmt.Fprintf(stdout, "revoked key_id=%s user=%s (send SIGHUP to reload running proxy)\n", rec.KeyID, rec.UserID)
		return nil

	case "revoke-user":
		if strings.TrimSpace(*userID) == "" {
			return errors.New("--user is required for pat revoke-user")
		}
		revoked, err := store.RevokeByUser(*userID, now)
		if err != nil {
			return err
		}
		keyIDs := make([]string, 0, len(revoked))
		for _, rec := range revoked {
			keyIDs = append(keyIDs, rec.KeyID)
			emitCLIControlAudit(stderr, "pat_revoked", "cli_admin", rec.KeyID, "success",
				fmt.Sprintf("user_id=%s store=%s", rec.UserID, *storePath))
		}
		if len(keyIDs) > 0 {
			fmt.Fprintf(stdout, "revoked %d active key(s) for user=%s key_ids=%s (send SIGHUP to reload running proxy)\n",
				len(revoked), *userID, strings.Join(keyIDs, ","))
		} else {
			fmt.Fprintf(stdout, "revoked 0 active key(s) for user=%s (send SIGHUP to reload running proxy)\n", *userID)
		}
		return nil

	case "prune":
		if *olderThanDays < 0 || *olderThanDays > maxPruneOlderThanDays {
			return fmt.Errorf("--older-than-days must be between 0 and %d", maxPruneOlderThanDays)
		}
		cutoff := now.Add(-time.Duration(*olderThanDays) * 24 * time.Hour)
		count, err := store.Prune(cutoff)
		if err != nil {
			return err
		}
		if count > 0 {
			emitCLIControlAudit(stderr, "pat_pruned", "cli_admin", "", "success",
				fmt.Sprintf("count=%d cutoff=%s store=%s", count, cutoff.Format(time.RFC3339), *storePath))
		}
		fmt.Fprintf(stdout, "pruned %d expired/revoked PAT record(s) older than %s (send SIGHUP to reload running proxy)\n",
			count, cutoff.Format(time.RFC3339))
		return nil

	default:
		return fmt.Errorf("unknown pat subcommand %q (expected list | revoke | revoke-user | prune)", action)
	}
}

func runBudget(args []string, stdout, stderr io.Writer) error {
	action, flagArgs, ok := splitCLIAction(args)
	if !ok {
		return errors.New("budget subcommand required (list | reset)")
	}
	fs := flag.NewFlagSet("budget "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	storePath := fs.String("store", "", "Path to budget store JSON file (e.g. /var/lib/foundry-proxy/budget.json)")
	tz := fs.String("timezone", "UTC", "IANA timezone for period keys")
	userID := fs.String("user", "", "User ID to reset")
	period := fs.String("period", "all", "Period to reset: daily, monthly, or all")
	jsonOut := fs.Bool("json", false, "Output in JSON format")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if strings.TrimSpace(*storePath) == "" {
		return errors.New("--store is required")
	}

	loc, err := time.LoadLocation(*tz)
	if err != nil {
		return fmt.Errorf("invalid --timezone %q: %w", *tz, err)
	}
	tracker, err := budget.Open(*storePath)
	if err != nil {
		return err
	}

	switch action {
	case "list":
		snaps := tracker.ListAll(time.Now().UTC(), loc)
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(snaps)
		}
		for _, s := range snaps {
			fmt.Fprintf(stdout, "%s\tmonth=%s:$%.4f\tday=%s:$%.4f\trequests=%d\tprompt=%d\tcompletion=%d\n",
				s.UserID, s.MonthKey, s.MonthlySpentUSD, s.DayKey, s.DailySpentUSD,
				s.RequestCount, s.PromptTokens, s.CompletionTokens)
		}
		if len(snaps) == 0 {
			fmt.Fprintln(stdout, "(no budget records)")
		}
		return nil

	case "reset":
		if strings.TrimSpace(*userID) == "" {
			return errors.New("--user is required for budget reset")
		}
		found, err := tracker.ResetUser(*userID, *period)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("user %q not found in budget store", *userID)
		}
		emitCLIControlAudit(stderr, "budget_reset", "cli_admin", "", "success",
			fmt.Sprintf("user_id=%s period=%s store=%s", *userID, *period, *storePath))
		fmt.Fprintf(stdout, "reset budget for user=%s period=%s (send SIGHUP to reload running proxy)\n", *userID, *period)
		return nil

	default:
		return fmt.Errorf("unknown budget subcommand %q (expected list | reset)", action)
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runHealthcheck(args []string, stdout, stderr io.Writer) error {
	defaultTimeout := 5 * time.Second
	if raw := strings.TrimSpace(os.Getenv(envHealthcheckTimeout)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", envHealthcheckTimeout, raw, err)
		}
		defaultTimeout = d
	}

	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", envOrDefault(envHealthcheckURL, "https://127.0.0.1:8443/readyz"), "Health/readiness endpoint URL")
	caFile := fs.String("ca-file", strings.TrimSpace(os.Getenv(envHealthcheckCAFile)), "Optional custom Root CA PEM file for HTTPS verification")
	serverName := fs.String("server-name", strings.TrimSpace(os.Getenv(envHealthcheckServerName)), "Optional TLS ServerName for server certificate verification")
	clientCert := fs.String("client-cert", strings.TrimSpace(os.Getenv(envHealthcheckClientCert)), "Optional client certificate PEM file for mTLS")
	clientKey := fs.String("client-key", strings.TrimSpace(os.Getenv(envHealthcheckClientKey)), "Optional client private key PEM file for mTLS")
	timeout := fs.Duration("timeout", defaultTimeout, "HTTP request timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *timeout <= 0 {
		return errors.New("--timeout must be > 0")
	}

	u, err := url.Parse(strings.TrimSpace(*targetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid --url %q (must be http or https URL)", *targetURL)
	}

	tlsCfg, err := tlsutil.NewClientTLSConfig(strings.TrimSpace(*caFile))
	if err != nil {
		return err
	}
	if sn := strings.TrimSpace(*serverName); sn != "" {
		tlsCfg.ServerName = sn
	}
	certPath := strings.TrimSpace(*clientCert)
	keyPath := strings.TrimSpace(*clientKey)
	if (certPath != "") != (keyPath != "") {
		return errors.New("--client-cert and --client-key must both be set")
	}
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("load healthcheck client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: tlsCfg,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}

	//nolint:gosec // G704: CLI healthcheck intentionally probes operator-configured --url (scheme validated above)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
		return fmt.Errorf("healthcheck body read failed: %w", err)
	}

	fmt.Fprintf(stdout, "ok (%d)\n", resp.StatusCode)
	return nil
}
