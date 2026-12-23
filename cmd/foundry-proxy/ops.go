package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
	"ms-llm-proxy/internal/tlsutil"
)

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
		found, err := store.RevokeByKeyID(*keyID, now)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("key_id %q not found", *keyID)
		}
		fmt.Fprintf(stdout, "revoked key_id=%s (send SIGHUP to reload running proxy)\n", *keyID)
		return nil

	case "revoke-user":
		if strings.TrimSpace(*userID) == "" {
			return errors.New("--user is required for pat revoke-user")
		}
		count, err := store.RevokeByUser(*userID, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked %d active key(s) for user=%s (send SIGHUP to reload running proxy)\n", count, *userID)
		return nil

	case "prune":
		if *olderThanDays < 0 {
			return errors.New("--older-than-days must be >= 0")
		}
		cutoff := now.Add(-time.Duration(*olderThanDays) * 24 * time.Hour)
		count, err := store.Prune(cutoff)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "pruned %d expired/revoked PAT record(s) older than %s\n", count, cutoff.Format(time.RFC3339))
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
		fmt.Fprintf(stdout, "reset budget for user=%s period=%s\n", *userID, *period)
		return nil

	default:
		return fmt.Errorf("unknown budget subcommand %q (expected list | reset)", action)
	}
}

func runHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "https://127.0.0.1:8443/readyz", "Health/readiness endpoint URL")
	caFile := fs.String("ca-file", "", "Optional custom Root CA PEM file for HTTPS verification")
	timeout := fs.Duration("timeout", 5*time.Second, "HTTP request timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	u, err := url.Parse(strings.TrimSpace(*targetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid --url %q (must be http or https URL)", *targetURL)
	}

	tlsCfg, err := tlsutil.NewClientTLSConfig(*caFile)
	if err != nil {
		return err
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	fmt.Fprintf(stdout, "ok (%d)\n", resp.StatusCode)
	return nil
}
