package proxy

import (
	"fmt"
	"log/slog"
	"net/http"

	"ms-llm-proxy/internal/audit"
)

// SecurityMiddleware applies OWASP ASVS v5.0 Level 2 browser/API security headers
// (V3.4.1 HSTS, V3.4.4 nosniff, V3.4.5 Referrer-Policy, V3.4.6 X-Frame-Options,
// V14.3 Cache-Control: no-store) and panic recovery (V16.5) across all routes.
func SecurityMiddleware(next http.Handler, tlsEnabled bool, auditLogger *audit.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
		if tlsEnabled || r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		sw := &statusTrackingWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				// Preserve net/http's intentional stream-abort sentinel.
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				if auditLogger != nil {
					auditLogger.LogControl(
						slog.LevelError,
						"http_panic",
						"system",
						"",
						"recovered",
						fmt.Sprintf("path=%s remote=%s", r.URL.Path, r.RemoteAddr),
					)
				}
				if !sw.wroteHeader {
					writeOpenAIError(sw, http.StatusInternalServerError, "server_error", "Internal server error.")
				}
			}
		}()

		next.ServeHTTP(sw, r)
	})
}

type statusTrackingWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *statusTrackingWriter) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusTrackingWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Flush preserves http.Flusher for immediate SSE streaming.
func (w *statusTrackingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap allows http.ResponseController to inspect the underlying ResponseWriter.
func (w *statusTrackingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
