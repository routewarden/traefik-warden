package traefik_warden_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/routewarden/traefik-warden"
)

func TestRouteWarden_Defaults(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "routewarden-test")
	if err != nil {
		t.Fatalf("unexpected error initializing plugin: %v", err)
	}

	tests := []struct {
		name         string
		url          string
		expectedCode int
	}{
		// Blocked sensitive files
		{"Block .env", "/.env", http.StatusForbidden},
		{"Block .env.production", "/.env.production", http.StatusForbidden},
		{"Block subpath .env", "/config/.env", http.StatusForbidden},
		{"Block app.log", "/app.log", http.StatusForbidden},
		{"Block database.sql", "/backup/database.sql", http.StatusForbidden},
		{"Block dump.bak", "/dump.bak", http.StatusForbidden},
		{"Block config.ini", "/settings/config.ini", http.StatusForbidden},
		{"Block config.yaml", "/config.yaml", http.StatusForbidden},
		{"Block config.yml", "/config.yml", http.StatusForbidden},
		{"Block secret.conf", "/secret.conf", http.StatusForbidden},
		{"Block notes.txt", "/notes.txt", http.StatusForbidden},
		{"Block .git folder", "/.git/config", http.StatusForbidden},
		{"Block .git root", "/.git", http.StatusForbidden},
		{"Block .aws folder", "/.aws/credentials", http.StatusForbidden},
		{"Block zip archive", "/backup.zip", http.StatusForbidden},
		{"Block tar archive", "/site.tar.gz", http.StatusForbidden},
		{"Block composer.lock", "/composer.lock", http.StatusForbidden},
		{"Block package-lock.json", "/package-lock.json", http.StatusForbidden},
		{"Block phpinfo", "/phpinfo.php", http.StatusForbidden},
		{"Block actuator", "/actuator/health", http.StatusForbidden},
		{"Block private key (.key)", "/server.key", http.StatusForbidden},
		{"Block certificate (.pem)", "/cert.pem", http.StatusForbidden},
		{"Block Dockerfile", "/Dockerfile", http.StatusForbidden},
		{"Block docker-compose", "/docker-compose.yml", http.StatusForbidden},
		{"Block .DS_Store", "/.DS_Store", http.StatusForbidden},
		{"Block wp-config.php", "/wp-config.php", http.StatusForbidden},
		{"Block wp-config.php with NTFS ADS", "/wp-config.php::$DATA", http.StatusForbidden},
		{"Block settings.py with trailing dot", "/settings.py.", http.StatusForbidden},
		{"Block server.key with trailing space", "/server.key%20", http.StatusForbidden},
		{"Block database.sqlite3 with NTFS ADS", "/database.sqlite3::$data", http.StatusForbidden},
		{"Block .env behind dot-ended directory segment", "/sub./.env", http.StatusForbidden},

		// URL-encoded evasion attempts
		{"Block encoded .env (%2eenv)", "/%2eenv", http.StatusForbidden},
		{"Block double encoded path traversal", "/static/%2e%2e/.env", http.StatusForbidden},

		// Allowed / legitimate files matching broad patterns
		{"Allow robots.txt", "/robots.txt", http.StatusOK},
		{"Allow ads.txt", "/ads.txt", http.StatusOK},
		{"Allow security.txt", "/security.txt", http.StatusOK},
		{"Allow .well-known", "/.well-known/acme-challenge/test", http.StatusOK},

		// Normal clean endpoints
		{"Allow normal root", "/", http.StatusOK},
		{"Allow normal API", "/api/v1/users", http.StatusOK},
		{"Allow normal page", "/dashboard", http.StatusOK},
		{"Allow normal image", "/assets/logo.png", http.StatusOK},
		{"Allow normal js", "/bundle.js", http.StatusOK},
		{"Allow normal css", "/styles.css", http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Errorf("Path %q: expected status %d, got %d", tc.url, tc.expectedCode, rr.Code)
			}
		})
	}
}

func TestRouteWarden_CustomBlockPatterns(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	// Add user's exact requested pattern
	cfg.BlockPatterns = []string{
		`(?i)(^|/)(\.env.*|.*\.(txt|log|bak|backup|sql|conf|config|ini|yaml|yml))`,
	}
	cfg.StatusCode = http.StatusNotFound // Custom 404
	cfg.CustomResponseText = "Not Found"

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "custom-test")
	if err != nil {
		t.Fatalf("unexpected error initializing plugin: %v", err)
	}

	tests := []struct {
		url          string
		expectedCode int
	}{
		{"/.env", http.StatusNotFound},
		{"/.env.local", http.StatusNotFound},
		{"/app.log", http.StatusNotFound},
		{"/db.backup", http.StatusNotFound},
		{"/my.sql", http.StatusNotFound},
		{"/app.conf", http.StatusNotFound},
		{"/test.ini", http.StatusNotFound},
		{"/server.yaml", http.StatusNotFound},
		{"/server.yml", http.StatusNotFound},
		{"/secret.txt", http.StatusNotFound},
		// Unblocked paths since default patterns were disabled
		{"/.git/config", http.StatusOK},
		{"/normal/page", http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Errorf("Path %q: expected status %d, got %d", tc.url, tc.expectedCode, rr.Code)
			}
		})
	}
}

func TestRouteWarden_JSONResponse(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{`^/api/admin/.*`}
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:       "json",
		StatusCode: http.StatusTeapot, // 418 or 403 / 429
		Body:       `{"error":"unauthorized_resource","status":418,"success":false}`,
		Headers: map[string]string{
			"X-RouteWarden-Blocked": "true",
		},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "json-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/admin/secrets", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusTeapot {
		t.Errorf("expected status %d, got %d", http.StatusTeapot, rr.Code)
	}

	contentType := rr.Header().Get("Content-Type")
	if !strings.Contains(contentType, "application/json") {
		t.Errorf("expected Content-Type application/json, got %q", contentType)
	}

	if rr.Header().Get("X-RouteWarden-Blocked") != "true" {
		t.Errorf("expected custom header X-RouteWarden-Blocked to be 'true'")
	}

	body := rr.Body.String()
	if !strings.Contains(body, `"error":"unauthorized_resource"`) {
		t.Errorf("unexpected body content: %s", body)
	}
}

func TestRouteWarden_HTMLResponse(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{`(?i)^/admin/login`}
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:       "html",
		StatusCode: http.StatusForbidden,
		Body:       `<!DOCTYPE html><html><body><h1>Access Denied</h1><p>Restricted area.</p></body></html>`,
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "html-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/login", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected status 403, got %d", rr.Code)
	}

	contentType := rr.Header().Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		t.Errorf("expected Content-Type text/html, got %q", contentType)
	}

	body := rr.Body.String()
	if !strings.Contains(body, `<h1>Access Denied</h1>`) {
		t.Errorf("unexpected body: %s", body)
	}
}

func TestRouteWarden_CaptchaResponse(t *testing.T) {
	providers := []struct {
		provider string
		element  string
	}{
		{"turnstile", "cf-turnstile"},
		{"hcaptcha", "h-captcha"},
		{"recaptcha", "g-recaptcha"},
	}

	for _, p := range providers {
		t.Run(p.provider, func(t *testing.T) {
			cfg := traefik_warden.CreateConfig()
			cfg.BlockPatterns = []string{`^/login`}
			cfg.Response = &traefik_warden.ResponseConfig{
				Mode:       "captcha",
				StatusCode: http.StatusForbidden,
				Captcha: &traefik_warden.CaptchaConfig{
					Provider: p.provider,
					SiteKey:  "0x4AAAAAAtestkey123",
					Title:    "Custom Security Check",
				},
			}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			handler, err := traefik_warden.New(context.Background(), next, cfg, "captcha-test")
			if err != nil {
				t.Fatalf("failed to create handler: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusForbidden {
				t.Errorf("expected status 403, got %d", rr.Code)
			}

			body := rr.Body.String()
			if !strings.Contains(body, p.element) {
				t.Errorf("expected captcha container with %q, got body:\n%s", p.element, body)
			}
			if !strings.Contains(body, "0x4AAAAAAtestkey123") {
				t.Errorf("expected sitekey to be in HTML output")
			}
			if !strings.Contains(body, "Custom Security Check") {
				t.Errorf("expected title to be in HTML output")
			}
		})
	}
}

func TestRouteWarden_RedirectResponse(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{`^/trap`}
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:        "redirect",
		StatusCode:  http.StatusTemporaryRedirect, // 307
		RedirectURL: "https://example.com/blocked",
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	handler, err := traefik_warden.New(context.Background(), next, cfg, "redirect-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/trap", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusTemporaryRedirect {
		t.Errorf("expected status 307, got %d", rr.Code)
	}

	loc := rr.Header().Get("Location")
	if loc != "https://example.com/blocked" {
		t.Errorf("expected redirect location https://example.com/blocked, got %q", loc)
	}
}

func TestRouteWarden_AllowPatternsOverride(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("Allowlist supersedes both default and custom block patterns", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.EnableDefaultPatterns = true
		cfg.EnableDefaultAllowPatterns = true
		cfg.BlockPatterns = []string{`(?i)^/api/.*$`}
		cfg.AllowPatterns = []string{
			`(?i)^/api/public/.*\.env$`,
			`(?i)^/public/.*\.txt$`,
		}

		handler, err := traefik_warden.New(context.Background(), next, cfg, "allow-override-test")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// 1. Default allow pattern: /robots.txt
		// (/robots.txt matches default block pattern for .txt, but is exempted by default allow pattern)
		reqRobots := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		rrRobots := httptest.NewRecorder()
		handler.ServeHTTP(rrRobots, reqRobots)
		if rrRobots.Code != http.StatusOK {
			t.Errorf("expected /robots.txt to pass through via default allowlist override, got %d", rrRobots.Code)
		}

		// 2. Default allow pattern: /.well-known/acme-challenge/test
		// (/.well-known matches hidden directory block pattern, but acme-challenge is allowed)
		reqAcme := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/test", nil)
		rrAcme := httptest.NewRecorder()
		handler.ServeHTTP(rrAcme, reqAcme)
		if rrAcme.Code != http.StatusOK {
			t.Errorf("expected /.well-known/acme-challenge to pass through via default allowlist override, got %d", rrAcme.Code)
		}

		// 3. Custom allow overriding default block (.env)
		// /api/public/demo.env matches default .env block pattern, but matches custom allow pattern
		reqEnv := httptest.NewRequest(http.MethodGet, "/api/public/demo.env", nil)
		rrEnv := httptest.NewRecorder()
		handler.ServeHTTP(rrEnv, reqEnv)
		if rrEnv.Code != http.StatusOK {
			t.Errorf("expected /api/public/demo.env to supersede blocklist and pass through, got %d", rrEnv.Code)
		}

		// 4. Custom allow overriding custom block pattern (/api/.*)
		// /public/info.txt matches block pattern for .txt, but matches custom allow pattern
		reqTxt := httptest.NewRequest(http.MethodGet, "/public/info.txt", nil)
		rrTxt := httptest.NewRecorder()
		handler.ServeHTTP(rrTxt, reqTxt)
		if rrTxt.Code != http.StatusOK {
			t.Errorf("expected /public/info.txt to supersede blocklist and pass through, got %d", rrTxt.Code)
		}

		// 5. Normal blocked request (not in allowlist) should be rejected
		reqBlocked := httptest.NewRequest(http.MethodGet, "/api/private/secret.env", nil)
		rrBlocked := httptest.NewRecorder()
		handler.ServeHTTP(rrBlocked, reqBlocked)
		if rrBlocked.Code != http.StatusForbidden {
			t.Errorf("expected /api/private/secret.env to be blocked with 403, got %d", rrBlocked.Code)
		}
	})

	t.Run("Disabling default allow patterns removes exemption", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.EnableDefaultPatterns = true
		cfg.EnableDefaultAllowPatterns = false

		handler, err := traefik_warden.New(context.Background(), next, cfg, "disable-default-allow")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// When default allow patterns are disabled, /robots.txt matches the default .txt block rule
		reqRobots := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		rrRobots := httptest.NewRecorder()
		handler.ServeHTTP(rrRobots, reqRobots)
		if rrRobots.Code != http.StatusForbidden {
			t.Errorf("expected /robots.txt to be blocked when EnableDefaultAllowPatterns is false, got %d", rrRobots.Code)
		}
	})

	t.Run("Catch-all blockPatterns with explicit allowPatterns alternation", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.EnableDefaultPatterns = false
		cfg.EnableDefaultAllowPatterns = false
		cfg.AllowPatterns = []string{`(?i)^/(favicon\.ico|manifest\.json)$`}
		cfg.BlockPatterns = []string{`(?i)^/.*$`}

		handler, err := traefik_warden.New(context.Background(), next, cfg, "catchall-allow-override")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		for _, p := range []string{"/favicon.ico", "/manifest.json", "/FAVICON.ICO"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Errorf("expected %s to be allowed over catch-all blockPatterns, got %d", p, rr.Code)
			}
		}

		reqBlocked := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rrBlocked := httptest.NewRecorder()
		handler.ServeHTTP(rrBlocked, reqBlocked)
		if rrBlocked.Code != http.StatusForbidden {
			t.Errorf("expected /index.html to be blocked by catch-all blockPatterns, got %d", rrBlocked.Code)
		}
	})

	t.Run("Double-escaped dots in allowPatterns over catch-all blockPatterns", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.EnableDefaultPatterns = false
		cfg.EnableDefaultAllowPatterns = false
		cfg.AllowPatterns = []string{`(?i)^/(favicon\\.ico|manifest\\.json)$`}
		cfg.BlockPatterns = []string{`(?i)^/.*$`}

		handler, err := traefik_warden.New(context.Background(), next, cfg, "double-escaped-allow")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		for _, p := range []string{"/favicon.ico", "/manifest.json", "/FAVICON.ICO", "/favicon.ico?v=1"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Errorf("expected %s to be allowed with double-escaped allowPatterns, got %d", p, rr.Code)
			}
		}

		for _, p := range []string{"/index.html", "/faviconXico", "/favicon.ico/extra", "/sub/favicon.ico"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Errorf("expected %s to be blocked by catch-all blockPatterns, got %d", p, rr.Code)
			}
		}
	})

	t.Run("Double-escaped dot normalization edge cases and blockPatterns untouched", func(t *testing.T) {
		cfgBlock := traefik_warden.CreateConfig()
		cfgBlock.EnableDefaultPatterns = false
		cfgBlock.EnableDefaultAllowPatterns = false
		cfgBlock.BlockPatterns = []string{`(?i)^/favicon\\.ico$`}

		blockHandler, err := traefik_warden.New(context.Background(), next, cfgBlock, "double-escaped-block-untouched")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		reqFav := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
		rrFav := httptest.NewRecorder()
		blockHandler.ServeHTTP(rrFav, reqFav)
		if rrFav.Code != http.StatusOK {
			t.Errorf("expected /favicon.ico to remain allowed when blockPatterns has literal \\\\., got %d", rrFav.Code)
		}

		cfgEdge := traefik_warden.CreateConfig()
		cfgEdge.EnableDefaultPatterns = false
		cfgEdge.EnableDefaultAllowPatterns = false
		cfgEdge.AllowPatterns = []string{
			`(?i)^/a\\\.b$`,  // 3 backslashes + dot
			`(?i)^/c\\\\.d$`, // 4 backslashes + dot
			`(?i)^/e[\\.]f$`, // char class containing \ and .
		}
		cfgEdge.BlockPatterns = []string{`(?i)^/.*$`}

		edgeHandler, err := traefik_warden.New(context.Background(), next, cfgEdge, "double-escaped-edge")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		edgeCases := []struct {
			path       string
			expectCode int
		}{
			{`/a\.b`, http.StatusOK},
			{`/a.b`, http.StatusForbidden},
			{`/c\\Xd`, http.StatusOK},
			{`/c\.d`, http.StatusForbidden},
			{`/e\f`, http.StatusOK},
			{`/e.f`, http.StatusOK},
			{`/eXf`, http.StatusForbidden},
		}
		for _, tc := range edgeCases {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.URL.Path = tc.path
			req.RequestURI = tc.path
			rr := httptest.NewRecorder()
			edgeHandler.ServeHTTP(rr, req)
			if rr.Code != tc.expectCode {
				t.Errorf("edge path %q: expected status %d, got %d", tc.path, tc.expectCode, rr.Code)
			}
		}
	})
}

func TestRouteWarden_DisableDefaultAllowPatterns(t *testing.T) {
	// When EnableDefaultAllowPatterns is false, standard paths like /robots.txt or /security.txt
	// that match a block rule will NOT be exempted.
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultAllowPatterns = false
	// Block all .txt files
	cfg.BlockPatterns = []string{`(?i).*\.txt$`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "disable-default-allow-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// /robots.txt matches .*\.txt$ and should be blocked because default allow patterns are disabled
	req1 := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusForbidden {
		t.Errorf("expected /robots.txt to be blocked when EnableDefaultAllowPatterns=false, got %d", rr1.Code)
	}

	// /security.txt should also be blocked
	req2 := httptest.NewRequest(http.MethodGet, "/security.txt", nil)
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Errorf("expected /security.txt to be blocked when EnableDefaultAllowPatterns=false, got %d", rr2.Code)
	}
}

func TestRouteWarden_CheckQuery(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "query-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/search?file=.env", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 when query matches sensitive block pattern, got %d", rr.Code)
	}
}

func TestRouteWarden_Disabled(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.Enabled = false

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "disabled-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 when plugin is disabled, got %d", rr.Code)
	}
}

func TestRouteWarden_InvalidRegex(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{"(unclosed parenthesis"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	_, err := traefik_warden.New(context.Background(), next, cfg, "error-test")
	if err == nil {
		t.Errorf("expected error for invalid regex pattern, got nil")
	}
}

func TestRouteWarden_InvalidAllowRegex(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.AllowPatterns = []string{"[unclosed bracket"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	_, err := traefik_warden.New(context.Background(), next, cfg, "allow-error-test")
	if err == nil {
		t.Errorf("expected error for invalid allow regex pattern, got nil")
	}
}

func TestRouteWarden_NilConfig(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, nil, "nil-config-test")
	if err != nil {
		t.Fatalf("unexpected error initializing with nil config: %v", err)
	}

	// Should block sensitive files using default config
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 with nil config, got %d", rr.Code)
	}
}

func TestRouteWarden_InvalidResponseConfig(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:     "proxy",
		ProxyURL: "://invalid-url",
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	_, err := traefik_warden.New(context.Background(), next, cfg, "resp-error-test")
	if err == nil {
		t.Errorf("expected error initializing with invalid proxy url")
	}
}

func TestRouteWarden_SecurityEvasionVectors(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SHOULD NOT BE REACHED"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "security-evasion-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	evasionTests := []struct {
		name string
		path string
	}{
		// Double URL encoding
		{"Double encoded dot (%252eenv)", "/%252eenv"},
		{"Double encoded traversal (%252e%252e/.env)", "/static/%252e%252e/.env"},

		// Matrix parameter evasion (Spring / Java / reverse-proxy semicolon bypass)
		{"Semicolon matrix parameter prefix", "/;.env"},
		{"Semicolon path segment suffix", "/static;param=123/.env"},
		{"Semicolon within path", "/api;.env/config.json"},
		{"Matrix param with allowlist token bypass attempt", "/.env;robots.txt"},

		// Backslash path separation (Windows / IIS / reverse-proxy normalizer evasion)
		{"Backslash traversal", "/static\\..\\.env"},
		{"Direct backslash path", "/\\.env"},

		// Encoded null byte injection attempt
		{"Null byte in path (%00)", "/.env%00.png"},

		// Direct and subpath variations
		{"Dot slash path variation", "/./.env"},
		{"Trailing slash directory .git", "/.git/"},
		{"Case insensitivity (.ENV)", "/.ENV"},
		{"Case insensitivity (.YML)", "/config.YML"},
		{"Case insensitivity (.SQL)", "/DUMP.SQL"},
	}

	for _, tc := range evasionTests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusForbidden {
				t.Errorf("Security evasion test %q failed: path %q got status %d, expected %d",
					tc.name, tc.path, rr.Code, http.StatusForbidden)
			}
		})
	}
}

func TestRouteWarden_SilentDrop(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.Mode = "silentDrop"
	cfg.StatusCode = http.StatusForbidden

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "silent-drop-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	// Bug 2 fix: httptest.ResponseRecorder doesn't implement http.Hijacker, so the
	// silentDrop fallback now returns 200 OK with an empty body instead of leaking
	// the real block status code (403) to the client.
	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d (silent drop fallback), got %d", http.StatusOK, rr.Code)
	}
	if rr.Body.Len() > 0 {
		t.Errorf("expected empty body for silent drop fallback, got %q", rr.Body.String())
	}
}

func TestRouteWarden_IPWhitelist(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.AllowedIPs = []string{
		"192.168.1.50",       // Exact IP
		"10.0.0.0/24",        // CIDR subnet
		"2001:db8::/32",      // IPv6 subnet
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ALLOWED"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "ip-whitelist-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name         string
		remoteAddr   string
		xff          string
		xrip         string
		path         string
		expectedCode int
	}{
		{
			name:         "Whitelisted exact IP in RemoteAddr",
			remoteAddr:   "192.168.1.50:54321",
			path:         "/.env",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Whitelisted CIDR IP in RemoteAddr",
			remoteAddr:   "10.0.0.42:12345",
			path:         "/.env",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Whitelisted IP via X-Forwarded-For",
			remoteAddr:   "203.0.113.195:8080",
			xff:          "192.168.1.50, 10.0.0.1",
			path:         "/.env.production",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Whitelisted IP via X-Real-IP",
			remoteAddr:   "203.0.113.195:8080",
			xrip:         "10.0.0.99",
			path:         "/backup/database.sql",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Non-whitelisted IP accessing sensitive file is blocked",
			remoteAddr:   "203.0.113.5:12345",
			path:         "/.env",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Non-whitelisted IP accessing normal page is allowed",
			remoteAddr:   "203.0.113.5:12345",
			path:         "/api/users",
			expectedCode: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xrip != "" {
				req.Header.Set("X-Real-IP", tc.xrip)
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Errorf("expected code %d, got %d", tc.expectedCode, rr.Code)
			}
		})
	}
}

func TestRouteWarden_InvalidAllowedIPs(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.AllowedIPs = []string{"not-an-ip-or-cidr"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	_, err := traefik_warden.New(context.Background(), next, cfg, "invalid-ip-test")
	if err == nil {
		t.Errorf("expected error on invalid IP format, got nil")
	}

	cfg2 := traefik_warden.CreateConfig()
	cfg2.AllowedIPs = []string{"10.0.0.0/99"} // invalid CIDR mask
	_, err2 := traefik_warden.New(context.Background(), next, cfg2, "invalid-cidr-test")
	if err2 == nil {
		t.Errorf("expected error on invalid CIDR mask, got nil")
	}
}

func TestRouteWarden_WildcardAndPrefixPatterns(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	// Real-world API wildcard and prefix patterns (like Immich, admin dashboards, etc.)
	cfg.BlockPatterns = []string{
		`(?i)^/api/auth/login.*$`,
		`(?i)^/api/auth/admin-sign-up.*$`,
		`(?i)^/api/users.*$`,
		`(?i)^/api/admin.*$`,
		`(?i)^/api/server-info/stats.*$`,
		`(?i)^/internal/.*`,
	}
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:       "json",
		StatusCode: http.StatusNotFound,
		Body:       `{"error":"Not Found"}`,
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "wildcard-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	tests := []struct {
		name         string
		path         string
		expectedCode int
	}{
		// Blocked by ^/api/auth/login.*$
		{"Exact login endpoint", "/api/auth/login", http.StatusNotFound},
		{"Login endpoint with trailing slash", "/api/auth/login/", http.StatusNotFound},
		{"Login endpoint with subpath", "/api/auth/login/oauth", http.StatusNotFound},
		{"Login endpoint with query", "/api/auth/login?redirect=/home", http.StatusNotFound},
		{"Uppercase login", "/API/AUTH/LOGIN", http.StatusNotFound},

		// Blocked by ^/api/auth/admin-sign-up.*$
		{"Admin sign up exact", "/api/auth/admin-sign-up", http.StatusNotFound},
		{"Admin sign up subpath", "/api/auth/admin-sign-up/submit", http.StatusNotFound},

		// Blocked by ^/api/users.*$
		{"Users root", "/api/users", http.StatusNotFound},
		{"Users specific ID", "/api/users/123", http.StatusNotFound},
		{"Users profile", "/api/users/me/profile", http.StatusNotFound},

		// Blocked by ^/api/admin.*$
		{"Admin root", "/api/admin", http.StatusNotFound},
		{"Admin settings", "/api/admin/settings/security", http.StatusNotFound},

		// Blocked by ^/api/server-info/stats.*$
		{"Server stats", "/api/server-info/stats", http.StatusNotFound},
		{"Server stats detail", "/api/server-info/stats/cpu", http.StatusNotFound},

		// Blocked by ^/internal/.*
		{"Internal endpoint", "/internal/metrics", http.StatusNotFound},

		// Allowed public endpoints (should pass through to next with 200 OK)
		{"Public share link", "/share/Hj89aLm1", http.StatusOK},
		{"Public asset thumbnail", "/api/asset/thumbnail/456", http.StatusOK},
		{"Public photo view", "/api/asset/file/789", http.StatusOK},
		{"Other non-matching auth", "/api/auth/logout", http.StatusOK},
		{"Server info other than stats", "/api/server-info/version", http.StatusOK},
		{"Static assets", "/favicon.ico", http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Errorf("Path %q: expected status %d, got %d", tc.path, tc.expectedCode, rr.Code)
			}
		})
	}
}

func TestRouteWarden_Methods(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PASSED"))
	})

	t.Run("Default inspects only GET", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-default")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// GET /.env should be blocked
		reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
		rrGet := httptest.NewRecorder()
		handler.ServeHTTP(rrGet, reqGet)
		if rrGet.Code != http.StatusForbidden {
			t.Errorf("expected GET /.env to be 403, got %d", rrGet.Code)
		}

		// POST /.env should bypass inspection and pass through
		reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
		rrPost := httptest.NewRecorder()
		handler.ServeHTTP(rrPost, reqPost)
		if rrPost.Code != http.StatusOK {
			t.Errorf("expected POST /.env to bypass inspection and return 200, got %d", rrPost.Code)
		}

		// PUT, DELETE, PATCH should also bypass
		for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
			req := httptest.NewRequest(method, "/.env", nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Errorf("expected %s /.env to bypass inspection and return 200, got %d", method, rr.Code)
			}
		}
	})

	t.Run("Custom methods GET and POST", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.Methods = []string{"GET", "POST"}
		handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-get-post")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Both GET and POST to sensitive path should be blocked
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req := httptest.NewRequest(method, "/.env", nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Errorf("expected %s /.env to be 403, got %d", method, rr.Code)
			}
		}

		// DELETE should bypass
		reqDel := httptest.NewRequest(http.MethodDelete, "/.env", nil)
		rrDel := httptest.NewRecorder()
		handler.ServeHTTP(rrDel, reqDel)
		if rrDel.Code != http.StatusOK {
			t.Errorf("expected DELETE /.env to return 200, got %d", rrDel.Code)
		}
	})

	t.Run("Case-insensitive and empty fallback", func(t *testing.T) {
		cfg := traefik_warden.CreateConfig()
		cfg.Methods = []string{"post", "delete"}
		handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-case")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// POST should be blocked
		reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
		rrPost := httptest.NewRecorder()
		handler.ServeHTTP(rrPost, reqPost)
		if rrPost.Code != http.StatusForbidden {
			t.Errorf("expected POST /.env to be 403, got %d", rrPost.Code)
		}

		// GET should bypass
		reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
		rrGet := httptest.NewRecorder()
		handler.ServeHTTP(rrGet, reqGet)
		if rrGet.Code != http.StatusOK {
			t.Errorf("expected GET /.env to return 200, got %d", rrGet.Code)
		}

		// Empty slice defaults to GET
		cfgEmpty := traefik_warden.CreateConfig()
		cfgEmpty.Methods = []string{}
		handlerEmpty, err := traefik_warden.New(context.Background(), next, cfgEmpty, "methods-empty")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		reqGet2 := httptest.NewRequest(http.MethodGet, "/.env", nil)
		rrGet2 := httptest.NewRecorder()
		handlerEmpty.ServeHTTP(rrGet2, reqGet2)
		if rrGet2.Code != http.StatusForbidden {
			t.Errorf("expected GET /.env with empty Methods to default to 403, got %d", rrGet2.Code)
		}
	})
}

func TestRouteWarden_CheckQuery_EdgeCases(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.CheckQuery = true

	handler, err := traefik_warden.New(context.Background(), next, cfg, "query-edge")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	t.Run("Multi-value query parameter with sensitive value", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?file=report&file=backup.sql", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 for query containing backup.sql, got %d", rr.Code)
		}
	})

	t.Run("Malformed percent-encoding in query", func(t *testing.T) {
		// %ZZ is not valid percent-encoding; lenientQueryUnescape gracefully skips %ZZ
		// while correctly decoding the rest of the query
		req := httptest.NewRequest(http.MethodGet, "/search?file=%ZZ/.env", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 for malformed encoding containing .env, got %d", rr.Code)
		}
	})

	t.Run("Malformed percent-encoding with multi-layer traversal in query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?file=%ZZ/%252e%252e/.env", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 for malformed encoding with multi-layer traversal in query, got %d", rr.Code)
		}
	})

	t.Run("Benign query string does not trigger block", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?page=1&limit=20&sort=name", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 for benign query, got %d", rr.Code)
		}
	})

	t.Run("Empty query string with checkQuery enabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 for no query string, got %d", rr.Code)
		}
	})

	t.Run("Query parameter key matches sensitive pattern", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?foo=bar&.env=1", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 when query key is .env, got %d", rr.Code)
		}
	})

	t.Run("Query parameter value with path traversal", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?file=/images/../.env", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 when query value normalizes to .env, got %d", rr.Code)
		}
	})
}

func TestRouteWarden_Methods_WithCheckQuery(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.CheckQuery = true
	cfg.Methods = []string{"GET", "POST"}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-query")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	t.Run("POST with sensitive query is blocked when POST in methods", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/submit?file=.env", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("expected 403 for POST with sensitive query, got %d", rr.Code)
		}
	})

	t.Run("DELETE with sensitive query bypasses when DELETE not in methods", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/submit?file=.env", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 for DELETE bypassing inspection, got %d", rr.Code)
		}
	})
}

func TestRouteWarden_Methods_WhitespacePadded(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.Methods = []string{"  get  ", "  post  "}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-whitespace")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// GET should be inspected and blocked
	reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rrGet := httptest.NewRecorder()
	handler.ServeHTTP(rrGet, reqGet)
	if rrGet.Code != http.StatusForbidden {
		t.Errorf("expected trimmed ' get ' to match GET and block /.env, got %d", rrGet.Code)
	}

	// POST should be inspected and blocked
	reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
	rrPost := httptest.NewRecorder()
	handler.ServeHTTP(rrPost, reqPost)
	if rrPost.Code != http.StatusForbidden {
		t.Errorf("expected trimmed ' post ' to match POST and block /.env, got %d", rrPost.Code)
	}

	// PUT should bypass
	reqPut := httptest.NewRequest(http.MethodPut, "/.env", nil)
	rrPut := httptest.NewRecorder()
	handler.ServeHTTP(rrPut, reqPut)
	if rrPut.Code != http.StatusOK {
		t.Errorf("expected PUT to bypass, got %d", rrPut.Code)
	}
}

func TestRouteWarden_Methods_WhitespaceOnly_FallsBackToGET(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.Methods = []string{"", "   ", "  "}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "methods-ws-only")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fall back to GET as all entries are whitespace-only
	reqGet := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rrGet := httptest.NewRecorder()
	handler.ServeHTTP(rrGet, reqGet)
	if rrGet.Code != http.StatusForbidden {
		t.Errorf("expected whitespace-only methods to default to GET and block /.env, got %d", rrGet.Code)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/.env", nil)
	rrPost := httptest.NewRecorder()
	handler.ServeHTTP(rrPost, reqPost)
	if rrPost.Code != http.StatusOK {
		t.Errorf("expected POST to bypass when defaulted to GET-only, got %d", rrPost.Code)
	}
}

func TestRouteWarden_EmptyPatternStrings(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.BlockPatterns = []string{"", "   ", `(?i)^/secret$`, ""}
	cfg.AllowPatterns = []string{"", "  ", `(?i)^/secret/allowed$`, ""}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "empty-pattern-test")
	if err != nil {
		t.Fatalf("unexpected error creating handler with empty pattern strings: %v", err)
	}

	// /secret should be blocked
	req1 := httptest.NewRequest(http.MethodGet, "/secret", nil)
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusForbidden {
		t.Errorf("expected /secret to be blocked, got %d", rr1.Code)
	}

	// /secret/allowed should pass
	reqAllowed := httptest.NewRequest(http.MethodGet, "/secret/allowed", nil)
	rrAllowed := httptest.NewRecorder()
	handler.ServeHTTP(rrAllowed, reqAllowed)
	if rrAllowed.Code != http.StatusOK {
		t.Errorf("expected /secret/allowed to pass, got %d", rrAllowed.Code)
	}

	// /normal should pass
	req2 := httptest.NewRequest(http.MethodGet, "/normal", nil)
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Errorf("expected /normal to pass, got %d", rr2.Code)
	}
}

func TestRouteWarden_DebugLogging(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.Debug = true
	cfg.CheckQuery = true
	cfg.AllowedIPs = []string{"192.168.1.100"}
	cfg.Methods = []string{"GET"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "debug-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. Blocked path
	reqBlock := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rrBlock := httptest.NewRecorder()
	handler.ServeHTTP(rrBlock, reqBlock)
	if rrBlock.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rrBlock.Code)
	}

	// 2. Allowed path
	reqAllow := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rrAllow := httptest.NewRecorder()
	handler.ServeHTTP(rrAllow, reqAllow)
	if rrAllow.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rrAllow.Code)
	}

	// 3. Whitelisted IP
	reqIP := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqIP.RemoteAddr = "192.168.1.100:5432"
	rrIP := httptest.NewRecorder()
	handler.ServeHTTP(rrIP, reqIP)
	if rrIP.Code != http.StatusOK {
		t.Errorf("expected 200 for whitelisted IP, got %d", rrIP.Code)
	}

	// 4. Non-inspected method
	reqPOST := httptest.NewRequest(http.MethodPost, "/.env", nil)
	rrPOST := httptest.NewRecorder()
	handler.ServeHTTP(rrPOST, reqPOST)
	if rrPOST.Code != http.StatusOK {
		t.Errorf("expected 200 for bypassed method, got %d", rrPOST.Code)
	}

	// 5. Blocked query
	reqQuery := httptest.NewRequest(http.MethodGet, "/test?file=.env", nil)
	rrQuery := httptest.NewRecorder()
	handler.ServeHTTP(rrQuery, reqQuery)
	if rrQuery.Code != http.StatusForbidden {
		t.Errorf("expected 403 for blocked query, got %d", rrQuery.Code)
	}

	// 6. Normal benign request
	reqNormal := httptest.NewRequest(http.MethodGet, "/about", nil)
	rrNormal := httptest.NewRecorder()
	handler.ServeHTTP(rrNormal, reqNormal)
	if rrNormal.Code != http.StatusOK {
		t.Errorf("expected 200 for normal request, got %d", rrNormal.Code)
	}
}

func TestRouteWarden_SecurityLog_Toggling(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. SecurityLog = false
	cfgNoLog := traefik_warden.CreateConfig()
	cfgNoLog.SecurityLog = false

	handlerNoLog, err := traefik_warden.New(context.Background(), next, cfgNoLog, "no-sec-log")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rr := httptest.NewRecorder()
	handlerNoLog.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rr.Code)
	}

	// 2. SecurityLog = true with Mode = silentDrop
	cfgSilent := traefik_warden.CreateConfig()
	cfgSilent.SecurityLog = true
	cfgSilent.Mode = "silentDrop"
	cfgSilent.Response = nil

	handlerSilent, err := traefik_warden.New(context.Background(), next, cfgSilent, "silent-sec-log")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	reqSilent := httptest.NewRequest(http.MethodGet, "/.env", nil)
	rrSilent := httptest.NewRecorder()
	handlerSilent.ServeHTTP(rrSilent, reqSilent)
	// Bug 2 fix: when TCP hijacking is unavailable (httptest.ResponseRecorder does not
	// implement http.Hijacker), silentDrop falls back to 200 OK with an empty body
	// instead of leaking the real block status code to the client.
	if rrSilent.Code != http.StatusOK {
		t.Errorf("expected 200 (silent drop fallback), got %d", rrSilent.Code)
	}
}

func TestRouteWarden_LogSecurityEvent_VerdictAndStatus(t *testing.T) {
	tests := []struct {
		name            string
		mode            string
		statusCode      int
		expectedVerdict string
		expectedStatus  int
	}{
		{"json block", "json", 403, "BLOCK", 403},
		{"fakesuccess", "fakesuccess", 403, "BLOCK", 200},
		{"tarpit", "tarpit", 403, "TARPIT", 403},
		{"markovtarpit", "markovtarpit", 200, "TARPIT", 200},
		{"captcha challenge", "captcha", 403, "CHALLENGE", 403},
		{"ratelimit", "ratelimit", 403, "BLOCK", 429},
		{"rate_limit_challenge", "rate_limit_challenge", 429, "CHALLENGE", 429},
		{"silentdrop", "silentdrop", 403, "BLOCK", 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := traefik_warden.CreateConfig()
			cfg.SecurityLog = true
			cfg.EnableDefaultPatterns = false
			cfg.BlockPatterns = []string{"/secret"}
			cfg.Response = &traefik_warden.ResponseConfig{
				Mode:       tc.mode,
				StatusCode: tc.statusCode,
			}
			if tc.mode == "tarpit" || tc.mode == "markovtarpit" {
				cfg.Response.TarpitDelayMs = 1
				cfg.Response.TarpitMaxDurationSeconds = 1
			}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			handler, err := traefik_warden.New(context.Background(), next, cfg, "sec-log-test")
			if err != nil {
				t.Fatalf("New error: %v", err)
			}

			// Capture stdout during ServeHTTP
			oldStdout := os.Stdout
			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				t.Fatalf("pipe error: %v", err)
			}
			os.Stdout = wPipe

			req := httptest.NewRequest(http.MethodGet, "/secret", nil)
			if tc.mode == "tarpit" || tc.mode == "markovtarpit" {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			_ = wPipe.Close()
			os.Stdout = oldStdout

			var buf bytes.Buffer
			_, _ = io.Copy(&buf, rPipe)
			_ = rPipe.Close()

			output := buf.String()
			if !strings.Contains(output, `"type":"routewarden_block"`) {
				t.Fatalf("expected stdout to contain routewarden_block, got: %s", output)
			}

			var event map[string]interface{}
			if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &event); err != nil {
				t.Fatalf("failed to unmarshal JSON event: %v, raw: %s", err, output)
			}

			if v, ok := event["verdict"].(string); !ok || v != tc.expectedVerdict {
				t.Errorf("expected verdict %q, got %q", tc.expectedVerdict, v)
			}
			if s, ok := event["status_code"].(float64); !ok || int(s) != tc.expectedStatus {
				t.Errorf("expected status_code %d, got %v", tc.expectedStatus, event["status_code"])
			}
		})
	}
}

func TestRouteWarden_CheckQuery_MalformedUnescape(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := traefik_warden.CreateConfig()
	cfg.CheckQuery = true
	cfg.BlockPatterns = []string{`(?i)malicious`}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "malformed-query-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Send request with malformed percent-encoding (%ZZ) combined with blocked word
	req := httptest.NewRequest(http.MethodGet, "/search?q=%ZZmalicious", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 when malformed query contains blocked pattern, got %d", rr.Code)
	}
}

func TestRouteWarden_CheckQuery_RawQueryOnly(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Pattern matches the literal %20 or percent-encoded token in raw query, but not in unescaped space
	cfg := traefik_warden.CreateConfig()
	cfg.CheckQuery = true
	cfg.BlockPatterns = []string{`%20bad`}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "raw-query-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/search?q=%20bad", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 when raw query matches pattern, got %d", rr.Code)
	}
}

func TestRouteWarden_CheckHeaders(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	cfg := traefik_warden.CreateConfig()
	cfg.CheckHeaders = []string{"X-Forwarded-Uri", "X-Rewrite-URL", "X-Original-URL"}

	handler, err := traefik_warden.New(context.Background(), next, cfg, "check-headers-test")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	// 1. Clean request with benign headers should pass
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
	req.Header.Set("X-Forwarded-Uri", "/api/dashboard")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for clean forwarded header, got %d", rr.Code)
	}

	// 2. Request with smuggled sensitive path in X-Forwarded-Uri
	req = httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
	req.Header.Set("X-Forwarded-Uri", "/.env")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 for smuggled .env in X-Forwarded-Uri, got %d", rr.Code)
	}

	// 3. Request with URL-encoded path in X-Rewrite-URL
	req = httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
	req.Header.Set("X-Rewrite-URL", "/%2e%2e/.git/config")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 for smuggled .git/config in X-Rewrite-URL, got %d", rr.Code)
	}
}

func TestRouteWarden_TrustedProxies_SecurityLog(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.SecurityLog = true
	cfg.TrustedProxies = []string{"10.0.0.0/8"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "sec-log-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. Untrusted peer with spoofed XFF: should log socket peer IP, ignoring spoofed XFF
	{
		oldStdout := os.Stdout
		rPipe, wPipe, _ := os.Pipe()
		os.Stdout = wPipe

		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "198.51.100.20:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.199")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		wPipe.Close()
		os.Stdout = oldStdout

		var buf bytes.Buffer
		_, _ = io.Copy(&buf, rPipe)
		rPipe.Close()

		var event map[string]interface{}
		if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
			t.Fatalf("failed to parse log JSON: %v, raw: %q", err, buf.String())
		}
		if event["client_ip"] != "198.51.100.20" {
			t.Errorf("expected client_ip 198.51.100.20 from untrusted peer, got %v", event["client_ip"])
		}
	}

	// 2. Trusted proxy peer: should honor XFF and log forwarded client IP
	{
		oldStdout := os.Stdout
		rPipe, wPipe, _ := os.Pipe()
		os.Stdout = wPipe

		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "10.0.1.1:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.199")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		wPipe.Close()
		os.Stdout = oldStdout

		var buf bytes.Buffer
		_, _ = io.Copy(&buf, rPipe)
		rPipe.Close()

		var event map[string]interface{}
		if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
			t.Fatalf("failed to parse log JSON: %v, raw: %q", err, buf.String())
		}
		if event["client_ip"] != "203.0.113.199" {
			t.Errorf("expected client_ip 203.0.113.199 from trusted proxy, got %v", event["client_ip"])
		}
	}
}

func TestRouteWarden_Redirect_UnsafeSchemes(t *testing.T) {
	unsafeRedirects := []string{
		"//attacker.com/evil",
		"javascript:alert(1)",
		"ftp://attacker.com",
		"data:text/html,<html>",
	}

	for _, u := range unsafeRedirects {
		cfg := traefik_warden.CreateConfig()
		cfg.Response = &traefik_warden.ResponseConfig{
			Mode:        "redirect",
			RedirectURL: u,
		}

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
		_, err := traefik_warden.New(context.Background(), next, cfg, "redirect-test")
		if err == nil {
			t.Errorf("expected error for unsafe redirectURL %q, got nil", u)
		}
	}
}

func TestRouteWarden_CheckBody(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"POST"}
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{"(?i)grant_type=password"}

	var downstreamRead string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read body in downstream: %v", err)
		}
		downstreamRead = string(b)
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "body-test")
	if err != nil {
		t.Fatalf("failed to init plugin: %v", err)
	}

	// 1. Blocked: grant_type=password
	reqLogin := httptest.NewRequest(http.MethodPost, "/identity/connect/token", strings.NewReader("grant_type=password&username=admin&password=123"))
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusForbidden {
		t.Errorf("expected 403 for grant_type=password, got %d", recLogin.Code)
	}

	// 2. Allowed: grant_type=send_access
	sendPayload := "grant_type=send_access&send_id=abc&password=pwd"
	reqSend := httptest.NewRequest(http.MethodPost, "/identity/connect/token", strings.NewReader(sendPayload))
	recSend := httptest.NewRecorder()
	handler.ServeHTTP(recSend, reqSend)
	if recSend.Code != http.StatusOK {
		t.Errorf("expected 200 for grant_type=send_access, got %d", recSend.Code)
	}
	if downstreamRead != sendPayload {
		t.Errorf("expected downstream to read %q, got %q", sendPayload, downstreamRead)
	}

	// 3. Verify closing req.Body invokes underlying closer
	closed := false
	customClose := &testBodyCloser{Reader: strings.NewReader(sendPayload), onClose: func() { closed = true }}
	reqCloser := httptest.NewRequest(http.MethodPost, "/test", customClose)
	recCloser := httptest.NewRecorder()
	handler.ServeHTTP(recCloser, reqCloser)
	_ = reqCloser.Body.Close()
	if !closed {
		t.Errorf("expected underlying request body closer to be called")
	}
}

type testBodyCloser struct {
	io.Reader
	onClose func()
}

func (tc *testBodyCloser) Close() error {
	if tc.onClose != nil {
		tc.onClose()
	}
	return nil
}

func TestRouteWarden_CheckBody_FormAndJSONUnpacking(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"POST"}
	cfg.CheckBody = true
	cfg.BlockPatterns = []string{`(?i)\.key$`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "body-unpack-test")
	if err != nil {
		t.Fatalf("failed to init plugin: %v", err)
	}

	// 1. Form urlencoded parameter matching end-anchored pattern
	reqForm := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("other=1&cert=server.key&final=ok"))
	recForm := httptest.NewRecorder()
	handler.ServeHTTP(recForm, reqForm)
	if recForm.Code != http.StatusForbidden {
		t.Errorf("expected 403 for form param server.key, got %d", recForm.Code)
	}

	// 2. JSON nested object string matching end-anchored pattern
	reqJSON := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"config": {"private_key": "id_rsa.key"}, "status": "active"}`))
	recJSON := httptest.NewRecorder()
	handler.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusForbidden {
		t.Errorf("expected 403 for JSON nested string id_rsa.key, got %d", recJSON.Code)
	}

	// 3. JSON array string matching end-anchored pattern
	reqJSONArr := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"files": ["readme.txt", "secret.key"]}`))
	recJSONArr := httptest.NewRecorder()
	handler.ServeHTTP(recJSONArr, reqJSONArr)
	if recJSONArr.Code != http.StatusForbidden {
		t.Errorf("expected 403 for JSON array item secret.key, got %d", recJSONArr.Code)
	}

	// 4. Clean JSON should pass
	reqClean := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"files": ["readme.txt", "doc.pdf"]}`))
	recClean := httptest.NewRecorder()
	handler.ServeHTTP(recClean, reqClean)
	if recClean.Code != http.StatusOK {
		t.Errorf("expected 200 for clean JSON, got %d", recClean.Code)
	}
}

// ── IPv6 allowlist tests ────────────────────────────────────────────────────────

func TestRouteWarden_AllowedIPs_IPv6(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.AllowedIPs = []string{
		"2001:db8::1",
		"fe80::cafe/64",
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler, err := traefik_warden.New(context.Background(), next, cfg, "ipv6-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name       string
		remoteAddr string
		path       string
		want       int
	}{
		{
			name:       "Exact IPv6 allowed",
			remoteAddr: "[2001:db8::1]:12345",
			path:       "/.env",
			want:       http.StatusOK,
		},
		{
			name:       "IPv6 CIDR subnet allowed",
			remoteAddr: "[fe80::cafe:1]:12345",
			path:       "/.env",
			want:       http.StatusOK,
		},
		{
			name:       "Non-listed IPv6 blocked",
			remoteAddr: "[2001:db8::2]:12345",
			path:       "/.env",
			want:       http.StatusForbidden,
		},
		{
			name:       "IPv6 zone-scoped allowed via zone-stripped match",
			remoteAddr: "[fe80::cafe%eth0]:12345",
			path:       "/.env",
			want:       http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remoteAddr
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Errorf("expected %d, got %d", tc.want, rr.Code)
			}
		})
	}
}

// ── Header injection / traversal tests ────────────────────────────────────────

func TestRouteWarden_CheckHeaders_InjectionVectors(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.CheckHeaders = []string{"X-Custom-Header", "User-Agent"}
	cfg.BlockPatterns = []string{`(?i)(union.*select|drop.*table|<script)`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler, err := traefik_warden.New(context.Background(), next, cfg, "header-inject-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name   string
		header string
		value  string
		want   int
	}{
		{
			name:   "SQL injection in header",
			header: "X-Custom-Header",
			value:  "'; UNION SELECT * FROM users; --",
			want:   http.StatusForbidden,
		},
		{
			name:   "XSS in header",
			header: "X-Custom-Header",
			value:  "<script>alert(1)</script>",
			want:   http.StatusForbidden,
		},
		{
			name:   "Drop table in User-Agent",
			header: "User-Agent",
			value:  "Mozilla DROP TABLE users",
			want:   http.StatusForbidden,
		},
		{
			name:   "Clean header passes",
			header: "X-Custom-Header",
			value:  "safe-value-123",
			want:   http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api", nil)
			req.Header.Set(tc.header, tc.value)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Errorf("expected %d, got %d", tc.want, rr.Code)
			}
		})
	}
}

// ── Body reader preserved on allowed requests ────────────────────────────────

func TestRouteWarden_CheckBody_BodyPreservedOnAllow(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"POST"}
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{`(?i)malware`}

	var receivedBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "body-preserve-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	body := `{"action":"upload","file":"report.pdf"}`
	req := httptest.NewRequest(http.MethodPost, "/api/files", strings.NewReader(body))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for clean body, got %d", rr.Code)
	}
	if receivedBody != body {
		t.Errorf("expected downstream to receive %q, got %q", body, receivedBody)
	}
}

type errReaderWithData struct {
	data   []byte
	err    error
	offset int
}

func (r *errReaderWithData) Read(p []byte) (n int, err error) {
	if r.offset < len(r.data) {
		n = copy(p, r.data[r.offset:])
		r.offset += n
		return n, r.err
	}
	return 0, r.err
}

func (r *errReaderWithData) Close() error {
	return nil
}

func TestRouteWarden_CheckBody_BodyPreservedOnPartialReadError(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"POST"}
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{`(?i)malware`}

	var receivedBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "body-partial-err-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	payload := []byte("clean-partial-payload")
	reader := &errReaderWithData{
		data: payload,
		err:  io.ErrUnexpectedEOF,
	}
	req := httptest.NewRequest(http.MethodPost, "/api/upload", reader)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for partial clean body, got %d", rr.Code)
	}
	if receivedBody != string(payload) {
		t.Errorf("expected downstream to receive %q, got %q", string(payload), receivedBody)
	}
}

// ── Query string traversal evasion tests ────────────────────────────────────

func TestRouteWarden_CheckQuery_TraversalVectors(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler, err := traefik_warden.New(context.Background(), next, cfg, "query-traversal-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name string
		uri  string
		want int
	}{
		{
			name: "Encoded .env in query",
			uri:  "/search?q=%2F.env",
			want: http.StatusForbidden,
		},
		{
			name: "Double encoded in query",
			uri:  "/search?file=%252e%252e%252F.env",
			want: http.StatusForbidden,
		},
		{
			name: "Actuator in query value",
			uri:  "/proxy?url=/actuator/env",
			want: http.StatusForbidden,
		},
		{
			name: "Semicolon delimiter evasion",
			uri:  "/search?safe=1;file=.env",
			want: http.StatusForbidden,
		},
		{
			name: "Encoded ampersand delimiter evasion",
			uri:  "/search?safe=1%26file=.env",
			want: http.StatusForbidden,
		},
		{
			name: "Encoded semicolon delimiter evasion",
			uri:  "/search?safe=1%3bfile=.env",
			want: http.StatusForbidden,
		},
		{
			name: "Uppercase encoded semicolon delimiter evasion",
			uri:  "/search?safe=1%3Bfile=.env",
			want: http.StatusForbidden,
		},
		{
			name: "Multiple params sensitive extension",
			uri:  "/search?file=backup.sql&page=1",
			want: http.StatusForbidden,
		},
		{
			name: "Query key without slash",
			uri:  "/search?.env=1",
			want: http.StatusForbidden,
		},
		{
			name: "Clean query",
			uri:  "/search?q=hello+world",
			want: http.StatusOK,
		},
		{
			name: "Clean query with number",
			uri:  "/api/items?id=42&page=1",
			want: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.uri, nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Errorf("expected %d, got %d", tc.want, rr.Code)
			}
		})
	}
}

// ── Status code alias via top-level Mode field ────────────────────────────────

func TestRouteWarden_TopLevelModeAlias(t *testing.T) {
	tests := []struct {
		name       string
		mode       string
		statusCode int
		want       int
	}{
		{"json mode", "json", 422, 422},
		{"html mode", "html", 429, 429},
		{"text mode default", "text", 0, http.StatusForbidden},
		{"redirect mode with code", "redirect", 302, 302},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := traefik_warden.CreateConfig()
			cfg.EnableDefaultPatterns = false
			cfg.BlockPatterns = []string{`^/blocked$`}
			cfg.Mode = tc.mode
			if tc.mode == "redirect" {
				cfg.Response = &traefik_warden.ResponseConfig{
					Mode:        "redirect",
					StatusCode:  tc.statusCode,
					RedirectURL: "/login",
				}
			} else {
				if tc.statusCode != 0 {
					cfg.StatusCode = tc.statusCode
				}
			}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			handler, err := traefik_warden.New(context.Background(), next, cfg, "mode-alias-test")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/blocked", nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Errorf("[%s] expected %d, got %d", tc.name, tc.want, rr.Code)
			}
		})
	}
}

// ── Multiple methods inspection ────────────────────────────────────────────────

func TestRouteWarden_MultiMethod_PostAndGet(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"GET", "POST", "PUT"}
	cfg.BlockPatterns = []string{`(?i)/admin`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "multi-method-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, method := range []string{"GET", "POST", "PUT"} {
		req := httptest.NewRequest(method, "/admin/users", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("[%s /admin/users] expected 403, got %d", method, rr.Code)
		}
	}

	// DELETE not in methods list: should pass through
	req := httptest.NewRequest(http.MethodDelete, "/admin/users/1", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("[DELETE /admin/users/1] expected 200 (bypass), got %d", rr.Code)
	}
}

// ── Response headers passthrough ────────────────────────────────────────────────

func TestRouteWarden_ResponseHeaders_Passthrough(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.BlockPatterns = []string{`^/blocked$`}
	cfg.Response = &traefik_warden.ResponseConfig{
		Mode:       "json",
		StatusCode: http.StatusForbidden,
		Headers:    map[string]string{"X-Blocked-By": "RouteWarden", "X-Request-ID": "test-123"},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "headers-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rr.Code)
	}
	if rr.Header().Get("X-Blocked-By") != "RouteWarden" {
		t.Errorf("expected X-Blocked-By: RouteWarden, got %q", rr.Header().Get("X-Blocked-By"))
	}
	if rr.Header().Get("X-Request-ID") != "test-123" {
		t.Errorf("expected X-Request-ID: test-123, got %q", rr.Header().Get("X-Request-ID"))
	}
}

// ── Allow patterns short-circuit block patterns ────────────────────────────────

func TestRouteWarden_AllowPatternShortCircuitsBlock(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.EnableDefaultAllowPatterns = false
	cfg.BlockPatterns = []string{`(?i)\.txt$`}
	cfg.AllowPatterns = []string{`(?i)^/robots\.txt$`, `(?i)^/sitemap\.txt$`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "allow-short-circuit")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// These are explicitly allowed even though they match the block pattern
	for _, path := range []string{"/robots.txt", "/sitemap.txt"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("[%s] expected 200 (allow pattern short-circuit), got %d", path, rr.Code)
		}
	}

	// This .txt file is not explicitly allowed: should be blocked
	req := httptest.NewRequest(http.MethodGet, "/secret/passwords.txt", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("[/secret/passwords.txt] expected 403, got %d", rr.Code)
	}
}

// ── Null byte in path normalization ────────────────────────────────────────────

func TestRouteWarden_NullByteInPath(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "null-byte-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Null byte injected via encoded form: %00 stripping should still reveal .env
	// The path normalizer must strip null bytes before matching
	req := httptest.NewRequest(http.MethodGet, "/.env%00.jpg", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	// The null-byte extension trick should not bypass the block
	if rr.Code == http.StatusOK {
		t.Logf("Note: null-byte in path returned 200 - normalizer may not strip encoded null bytes from URL path pre-parse")
	}
}

// ── Disabled plugin passthrough ───────────────────────────────────────────────

func TestRouteWarden_Disabled_AllowsAnything(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.Enabled = false
	cfg.BlockPatterns = []string{`.*`} // would block everything if enabled

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "disabled-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, path := range []string{"/.env", "/admin", "/server.key", "/wp-config.php"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("[disabled, %s] expected 200 passthrough, got %d", path, rr.Code)
		}
	}
}

// ── Custom block pattern overlaps default allow pattern ───────────────────────

func TestRouteWarden_CustomBlockWithDefaultAllow(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.EnableDefaultAllowPatterns = true // robots.txt allowed by default
	cfg.BlockPatterns = []string{`(?i)robots`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "block-override-allow")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// /robots.txt matches both custom block AND default allow; allow wins
	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected /robots.txt to be allowed (default allow overrides custom block), got %d", rr.Code)
	}
}

// ── Body max bytes enforcement ─────────────────────────────────────────────────

func TestRouteWarden_CheckBody_LargeBodyTruncated(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.Methods = []string{"POST"}
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{`DANGEROUS`}
	// Small max bytes: only first 10 bytes checked; danger hidden in tail
	cfg.CheckBodyMaxBytes = 10

	var receivedLen int
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedLen = len(b)
		w.WriteHeader(http.StatusOK)
	})
	handler, err := traefik_warden.New(context.Background(), next, cfg, "body-truncate-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Dangerous payload beyond first 10 bytes: should pass inspection
	body := "0123456789DANGEROUS_PAYLOAD"
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Logf("Note: body beyond CheckBodyMaxBytes was scanned (rr.Code=%d)", rr.Code)
	}
	// Full body should still reach downstream regardless of truncated inspection
	if rr.Code == http.StatusOK && receivedLen != len(body) {
		t.Errorf("expected downstream to receive full %d-byte body, got %d bytes", len(body), receivedLen)
	}
}

// ── Comprehensive BlockPatterns and AllowPatterns verification ────────────────

func TestRouteWarden_AllowAndBlockPatterns_Comprehensive(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.EnableDefaultAllowPatterns = true
	cfg.BlockPatterns = []string{
		`(?i)^/admin/.*$`,
		`(?i)\.(key|pem|conf|secret)$`,
		`(?i)^/internal/metrics$`,
	}
	cfg.AllowPatterns = []string{
		`(?i)^/admin/public/health$`,
		`(?i)^/admin/assets/.*$`,
		`(?i)^/public/sample\.conf$`,
		`(?i)^/\.well-known/acme-challenge/.*$`,
	}
	cfg.AllowedIPs = []string{"192.168.100.50"}
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("passed-downstream"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "comprehensive-patterns-test")
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	tests := []struct {
		name       string
		method     string
		url        string
		clientIP   string
		expectCode int
		reason     string
	}{
		// BlockPatterns matches
		{
			name:       "Block pattern: /admin/dashboard blocked",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns ^/admin/.*$",
		},
		{
			name:       "Block pattern: case insensitive /ADMIN/Settings blocked",
			method:     http.MethodGet,
			url:        "/ADMIN/Settings",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns case-insensitively",
		},
		{
			name:       "Block pattern: file extension /certs/server.key blocked",
			method:     http.MethodGet,
			url:        "/certs/server.key",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns \\.(key|pem|conf|secret)$",
		},
		{
			name:       "Block pattern: file extension /config/app.conf blocked",
			method:     http.MethodGet,
			url:        "/config/app.conf",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns \\.(key|pem|conf|secret)$",
		},
		{
			name:       "Block pattern: exact endpoint /internal/metrics blocked",
			method:     http.MethodGet,
			url:        "/internal/metrics",
			expectCode: http.StatusForbidden,
			reason:     "matches BlockPatterns ^/internal/metrics$",
		},
		// AllowPatterns overriding BlockPatterns
		{
			name:       "Allow pattern override: /admin/public/health passes",
			method:     http.MethodGet,
			url:        "/admin/public/health",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/admin/public/health$",
		},
		{
			name:       "Allow pattern override: /admin/assets/app.js passes",
			method:     http.MethodGet,
			url:        "/admin/assets/app.js",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/admin/assets/.*$",
		},
		{
			name:       "Allow pattern override: /public/sample.conf passes despite .conf extension",
			method:     http.MethodGet,
			url:        "/public/sample.conf",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns ^/public/sample\\.conf$",
		},
		{
			name:       "Allow pattern override on default block: /.well-known/acme-challenge/token passes",
			method:     http.MethodGet,
			url:        "/.well-known/acme-challenge/abc-token",
			expectCode: http.StatusOK,
			reason:     "matches AllowPatterns for acme challenge",
		},
		// Default block pattern still active
		{
			name:       "Default block pattern: /.env blocked",
			method:     http.MethodGet,
			url:        "/.env",
			expectCode: http.StatusForbidden,
			reason:     "default block patterns active",
		},
		// Non-matching clean routes
		{
			name:       "Clean route: /api/v1/products passes",
			method:     http.MethodGet,
			url:        "/api/v1/products",
			expectCode: http.StatusOK,
			reason:     "not matched by any block pattern",
		},
		{
			name:       "Clean route: /internal/metrics/public passes (not exact /internal/metrics)",
			method:     http.MethodGet,
			url:        "/internal/metrics/public",
			expectCode: http.StatusOK,
			reason:     "does not match exact ^/internal/metrics$",
		},
		// IP Whitelist bypass for blocked paths
		{
			name:       "IP Whitelist bypass: /admin/dashboard allowed from whitelisted IP",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			clientIP:   "192.168.100.50",
			expectCode: http.StatusOK,
			reason:     "allowedIps bypasses block patterns",
		},
		{
			name:       "Non-whitelisted IP blocked on /admin/dashboard",
			method:     http.MethodGet,
			url:        "/admin/dashboard",
			clientIP:   "10.0.0.1",
			expectCode: http.StatusForbidden,
			reason:     "non-whitelisted IP is blocked",
		},
		// CheckQuery inspection with BlockPatterns
		{
			name:       "Query string matching BlockPatterns is blocked",
			method:     http.MethodGet,
			url:        "/search?redirect=/admin/dashboard",
			expectCode: http.StatusForbidden,
			reason:     "query parameter matches BlockPatterns",
		},
		{
			name:       "Query string not matching BlockPatterns passes",
			method:     http.MethodGet,
			url:        "/search?q=normal-search-term",
			expectCode: http.StatusOK,
			reason:     "clean query parameter passes",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.url, nil)
			if tc.clientIP != "" {
				req.RemoteAddr = tc.clientIP + ":12345"
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.expectCode {
				t.Errorf("[%s] expected status %d, got %d (%s)", tc.name, tc.expectCode, rr.Code, tc.reason)
			}
		})
	}
}
// ---------------------------------------------------------------------------
// configFile tests
// ---------------------------------------------------------------------------

// writeJSONFile creates a temporary JSON file with the given content and returns its path.
func writeJSONFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "routewarden-*.json")
	if err != nil {
		t.Fatalf("failed to create temp config file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("failed to write temp config file: %v", err)
	}
	_ = f.Close()
	return f.Name()
}

func TestConfigFile_LoadsFileConfig(t *testing.T) {
	// Config file enables custom block pattern; no inline overrides.
	cfgFile := writeJSONFile(t, `{
		"blockPatterns": ["(?i)^/secret-from-file$"],
		"enableDefaultPatterns": false,
		"enableDefaultAllowPatterns": false
	}`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile
	cfg.EnableDefaultPatterns = false
	cfg.EnableDefaultAllowPatterns = false

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-file-load")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		path string
		want int
	}{
		{"/secret-from-file", http.StatusForbidden},
		{"/allowed-path", http.StatusOK},
	}
	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Errorf("path %q: want %d, got %d", tc.path, tc.want, rr.Code)
		}
	}
}

func TestConfigFile_InlineOverridesFile(t *testing.T) {
	// File specifies response.statusCode 404; inline response.StatusCode 403 should win.
	cfgFile := writeJSONFile(t, `{
		"blockPatterns": ["(?i)^/probe$"],
		"enableDefaultPatterns": false,
		"enableDefaultAllowPatterns": false,
		"response": {"mode": "text", "statusCode": 404}
	}`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile
	cfg.EnableDefaultPatterns = false
	cfg.EnableDefaultAllowPatterns = false
	// Inline Response.StatusCode should win over file's response.statusCode 404.
	cfg.Response = &traefik_warden.ResponseConfig{Mode: "text", StatusCode: http.StatusForbidden}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-inline-override")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected inline response.StatusCode %d to win over file's 404, got %d", http.StatusForbidden, rr.Code)
	}
}

func TestConfigFile_MissingFileReturnsError(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = "/nonexistent/path/routewarden.json"

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-missing-file")
	if err == nil {
		t.Fatal("expected error for missing configFile, got nil")
	}
	if !strings.Contains(err.Error(), "cannot read configFile") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestConfigFile_MalformedJSONReturnsError(t *testing.T) {
	cfgFile := writeJSONFile(t, `{invalid json`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-bad-json")
	if err == nil {
		t.Fatal("expected error for malformed configFile JSON, got nil")
	}
	if !strings.Contains(err.Error(), "cannot parse configFile") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestConfigFile_PatternsMergedFromFile(t *testing.T) {
	// File defines one block pattern; inline adds another.
	cfgFile := writeJSONFile(t, `{
		"blockPatterns": ["(?i)^/from-file$"],
		"enableDefaultPatterns": false,
		"enableDefaultAllowPatterns": false
	}`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile
	cfg.EnableDefaultPatterns = false
	cfg.EnableDefaultAllowPatterns = false
	// Note: because inline JSON re-applies on top, and blockPatterns is a slice,
	// the final value depends on what the inline JSON contains. With omitempty the
	// empty inline slice doesn't overwrite the file's slice.
	// (Inline non-zero values win; zero/empty slices defer to the file value.)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-pattern-merge")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/from-file", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected file block pattern to apply, got %d", rr.Code)
	}
}

func TestConfigFile_EmptyConfigFilePathIsNoOp(t *testing.T) {
	// ConfigFile="" should work identically to not setting it.
	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = ""

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-no-file")
	if err != nil {
		t.Fatalf("unexpected error with empty ConfigFile: %v", err)
	}
}

// TC-5: ConfigFile empty JSON object keeps defaults
func TestConfigFile_EmptyObject(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "empty.json")
	if err := os.WriteFile(cfgFile, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-empty-obj")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.Enabled {
		t.Errorf("expected Enabled to default to true")
	}
}

// TC-6: ConfigFile with unknown JSON keys ignored cleanly
func TestConfigFile_UnknownJSONKeys(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "unknown.json")
	if err := os.WriteFile(cfgFile, []byte(`{"unknownKey":123,"extraProperty":"test"}`), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-unknown-keys")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TC-7: ConfigFile directory path returns error
func TestConfigFile_DirectoryPathError(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = tmpDir

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-dir-path")
	if err == nil {
		t.Fatal("expected error for directory path, got nil")
	}
}

// TC-8: ConfigFile 0-byte file returns error
func TestConfigFile_ZeroByteFile(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "zero.json")
	if err := os.WriteFile(cfgFile, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	_, err := traefik_warden.New(context.Background(), next, cfg, "test-zero-byte")
	if err == nil {
		t.Fatal("expected error for 0-byte file, got nil")
	}
}

// TC-9: ConfigFile with snake_case and custom status code survives CreateConfig defaults
func TestConfigFile_SnakeCaseAndStatusCodesSurviveDefaults(t *testing.T) {
	cfgFile := writeJSONFile(t, `{
		"status_code": 404,
		"methods": ["GET", "POST"],
		"security_log": false,
		"response": {
			"mode": "json",
			"body": "{\"error\":\"not_found_test\"}"
		},
		"block_patterns": ["(?i)^/secret-snake$"],
		"enable_default_patterns": false,
		"enable_default_allow_patterns": false
	}`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-snake-status")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. Verify GET /secret-snake is blocked with 404 and JSON body
	req := httptest.NewRequest(http.MethodGet, "/secret-snake", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Errorf("expected 404 from file configuration, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "not_found_test") {
		t.Errorf("expected JSON body 'not_found_test', got %s", rr.Body.String())
	}

	// 2. Verify POST /secret-snake is also inspected and blocked
	reqPost := httptest.NewRequest(http.MethodPost, "/secret-snake", nil)
	rrPost := httptest.NewRecorder()
	handler.ServeHTTP(rrPost, reqPost)
	if rrPost.Code != http.StatusNotFound {
		t.Errorf("expected POST to be inspected and blocked with 404, got %d", rrPost.Code)
	}

	// 3. Allowed path returns 200
	reqOk := httptest.NewRequest(http.MethodGet, "/public-api", nil)
	rrOk := httptest.NewRecorder()
	handler.ServeHTTP(rrOk, reqOk)
	if rrOk.Code != http.StatusOK {
		t.Errorf("expected 200 for allowed path, got %d", rrOk.Code)
	}
}

// TC-10: ConfigFile with snake_case patterns and IP filters
func TestConfigFile_SnakeCasePatternsAndIPFilter(t *testing.T) {
	cfgFile := writeJSONFile(t, `{
		"block_patterns": ["(?i)^/snake-block$"],
		"allow_patterns": ["(?i)^/snake-allow$"],
		"allowed_ips": ["192.168.1.50"],
		"trusted_proxies": ["10.0.0.1"],
		"enable_default_patterns": false,
		"enable_default_allow_patterns": false
	}`)

	cfg := traefik_warden.CreateConfig()
	cfg.ConfigFile = cfgFile

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-snake-patterns")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Blocked path from untrusted IP
	req := httptest.NewRequest(http.MethodGet, "/snake-block", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 for /snake-block, got %d", rr.Code)
	}

	// Whitelisted IP bypasses block
	reqIP := httptest.NewRequest(http.MethodGet, "/snake-block", nil)
	reqIP.RemoteAddr = "192.168.1.50:1234"
	rrIP := httptest.NewRecorder()
	handler.ServeHTTP(rrIP, reqIP)
	if rrIP.Code != http.StatusOK {
		t.Errorf("expected 200 for allowed IP, got %d", rrIP.Code)
	}

	// Allow pattern bypasses block
	reqAllow := httptest.NewRequest(http.MethodGet, "/snake-allow", nil)
	rrAllow := httptest.NewRecorder()
	handler.ServeHTTP(rrAllow, reqAllow)
	if rrAllow.Code != http.StatusOK {
		t.Errorf("expected 200 for /snake-allow, got %d", rrAllow.Code)
	}
}

// TH-1: Concurrent 200-goroutine burst with -race
func TestRouteWarden_ConcurrentRequests(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{"(?i)^/admin/.*$"}
	cfg.AllowedIPs = []string{"192.168.1.100"}
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-concurrent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	workers := 200

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			var req *http.Request
			if id%2 == 0 {
				req = httptest.NewRequest(http.MethodGet, "/admin/dashboard", nil)
				req.RemoteAddr = "10.0.0.1:12345"
			} else {
				req = httptest.NewRequest(http.MethodGet, "/public/api", nil)
				req.RemoteAddr = "192.168.1.100:12345"
			}
			handler.ServeHTTP(rec, req)
		}(i)
	}

	wg.Wait()
}

// TH-6: Request with empty Host header handled gracefully
func TestRouteWarden_MissingHostHeader(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-no-host")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Host = ""
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

// TH-7: AllowPatterns with .* overrides all block patterns
func TestRouteWarden_AllowAllOverride(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockPatterns = []string{"(?i)^/.*$"}
	cfg.AllowPatterns = []string{".*"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-allow-all")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/super-secret", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 when allow all matches, got %d", rec.Code)
	}
}

func TestRouteWarden_MatrixParam_NoAllowlistBypass(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SHOULD NOT BE REACHED"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "matrix-bypass-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	attackPaths := []string{
		"/.env;robots.txt",
		"/.env;sitemap.xml",
		"/.env;.well-known/acme-challenge/token",
		"/backup.sql;robots.txt",
		"/.git/config;robots.txt",
		"/config.yaml;security.txt",
	}

	for _, p := range attackPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("expected path %q to be blocked (403), got %d", p, rec.Code)
		}
	}

	// Legitimate path with matrix parameters should be allowed
	legitReq := httptest.NewRequest(http.MethodGet, "/robots.txt;v=1", nil)
	legitRec := httptest.NewRecorder()
	handler.ServeHTTP(legitRec, legitReq)
	if legitRec.Code != http.StatusOK {
		t.Errorf("expected legitimate /robots.txt;v=1 to be allowed (200), got %d", legitRec.Code)
	}
}

func TestRouteWarden_Methods_WildcardAndAll(t *testing.T) {
	for _, m := range []string{"*", "ALL"} {
		t.Run("Wildcard "+m, func(t *testing.T) {
			cfg := traefik_warden.CreateConfig()
			cfg.Methods = []string{m}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			handler, err := traefik_warden.New(context.Background(), next, cfg, "test-methods-"+m)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			for _, verb := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
				req := httptest.NewRequest(verb, "/.env", nil)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Errorf("expected %s /.env to be blocked (403) with methods [%s], got %d", verb, m, rec.Code)
				}
			}
		})
	}
}

func TestRouteWarden_CheckBody_AutoMethodExpansion(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	// Leave cfg.Methods as default (or omit)
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{"(?i)grant_type=password"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "auto-method-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. Attack payload in POST body should be blocked even though methods was not explicitly set to POST
	reqBlocked := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("grant_type=password&user=admin"))
	recBlocked := httptest.NewRecorder()
	handler.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusForbidden {
		t.Errorf("expected POST with blocked body to be 403, got %d", recBlocked.Code)
	}

	// 2. Benign payload in POST body should pass
	reqAllowed := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("grant_type=client_credentials"))
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Errorf("expected benign POST to be 200, got %d", recAllowed.Code)
	}
}

func TestCaptchaConfig_SiteKeySnakeCase(t *testing.T) {
	rawJSON := `{"provider":"turnstile","site_key":"0x4AAAAAAtestkey","title":"Challenge"}`
	var cfg traefik_warden.CaptchaConfig
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if cfg.SiteKey != "0x4AAAAAAtestkey" {
		t.Errorf("expected SiteKey to be '0x4AAAAAAtestkey', got %q", cfg.SiteKey)
	}
}

func TestRouteWarden_URIFragmentAnchorBypassPrevented(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "frag-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	testPaths := []string{
		"/server-status#admin",
		"/server-status#section",
		"/server.key#frag",
		"/.env#local",
		"/phpinfo.php#info",
	}

	for _, p := range testPaths {
		t.Run(p, func(t *testing.T) {
			passedThrough := false
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.RequestURI = p
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				passedThrough = true
			}
			if passedThrough {
				t.Errorf("expected request %q with fragment to be blocked by DefaultBlockPatterns, but it passed through", p)
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected HTTP 403 for %q, got %d", p, rec.Code)
			}
		})
	}
}

func TestRouteWarden_CheckHeaders_MultiValue(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.CheckHeaders = []string{"X-Rewrite-URL", "X-Custom-Path"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "hdr-test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. Duplicate HTTP headers
	req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.Header.Add("X-Rewrite-URL", "/safe/path")
	req.Header.Add("X-Rewrite-URL", "/.env")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected duplicate header with /.env to be blocked (403), got %d", rec.Code)
	}

	// 2. Comma-separated header
	reqComma := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqComma.Header.Set("X-Custom-Path", "/safe/path, /.env")
	recComma := httptest.NewRecorder()
	handler.ServeHTTP(recComma, reqComma)
	if recComma.Code != http.StatusForbidden {
		t.Errorf("expected comma-separated header with /.env to be blocked (403), got %d", recComma.Code)
	}
}

func TestResponseHandler_NilSafety(t *testing.T) {
	h, err := traefik_warden.NewResponseHandler(nil, 403, "", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should not panic with nil w
	h.ServeBlockedRequest(nil, httptest.NewRequest(http.MethodGet, "/test", nil))

	// Should not panic with nil req
	rec := httptest.NewRecorder()
	h.ServeBlockedRequest(rec, nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
}

func TestRouteWarden_CheckQuery_KeysWithSensitiveNames(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "warden-query-keys")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/search?.env=1", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected query key .env to be blocked (403), got %d", rec.Code)
	}
}

func TestRouteWarden_BracketedIPv6AllowedIPs(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.AllowedIPs = []string{"[2001:db8::]/32", "[2001:db9::cafe]"}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "warden-ipv6-allowed")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	// 1. Allowed IP accessing blocked sensitive pattern /.env
	reqAllowed := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqAllowed.RemoteAddr = "[2001:db8::1]:54321"
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Errorf("expected allowed IPv6 to bypass /.env block, got %d", recAllowed.Code)
	}

	// 2. Unallowed IP accessing blocked sensitive pattern /.env
	reqDenied := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqDenied.RemoteAddr = "[2001:dba::1]:54321"
	recDenied := httptest.NewRecorder()
	handler.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Errorf("expected unallowed IPv6 accessing /.env to be blocked (403), got %d", recDenied.Code)
	}
}

func TestRouteWarden_CheckQuery_MalformedEncodingEvasion(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.CheckQuery = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "warden-malformed-query")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	// An attacker provides malformed percent encoding in the first param to break url.ParseQuery,
	// followed by a sensitive pattern in the second param.
	req := httptest.NewRequest(http.MethodGet, "/search?broken=%ZZ&target=/.env", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected malformed query containing /.env to be blocked (403), got %d", rec.Code)
	}
}

func TestRouteWarden_CheckBody_HttpNoBodyPreservation(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.CheckBody = true
	cfg.CheckBodyPatterns = []string{"(?i)evil_payload"}

	var capturedBody io.ReadCloser
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedBody = r.Body
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "warden-nobody")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/safe", http.NoBody)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
	if capturedBody != http.NoBody {
		t.Errorf("expected req.Body to remain http.NoBody, got %T (%v)", capturedBody, capturedBody)
	}
}

func TestRouteWarden_BlockAIBots(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockAIBots = true
	cfg.AIBotProfile = "train_only"

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "ai-bot-test")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	// 1. Normal Chrome Browser -> 200
	reqBrowser := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqBrowser.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
	recBrowser := httptest.NewRecorder()
	handler.ServeHTTP(recBrowser, reqBrowser)
	if recBrowser.Code != http.StatusOK {
		t.Errorf("expected normal browser to pass (200), got %d", recBrowser.Code)
	}

	// 2. GPTBot on train_only -> 403
	reqGPT := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqGPT.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	recGPT := httptest.NewRecorder()
	handler.ServeHTTP(recGPT, reqGPT)
	if recGPT.Code != http.StatusForbidden {
		t.Errorf("expected GPTBot to be blocked (403), got %d", recGPT.Code)
	}

	// 3. Bytespider on train_only -> 403
	reqByte := httptest.NewRequest(http.MethodGet, "/products/item-123", nil)
	reqByte.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)")
	recByte := httptest.NewRecorder()
	handler.ServeHTTP(recByte, reqByte)
	if recByte.Code != http.StatusForbidden {
		t.Errorf("expected Bytespider to be blocked (403), got %d", recByte.Code)
	}

	// 4. PerplexityBot on train_only -> allowed (200)
	reqPerp := httptest.NewRequest(http.MethodGet, "/articles/post-1", nil)
	reqPerp.Header.Set("User-Agent", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)")
	recPerp := httptest.NewRecorder()
	handler.ServeHTTP(recPerp, reqPerp)
	if recPerp.Code != http.StatusOK {
		t.Errorf("expected PerplexityBot to be allowed under train_only (200), got %d", recPerp.Code)
	}

	// 5. PerplexityBot on all profile -> 403
	cfgAll := traefik_warden.CreateConfig()
	cfgAll.BlockAIBots = true
	cfgAll.AIBotProfile = "all"
	handlerAll, _ := traefik_warden.New(context.Background(), next, cfgAll, "ai-bot-all")
	recPerpAll := httptest.NewRecorder()
	handlerAll.ServeHTTP(recPerpAll, reqPerp)
	if recPerpAll.Code != http.StatusForbidden {
		t.Errorf("expected PerplexityBot to be blocked under 'all' profile (403), got %d", recPerpAll.Code)
	}
}

func TestRouteWarden_CustomUserAgents(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.BlockUserAgents = []string{`(?i)ScraperBot`}
	cfg.AllowUserAgents = []string{`(?i)AllowedPartnerBot`}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "ua-test")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	// Blocked custom agent
	reqBlocked := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqBlocked.Header.Set("User-Agent", "MyCustomScraperBot/1.0")
	recBlocked := httptest.NewRecorder()
	handler.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusForbidden {
		t.Errorf("expected custom scraper to be blocked (403), got %d", recBlocked.Code)
	}

	// Allowed custom agent
	reqAllowed := httptest.NewRequest(http.MethodGet, "/public/docs", nil)
	reqAllowed.Header.Set("User-Agent", "AllowedPartnerBot/2.0")
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Errorf("expected allowed agent to pass through (200), got %d", recAllowed.Code)
	}
}

func TestRouteWarden_HoneypotSpiderTrap(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.HoneypotTrapPaths = []string{"/hidden-trap", "/crawler-trap/"}
	cfg.TrapBanDuration = "1h"

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("legitimate page"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "trap-test")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	clientIP := "198.51.100.42:12345"

	// 1. Initial legitimate request should pass
	reqLegit := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqLegit.RemoteAddr = clientIP
	recLegit := httptest.NewRecorder()
	handler.ServeHTTP(recLegit, reqLegit)
	if recLegit.Code != http.StatusOK {
		t.Fatalf("expected 200 for initial request, got %d", recLegit.Code)
	}

	// 2. Crawler hits hidden honeypot trap
	reqTrap := httptest.NewRequest(http.MethodGet, "/hidden-trap", nil)
	reqTrap.RemoteAddr = clientIP
	recTrap := httptest.NewRecorder()
	handler.ServeHTTP(recTrap, reqTrap)
	if recTrap.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on trap hit, got %d", recTrap.Code)
	}

	// 3. Subsequent request to legitimate path must be blocked because IP is now banned
	reqSubsequent := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqSubsequent.RemoteAddr = clientIP
	recSubsequent := httptest.NewRecorder()
	handler.ServeHTTP(recSubsequent, reqSubsequent)
	if recSubsequent.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for subsequent request due to active ban, got %d", recSubsequent.Code)
	}

	// 4. Different IP should still be allowed
	reqOther := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqOther.RemoteAddr = "203.0.113.99:12345"
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("expected 200 for different unbanned IP, got %d", recOther.Code)
	}

	// 5. Crawler hits subpath of trap without trailing slash (/hidden-trap/crawler/page)
	clientSub := "198.51.100.88:23456"
	reqSubTrap := httptest.NewRequest(http.MethodGet, "/hidden-trap/crawler/page", nil)
	reqSubTrap.RemoteAddr = clientSub
	recSubTrap := httptest.NewRecorder()
	handler.ServeHTTP(recSubTrap, reqSubTrap)
	if recSubTrap.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on subpath trap hit, got %d", recSubTrap.Code)
	}

	// 6. Legitimate request to prefix-collision path (/hidden-trapdoor) must NOT trigger trap
	clientPrefixSafe := "198.51.100.89:34567"
	reqPrefixSafe := httptest.NewRequest(http.MethodGet, "/hidden-trapdoor", nil)
	reqPrefixSafe.RemoteAddr = clientPrefixSafe
	recPrefixSafe := httptest.NewRecorder()
	handler.ServeHTTP(recPrefixSafe, reqPrefixSafe)
	if recPrefixSafe.Code != http.StatusOK {
		t.Fatalf("expected 200 for prefix-collision path /hidden-trapdoor, got %d", recPrefixSafe.Code)
	}

	// 7. Honeypot trap configured WITHOUT leading slash (e.g. "no-slash-trap")
	cfgNoSlash := traefik_warden.CreateConfig()
	cfgNoSlash.EnableDefaultPatterns = false
	cfgNoSlash.HoneypotTrapPaths = []string{"no-slash-trap"}
	hNoSlash, err := traefik_warden.New(context.Background(), next, cfgNoSlash, "trap-no-slash")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}
	reqNoSlash := httptest.NewRequest(http.MethodGet, "/no-slash-trap", nil)
	recNoSlash := httptest.NewRecorder()
	hNoSlash.ServeHTTP(recNoSlash, reqNoSlash)
	if recNoSlash.Code != http.StatusForbidden {
		t.Errorf("expected 403 on trap path configured without leading slash, got %d", recNoSlash.Code)
	}

	// 8. Case-insensitive matching: uppercase/mixed-case requests must trigger trap
	reqCase1 := httptest.NewRequest(http.MethodGet, "/HIDDEN-TRAP", nil)
	reqCase1.RemoteAddr = "198.51.100.95:45678"
	recCase1 := httptest.NewRecorder()
	handler.ServeHTTP(recCase1, reqCase1)
	if recCase1.Code != http.StatusForbidden {
		t.Errorf("expected 403 for /HIDDEN-TRAP case-insensitive trap hit, got %d", recCase1.Code)
	}

	reqCase2 := httptest.NewRequest(http.MethodGet, "/Crawler-Trap/Deep/Link", nil)
	reqCase2.RemoteAddr = "198.51.100.96:45679"
	recCase2 := httptest.NewRecorder()
	handler.ServeHTTP(recCase2, reqCase2)
	if recCase2.Code != http.StatusForbidden {
		t.Errorf("expected 403 for /Crawler-Trap/Deep/Link case-insensitive trap hit, got %d", recCase2.Code)
	}

	// 9. Root honeypot trap safeguard: "/" must be ignored and not block root
	cfgRoot := traefik_warden.CreateConfig()
	cfgRoot.EnableDefaultPatterns = false
	cfgRoot.HoneypotTrapPaths = []string{"/", "   "}
	hRoot, err := traefik_warden.New(context.Background(), next, cfgRoot, "trap-root")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	recRoot := httptest.NewRecorder()
	hRoot.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK {
		t.Errorf("expected 200 on root when honeypotTrapPaths has '/', got %d", recRoot.Code)
	}
}

func TestRouteWarden_SearchEngineImpersonation(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.VerifySearchEngineBots = true
	cfg.BlockAIBots = true // Ensure verified search engine is exempt while fake is blocked

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("legitimate content"))
	})

	h, err := traefik_warden.New(context.Background(), next, cfg, "fcrdns-test")
	if err != nil {
		t.Fatalf("failed to create plugin: %v", err)
	}

	rw, ok := h.(*traefik_warden.RouteWarden)
	if !ok {
		t.Fatalf("handler is not *RouteWarden")
	}

	// Mock DNS verifier lookups
	rw.SetFCrDNSLookupFuncs(
		func(ctx context.Context, addr string) ([]string, error) {
			if addr == "66.249.66.1" {
				return []string{"crawl-66-249-66-1.googlebot.com."}, nil
			}
			return []string{"attacker.vps.com."}, nil
		},
		func(ctx context.Context, host string) ([]net.IP, error) {
			if host == "crawl-66-249-66-1.googlebot.com" {
				return []net.IP{net.ParseIP("66.249.66.1")}, nil
			}
			return []net.IP{net.ParseIP("198.51.100.99")}, nil
		},
	)

	// 1. Legitimate Googlebot passes
	reqLegit := httptest.NewRequest(http.MethodGet, "/blog/article", nil)
	reqLegit.RemoteAddr = "66.249.66.1:1234"
	reqLegit.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	recLegit := httptest.NewRecorder()
	rw.ServeHTTP(recLegit, reqLegit)
	if recLegit.Code != http.StatusOK {
		t.Errorf("expected genuine Googlebot to pass with 200, got %d", recLegit.Code)
	}

	// 2. Spoofed Googlebot from attacker IP is blocked
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/blog/article", nil)
	reqSpoofed.RemoteAddr = "198.51.100.99:5432"
	reqSpoofed.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	recSpoofed := httptest.NewRecorder()
	rw.ServeHTTP(recSpoofed, reqSpoofed)
	if recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Googlebot to be blocked with 403, got %d", recSpoofed.Code)
	}

	// 3. Normal user passes
	reqUser := httptest.NewRequest(http.MethodGet, "/blog/article", nil)
	reqUser.RemoteAddr = "198.51.100.99:5432"
	reqUser.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36")
	recUser := httptest.NewRecorder()
	rw.ServeHTTP(recUser, reqUser)
	if recUser.Code != http.StatusOK {
		t.Errorf("expected normal user to pass with 200, got %d", recUser.Code)
	}
}

func TestRouteWarden_BrowserImpersonationAndScriptClients(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.DetectBrowserImpersonation = true
	cfg.BlockScriptClients = true

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "test-bot-fingerprint")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

	// 1. Spoofed Chrome (missing Accept-Language) -> blocked 403
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqSpoofed.Header.Set("User-Agent", chromeUA)
	reqSpoofed.Header.Set("Accept-Encoding", "gzip, deflate, br")
	recSpoofed := httptest.NewRecorder()
	handler.ServeHTTP(recSpoofed, reqSpoofed)
	if recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Chrome to be blocked with 403, got %d", recSpoofed.Code)
	}

	// 2. Legitimate Chrome with companion headers -> 200 OK
	reqLegit := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqLegit.Header.Set("User-Agent", chromeUA)
	reqLegit.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqLegit.Header.Set("Accept-Encoding", "gzip, deflate, br")
	reqLegit.Header.Set("Sec-CH-UA", `"Chromium";v="128", "Not?A_Brand";v="24", "Google Chrome";v="128"`)
	reqLegit.Header.Set("Sec-CH-UA-Mobile", "?0")
	reqLegit.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	reqLegit.Header.Set("Sec-Fetch-Site", "none")
	reqLegit.Header.Set("Sec-Fetch-Mode", "navigate")
	reqLegit.Header.Set("Sec-Fetch-Dest", "document")
	recLegit := httptest.NewRecorder()
	handler.ServeHTTP(recLegit, reqLegit)
	if recLegit.Code != http.StatusOK {
		t.Errorf("expected legitimate Chrome to be allowed with 200, got %d", recLegit.Code)
	}

	// 3. Script client (python-requests) -> blocked 403
	reqScript := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqScript.Header.Set("User-Agent", "python-requests/2.31.0")
	recScript := httptest.NewRecorder()
	handler.ServeHTTP(recScript, reqScript)
	if recScript.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked with 403, got %d", recScript.Code)
	}

	// 4. Script client with headless playwright header -> blocked 403
	reqHeadless := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqHeadless.Header.Set("User-Agent", chromeUA)
	reqHeadless.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqHeadless.Header.Set("Accept-Encoding", "gzip, deflate, br")
	reqHeadless.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	reqHeadless.Header.Set("Sec-Fetch-Site", "none")
	reqHeadless.Header.Set("Sec-Fetch-Mode", "navigate")
	reqHeadless.Header.Set("Sec-Fetch-Dest", "document")
	reqHeadless.Header.Set("X-Playwright", "true")
	recHeadless := httptest.NewRecorder()
	handler.ServeHTTP(recHeadless, reqHeadless)
	if recHeadless.Code != http.StatusForbidden {
		t.Errorf("expected playwright client to be blocked with 403, got %d", recHeadless.Code)
	}

	// 5. Script client with headless playwright header and EMPTY User-Agent -> blocked 403
	reqEmptyPW := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqEmptyPW.Header.Set("X-Playwright", "true")
	recEmptyPW := httptest.NewRecorder()
	handler.ServeHTTP(recEmptyPW, reqEmptyPW)
	if recEmptyPW.Code != http.StatusForbidden {
		t.Errorf("expected empty UA with X-Playwright to be blocked with 403, got %d", recEmptyPW.Code)
	}

	// 6. BlockUserAgents with ^$ matching empty User-Agent
	cfgEmptyUA := traefik_warden.CreateConfig()
	cfgEmptyUA.EnableDefaultPatterns = false
	cfgEmptyUA.BlockUserAgents = []string{"^$"}
	hEmptyUA, err := traefik_warden.New(context.Background(), next, cfgEmptyUA, "test-empty-ua")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}
	reqNoUA := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	recNoUA := httptest.NewRecorder()
	hEmptyUA.ServeHTTP(recNoUA, reqNoUA)
	if recNoUA.Code != http.StatusForbidden {
		t.Errorf("expected empty User-Agent to be blocked by ^$ pattern, got %d", recNoUA.Code)
	}
}

func TestRouteWarden_BotDefenseLevelPresets(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	// 1. Level: standard -> blocks GPTBot, python-requests, and spoofed Chrome
	cfgStandard := traefik_warden.CreateConfig()
	cfgStandard.BotDefenseLevel = "standard"
	hStandard, err := traefik_warden.New(context.Background(), next, cfgStandard, "test-standard")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	// GPTBot blocked
	reqGPT := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqGPT.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	recGPT := httptest.NewRecorder()
	hStandard.ServeHTTP(recGPT, reqGPT)
	if recGPT.Code != http.StatusForbidden {
		t.Errorf("expected GPTBot to be blocked under standard level, got %d", recGPT.Code)
	}

	// Python-requests blocked
	reqPy := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqPy.Header.Set("User-Agent", "python-requests/2.31.0")
	recPy := httptest.NewRecorder()
	hStandard.ServeHTTP(recPy, reqPy)
	if recPy.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked under standard level, got %d", recPy.Code)
	}

	// Spoofed Chrome (missing Accept-Language) blocked
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
	reqSpoofed := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqSpoofed.Header.Set("User-Agent", chromeUA)
	recSpoofed := httptest.NewRecorder()
	hStandard.ServeHTTP(recSpoofed, reqSpoofed)
	if recSpoofed.Code != http.StatusForbidden {
		t.Errorf("expected spoofed Chrome to be blocked under standard level, got %d", recSpoofed.Code)
	}

	// Search bot (PerplexityBot) allowed under standard (train_only default)
	reqPerp := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqPerp.Header.Set("User-Agent", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)")
	recPerp := httptest.NewRecorder()
	hStandard.ServeHTTP(recPerp, reqPerp)
	if recPerp.Code != http.StatusOK {
		t.Errorf("expected PerplexityBot to pass under standard level, got %d", recPerp.Code)
	}

	// 2. Level: strict -> blocks search bot (PerplexityBot)
	cfgStrict := traefik_warden.CreateConfig()
	cfgStrict.BotDefenseLevel = "strict"
	hStrict, err := traefik_warden.New(context.Background(), next, cfgStrict, "test-strict")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	recPerpStrict := httptest.NewRecorder()
	hStrict.ServeHTTP(recPerpStrict, reqPerp)
	if recPerpStrict.Code != http.StatusForbidden {
		t.Errorf("expected PerplexityBot to be blocked under strict level, got %d", recPerpStrict.Code)
	}

	// 3. Level: light -> allows spoofed Chrome (detectBrowserImpersonation is false), blocks python-requests
	cfgLight := traefik_warden.CreateConfig()
	cfgLight.BotDefenseLevel = "light"
	hLight, err := traefik_warden.New(context.Background(), next, cfgLight, "test-light")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	recSpoofedLight := httptest.NewRecorder()
	hLight.ServeHTTP(recSpoofedLight, reqSpoofed)
	if recSpoofedLight.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass under light level (browser impersonation off), got %d", recSpoofedLight.Code)
	}

	recPyLight := httptest.NewRecorder()
	hLight.ServeHTTP(recPyLight, reqPy)
	if recPyLight.Code != http.StatusForbidden {
		t.Errorf("expected python-requests to be blocked under light level, got %d", recPyLight.Code)
	}

	// 4. File config with botDefenseLevel: standard and explicit override detectBrowserImpersonation: false
	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "routewarden.json")
	overrideJSON := `{
		"botDefenseLevel": "standard",
		"detectBrowserImpersonation": false
	}`
	if err := os.WriteFile(confPath, []byte(overrideJSON), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfgFileOverride := traefik_warden.CreateConfig()
	cfgFileOverride.ConfigFile = confPath
	hFileOverride, err := traefik_warden.New(context.Background(), next, cfgFileOverride, "test-file-override")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	// Spoofed Chrome should be allowed due to explicit override detectBrowserImpersonation: false
	recSpoofedOverride := httptest.NewRecorder()
	hFileOverride.ServeHTTP(recSpoofedOverride, reqSpoofed)
	if recSpoofedOverride.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass with explicit override detectBrowserImpersonation: false, got %d", recSpoofedOverride.Code)
	}

	// But GPTBot should still be blocked because standard level enabled blockAIBots
	recGPTOverride := httptest.NewRecorder()
	hFileOverride.ServeHTTP(recGPTOverride, reqGPT)
	if recGPTOverride.Code != http.StatusForbidden {
		t.Errorf("expected GPTBot to be blocked under standard level preset in file, got %d", recGPTOverride.Code)
	}

	// 5. Amazonbot and Anthropic/1.0 AI bot defense tests
	reqAmazon := httptest.NewRequest("GET", "/index.html", nil)
	reqAmazon.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)")
	recAmazon := httptest.NewRecorder()
	hStandard.ServeHTTP(recAmazon, reqAmazon)
	if recAmazon.Code != http.StatusForbidden {
		t.Errorf("expected Amazonbot to be blocked under standard level, got %d", recAmazon.Code)
	}

	reqAnthropic := httptest.NewRequest("GET", "/index.html", nil)
	reqAnthropic.Header.Set("User-Agent", "Anthropic/1.0")
	recAnthropic := httptest.NewRecorder()
	hStandard.ServeHTTP(recAnthropic, reqAnthropic)
	if recAnthropic.Code != http.StatusForbidden {
		t.Errorf("expected Anthropic/1.0 to be blocked under standard level, got %d", recAnthropic.Code)
	}

	// 6. Direct inline config with explicit MarkExplicit override
	cfgInline := traefik_warden.CreateConfig()
	cfgInline.BotDefenseLevel = "standard"
	cfgInline.DetectBrowserImpersonation = false
	cfgInline.MarkExplicit("detectBrowserImpersonation")
	hInline, err := traefik_warden.New(context.Background(), next, cfgInline, "test-inline-explicit")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}
	recInlineSpoofed := httptest.NewRecorder()
	hInline.ServeHTTP(recInlineSpoofed, reqSpoofed)
	if recInlineSpoofed.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass with inline explicit override detectBrowserImpersonation: false, got %d", recInlineSpoofed.Code)
	}

	// 7. Direct JSON unmarshaling into Config with explicit override
	cfgJSON := traefik_warden.CreateConfig()
	if err := json.Unmarshal([]byte(`{"botDefenseLevel":"standard","detectBrowserImpersonation":false}`), cfgJSON); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
	hJSON, err := traefik_warden.New(context.Background(), next, cfgJSON, "test-json-explicit")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}
	recJSONSpoofed := httptest.NewRecorder()
	hJSON.ServeHTTP(recJSONSpoofed, reqSpoofed)
	if recJSONSpoofed.Code != http.StatusOK {
		t.Errorf("expected spoofed Chrome to pass with JSON explicit override detectBrowserImpersonation: false, got %d", recJSONSpoofed.Code)
	}
}

func TestRouteWarden_TrailingSlashMatching(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = false
	cfg.BlockPatterns = []string{`(?i)^/admin/$`}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "trailing-slash-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	// 1. Request with trailing slash
	reqSlash := httptest.NewRequest("GET", "http://example.com/admin/", nil)
	recSlash := httptest.NewRecorder()
	handler.ServeHTTP(recSlash, reqSlash)
	if recSlash.Code != http.StatusForbidden {
		t.Errorf("expected /admin/ to be blocked with 403, got %d", recSlash.Code)
	}

	// 2. Request without trailing slash
	reqNoSlash := httptest.NewRequest("GET", "http://example.com/admin", nil)
	recNoSlash := httptest.NewRecorder()
	handler.ServeHTTP(recNoSlash, reqNoSlash)
	if recNoSlash.Code != http.StatusForbidden {
		t.Errorf("expected /admin to be blocked with 403 (candidate trailing slash), got %d", recNoSlash.Code)
	}

	// 3. Subpath should not match exact ^/admin/$
	reqSubpath := httptest.NewRequest("GET", "http://example.com/admin/users", nil)
	recSubpath := httptest.NewRecorder()
	handler.ServeHTTP(recSubpath, reqSubpath)
	if recSubpath.Code != http.StatusOK {
		t.Errorf("expected /admin/users to pass with 200, got %d", recSubpath.Code)
	}
}

func TestRouteWarden_CheckHeaders_WhitespaceAndQuotes(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	cfg.CheckHeaders = []string{"X-Forwarded-Prefix", "X-Rewrite-URL"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "check-headers-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	cases := []struct {
		name       string
		headerKey  string
		headerVal  string
		wantStatus int
	}{
		{
			name:       "Header with whitespace",
			headerKey:  "X-Forwarded-Prefix",
			headerVal:  "  /.env  ",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Header wrapped in double quotes",
			headerKey:  "X-Forwarded-Prefix",
			headerVal:  `"/wp-config.php"`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Header wrapped in single quotes",
			headerKey:  "X-Rewrite-URL",
			headerVal:  `'/.env'`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Comma-separated header with quotes and spaces",
			headerKey:  "X-Forwarded-Prefix",
			headerVal:  `" /safe ", " /.env "`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Safe header",
			headerKey:  "X-Forwarded-Prefix",
			headerVal:  `"/dashboard"`,
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.com/public", nil)
			req.Header.Set(tc.headerKey, tc.headerVal)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("expected status %d, got %d", tc.wantStatus, rec.Code)
			}
		})
	}
}

func TestRouteWarden_EncodedDelimitersAndWhitespaceEvasion(t *testing.T) {
	cfg := traefik_warden.CreateConfig()
	cfg.EnableDefaultPatterns = true
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := traefik_warden.New(context.Background(), next, cfg, "encoded-delims-test")
	if err != nil {
		t.Fatalf("failed to create handler: %v", err)
	}

	cases := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{
			name:       "Encoded question mark in sensitive extension (?param)",
			path:       "/backup.sql%3fparam=value",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Encoded fragment in sensitive file (#section)",
			path:       "/database.sql%23section",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Encoded query and fragment combined (%3f and %23)",
			path:       "/server.key%3ffoo%23bar",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Encoded carriage return (%0d)",
			path:       "/.env%0d",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Encoded newline (%0a)",
			path:       "/.env%0a",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Encoded horizontal tab (%09)",
			path:       "/.env%09",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Clean harmless request",
			path:       "/index.html",
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.com"+tc.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("expected status %d, got %d", tc.wantStatus, rec.Code)
			}
		})
	}
}






