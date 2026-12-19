package traefik_warden

import (
	"encoding/json"
	"net/http"
	"strings"
)

// DefaultBlockPatterns contains well-known sensitive endpoints and file extensions.
var DefaultBlockPatterns = []string{
	// Sensitive extensions & environment files (e.g. .env, .env.local, .txt, .log, .bak, .backup, .sql, .conf, .config, .ini, .yaml, .yml)
	`(?i)(^|/)(\.env.*|.*\.(txt|log|bak|backup|sql|conf|config|ini|yaml|yml))$`,
	// Version control & sensitive hidden directories
	`(?i)(^|/)\.(git|svn|hg|bzr|cvs)(/.*|$)`,
	// Cloud & infra credentials
	`(?i)(^|/)\.(aws|ssh|kube|docker)(/.*|$)`,
	// Database & server dump files / archives
	`(?i).*\.(tar|tar\.gz|tgz|zip|rar|7z|gz|bz2|iso|dump|sqlite|sqlite3|db)$`,
	// Common sensitive admin & debug endpoints
	`(?i)(^|/)(phpinfo\.php|info\.php|server-status|server-info|actuator(/.*)?|metrics|heapdump|trace|env)$`,
	// Package manager files & lockfiles
	`(?i)(^|/)(composer\.(json|lock)|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Pipfile|Pipfile\.lock|requirements\.txt)$`,
	// TLS & cryptographic private keys, certificates, keystores
	`(?i).*\.(pem|key|crt|pfx|p12|jks|kdb)$`,
	// Container & orchestration manifests and configs
	`(?i)(^|/)(dockerfile.*|docker-compose.*\.ya?ml)$`,
	// System & macOS metadata files
	`(?i)(^|/)\.ds_store$`,
	// Web framework and CMS sensitive configuration files
	`(?i)(^|/)(wp-config\.php.*|configuration\.php.*|settings\.py|local_settings\.py)$`,
}

// DefaultAllowPatterns contains typical legitimate endpoints that might otherwise match broad patterns.
var DefaultAllowPatterns = []string{
	`(?i)^/robots\.txt$`,
	`(?i)^/sitemap.*\.xml$`,
	`(?i)^/ads\.txt$`,
	`(?i)^/security\.txt$`,
	`(?i)^/\.well-known(/.*)?$`,
}

// CaptchaConfig holds captcha configuration options.
type CaptchaConfig struct {
	Provider string `json:"provider,omitempty"` // "turnstile", "hcaptcha", "recaptcha", or "custom"
	SiteKey  string `json:"siteKey,omitempty"`  // Public site key
	Title    string `json:"title,omitempty"`    // Challenge page title
	Template string `json:"template,omitempty"` // Custom HTML template
}

// UnmarshalJSON implements flexible unmarshaling supporting both camelCase (siteKey) and snake_case (site_key) tags.
func (c *CaptchaConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		Provider     string `json:"provider"`
		SiteKey      string `json:"siteKey"`
		SiteKeySnake string `json:"site_key"`
		Title        string `json:"title"`
		Template     string `json:"template"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	c.Provider = raw.Provider
	if raw.SiteKey != "" {
		c.SiteKey = raw.SiteKey
	} else {
		c.SiteKey = raw.SiteKeySnake
	}
	c.Title = raw.Title
	c.Template = raw.Template
	return nil
}

// ResponseConfig defines how blocked requests should be answered.
type ResponseConfig struct {
	Mode                     string            `json:"mode,omitempty"`                     // "text", "json", "html", "captcha", "redirect"
	StatusCode               int               `json:"statusCode,omitempty"`               // HTTP status code (e.g. 403, 404, 429)
	ContentType              string            `json:"contentType,omitempty"`              // Custom Content-Type header override
	Body                     string            `json:"body,omitempty"`                     // Response payload (JSON string, HTML, or text)
	Headers                  map[string]string `json:"headers,omitempty"`                  // Custom response headers (e.g. Retry-After, X-Blocked-By)
	RedirectURL              string            `json:"redirectUrl,omitempty"`              // Target URL when Mode is "redirect"
	ProxyURL                 string            `json:"proxyUrl,omitempty"`                 // Target backend honeypot URL when Mode is "proxy"
	Captcha                  *CaptchaConfig    `json:"captcha,omitempty"`                  // Captcha settings when Mode is "captcha"
	GzipBombMB               float64           `json:"gzipBombMB,omitempty"`               // Uncompressed size in Megabytes for gzipBomb mode (default: 10, supports float e.g. 0.5)
	RetryAfterSeconds        int               `json:"retryAfterSeconds,omitempty"`        // Seconds for Retry-After header when Mode is "rateLimitChallenge" (default: 300)
	TarpitDelayMs            int               `json:"tarpitDelayMs,omitempty"`            // Milliseconds between bytes for tarpit mode (default: 1000)
	TarpitMaxDurationSeconds int               `json:"tarpitMaxDurationSeconds,omitempty"` // Max seconds before terminating tarpit connection (default: 60)
	StreamSizeMB             int               `json:"streamSizeMB,omitempty"`             // Size in Megabytes for infiniteStream/garbageStream mode (default: 100)
	PoWDifficulty            int               `json:"powDifficulty,omitempty"`            // Number of leading zero bits required (default: 16)
	PoWSecret                string            `json:"powSecret,omitempty"`                // Secret key for HMAC token signing
	PoWTimeoutSeconds        int               `json:"powTimeoutSeconds,omitempty"`        // Challenge validity window in seconds (default: 300)
}

// Config holds the plugin configuration.
type Config struct {
	// ConfigFile is an optional path to a routewarden.json file that provides base
	// configuration. Inline fields take precedence over any values set in the file.
	ConfigFile                 string   `json:"configFile,omitempty"`
	Enabled                    bool     `json:"enabled,omitempty"`
	EnableDefaultPatterns      bool     `json:"enableDefaultPatterns,omitempty"`
	EnableDefaultAllowPatterns bool     `json:"enableDefaultAllowPatterns,omitempty"` // Controls built-in whitelist (robots.txt, sitemap.xml, .well-known)
	BlockPatterns              []string `json:"blockPatterns,omitempty"`
	AllowPatterns              []string `json:"allowPatterns,omitempty"`
	AllowedASNs                []string `json:"allowedASNs,omitempty"`
	BlockedASNs                []string `json:"blockedASNs,omitempty"`
	ASNDB                      string   `json:"asnDB,omitempty"`
	BotDefenseLevel            string   `json:"botDefenseLevel,omitempty"`
	BlockAIBots                bool     `json:"blockAIBots,omitempty"`
	AIBotProfile               string   `json:"aiBotProfile,omitempty"`
	BlockUserAgents            []string `json:"blockUserAgents,omitempty"`
	AllowUserAgents            []string `json:"allowUserAgents,omitempty"`
	HoneypotTrapPaths          []string `json:"honeypotTrapPaths,omitempty"`
	EnableRobotsTxtHoneypot    bool     `json:"enableRobotsTxtHoneypot,omitempty"`
	RobotsTxtHoneypotSecret    string   `json:"robotsTxtHoneypotSecret,omitempty"`
	TrapBanDuration            string   `json:"trapBanDuration,omitempty"`
	VerifySearchEngineBots     bool     `json:"verifySearchEngineBots,omitempty"`
	DetectBrowserImpersonation bool     `json:"detectBrowserImpersonation,omitempty"`
	BlockScriptClients         bool     `json:"blockScriptClients,omitempty"`
	BlockCloudHosts            bool     `json:"blockCloudHosts,omitempty"` // Block traffic originating from datacenter/cloud hosting ASNs
	AllowedIPs                 []string `json:"allowedIps,omitempty"` // Whitelist of IPs or CIDR subnets exempt from blocking
	// TrustedProxies lists IPs/CIDRs of upstream proxies (e.g. Traefik, load-balancers) whose
	// X-Forwarded-For and X-Real-IP headers are trusted when resolving the real client IP.
	// When empty, XFF is trusted unconditionally (legacy behaviour). When set, only requests
	// arriving from a listed proxy will have their XFF header honoured; all others use RemoteAddr.
	TrustedProxies     []string        `json:"trustedProxies,omitempty"`
	Methods            []string        `json:"methods,omitempty"` // HTTP verbs to inspect (defaults to ["GET"])
	StatusCode         int             `json:"statusCode,omitempty"`
	CustomResponseText string          `json:"customResponseText,omitempty"`
	Mode               string          `json:"mode,omitempty"` // Convenience alias for response mode
	CheckQuery         bool            `json:"checkQuery,omitempty"`
	CheckHeaders       []string        `json:"checkHeaders,omitempty"`      // Optional headers to inspect (e.g. X-Forwarded-Uri, X-Rewrite-URL)
	CheckBody          bool            `json:"checkBody,omitempty"`         // Enable inspecting incoming request bodies
	CheckBodyMaxBytes  int64           `json:"checkBodyMaxBytes,omitempty"` // Max body bytes to buffer and inspect (default: 65536)
	CheckBodyPatterns  []string        `json:"checkBodyPatterns,omitempty"` // Specific regex patterns to match against request body
	Debug              bool            `json:"debug,omitempty"`             // Enable verbose debug logging to stdout/stderr
	SecurityLog        bool            `json:"securityLog,omitempty"`       // Emit structured JSON security audit events (CrowdSec/SIEM compatible) on block
	Response           *ResponseConfig `json:"response,omitempty"`
	ExplicitFields     []string        `json:"explicitFields,omitempty"`
}

// MarkExplicit records one or more fields as explicitly configured by the user.
func (c *Config) MarkExplicit(fields ...string) {
	for _, field := range fields {
		found := false
		for _, ef := range c.ExplicitFields {
			if strings.EqualFold(ef, field) {
				found = true
				break
			}
		}
		if !found {
			c.ExplicitFields = append(c.ExplicitFields, field)
		}
	}
}

// IsExplicit returns true if any of the passed field names were explicitly configured.
func (c *Config) IsExplicit(fields ...string) bool {
	for _, field := range fields {
		for _, ef := range c.ExplicitFields {
			if strings.EqualFold(ef, field) {
				return true
			}
		}
	}
	return false
}

// configAlias breaks recursion when unmarshaling Config via encoding/json.
// Kept at package scope for compatibility with older Yaegi interpreters.
type configAlias Config

// UnmarshalJSON implements custom JSON unmarshaling to track all explicitly passed configuration keys.
func (c *Config) UnmarshalJSON(data []byte) error {
	raw := configAlias(*c)
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = Config(raw)
	if c.Response == nil {
		c.Response = &ResponseConfig{Mode: "text"}
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err == nil {
		for k := range obj {
			c.MarkExplicit(k)
		}
	}
	return nil
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		Enabled:                    true,
		EnableDefaultPatterns:      true,
		EnableDefaultAllowPatterns: true,
		BlockPatterns:              []string{},
		AllowPatterns:              []string{},
		AllowedIPs:                 []string{},
		TrustedProxies:             []string{},
		Methods:                    []string{"GET"},
		StatusCode:                 http.StatusForbidden,
		CustomResponseText:         "403 Forbidden: Access to sensitive endpoint is blocked",
		Mode:                       "",
		CheckQuery:                 false,
		CheckHeaders:               []string{},
		Debug:                      false,
		SecurityLog:                true,
		Response: &ResponseConfig{
			Mode: "text",
		},
	}
}
