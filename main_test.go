package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()

	if config.Port != 80 {
		t.Errorf("expected Port 80, got %d", config.Port)
	}
	if config.SSLPort != 443 {
		t.Errorf("expected SSLPort 443, got %d", config.SSLPort)
	}
	if config.Dir != "." {
		t.Errorf("expected Dir '.', got %q", config.Dir)
	}
}

func TestConfigParseFlags(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		check func(*Config) error
	}{
		{
			name: "custom port",
			args: []string{"-port", "8080"},
			check: func(c *Config) error {
				if c.Port != 8080 {
					return fmt.Errorf("Port = %d, want 8080", c.Port)
				}
				return nil
			},
		},
		{
			name: "disable ssl",
			args: []string{"-sslport", "0"},
			check: func(c *Config) error {
				if c.SSLPort != 0 {
					return fmt.Errorf("SSLPort = %d, want 0", c.SSLPort)
				}
				return nil
			},
		},
		{
			name: "savekeys",
			args: []string{"-savekeys"},
			check: func(c *Config) error {
				if !c.SaveKeys {
					return fmt.Errorf("SaveKeys = false, want true")
				}
				return nil
			},
		},
		{
			name: "positional dir",
			args: []string{"-port", "8080", "./public"},
			check: func(c *Config) error {
				if c.Port != 8080 || c.Dir != "./public" {
					return fmt.Errorf("got Port=%d Dir=%q, want 8080 and ./public", c.Port, c.Dir)
				}
				return nil
			},
		},
		{
			name: "local preset",
			args: []string{"-local", "./site"},
			check: func(c *Config) error {
				if c.Host != "127.0.0.1" || c.Port != 8080 || c.SSLPort != 0 || c.Dir != "./site" {
					return fmt.Errorf("got Host=%q Port=%d SSLPort=%d Dir=%q", c.Host, c.Port, c.SSLPort, c.Dir)
				}
				return nil
			},
		},
		{
			name: "flags on either side of directory",
			args: []string{"-port=8080", "./site", "--local", "-port", "3000"},
			check: func(c *Config) error {
				if c.Host != "127.0.0.1" || c.Port != 3000 || c.SSLPort != 0 || c.Dir != "./site" {
					return fmt.Errorf("got Host=%q Port=%d SSLPort=%d Dir=%q", c.Host, c.Port, c.SSLPort, c.Dir)
				}
				return nil
			},
		},
		{
			name: "flag value and directory beginning with a dash",
			args: []string{"-cert", "-custom.crt", "--", "-site"},
			check: func(c *Config) error {
				if c.SSLCert != "-custom.crt" || c.Dir != "-site" {
					return fmt.Errorf("got SSLCert=%q Dir=%q, want -custom.crt and -site", c.SSLCert, c.Dir)
				}
				return nil
			},
		},
		{
			name: "local preset with overrides",
			args: []string{"-local", "-port", "3000", "-sslport", "8443", "-host", "::1"},
			check: func(c *Config) error {
				if c.Host != "::1" || c.Port != 3000 || c.SSLPort != 8443 {
					return fmt.Errorf("got Host=%q Port=%d SSLPort=%d", c.Host, c.Port, c.SSLPort)
				}
				return nil
			},
		},
		{
			name: "local preset with nohttp enables local https port",
			args: []string{"-local", "-nohttp"},
			check: func(c *Config) error {
				if c.Host != "127.0.0.1" || !c.NoHTTP || c.SSLPort != 8443 {
					return fmt.Errorf("got Host=%q NoHTTP=%v SSLPort=%d", c.Host, c.NoHTTP, c.SSLPort)
				}
				return nil
			},
		},
		{
			name: "version flag",
			args: []string{"-version"},
			check: func(c *Config) error {
				if !c.Version {
					return fmt.Errorf("Version = false, want true")
				}
				return nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := DefaultConfig()
			if err := config.ParseFlags(tt.args); err != nil {
				t.Fatalf("ParseFlags() error = %v", err)
			}
			if err := tt.check(config); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestConfigParseFlagsErrors(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantContain string
	}{
		{
			name:        "both dir flag and positional arg",
			args:        []string{"./b", "-dir", "./a"},
			wantContain: "cannot specify both -dir and a positional directory argument",
		},
		{
			name:        "unknown flag after positional directory",
			args:        []string{"./site", "-doesnotexist"},
			wantContain: "flag provided but not defined: -doesnotexist",
		},
		{
			name:        "missing flag value after positional directory",
			args:        []string{"./site", "-port"},
			wantContain: "flag needs an argument: -port",
		},
		{
			name:        "extra positional argument after flag terminator",
			args:        []string{"./site", "--", "-local"},
			wantContain: "expected at most one directory",
		},
		{
			name:        "extra positional arguments",
			args:        []string{"./a", "./b"},
			wantContain: "expected at most one directory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := DefaultConfig()
			err := config.ParseFlags(tt.args)
			if err == nil {
				t.Fatal("ParseFlags() returned nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantContain) {
				t.Fatalf("ParseFlags() error = %q, want substring %q", err.Error(), tt.wantContain)
			}
		})
	}
}

func TestRunMainHelpVersionAndErrors(t *testing.T) {
	t.Run("help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runMain([]string{"./site", "-help"}, &stdout, &stderr); code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stdout.String(), "Usage: gomoose [flags] [dir]") {
			t.Errorf("unexpected help output: %q", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("version", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runMain([]string{"-version"}, &stdout, &stderr); code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.HasPrefix(stdout.String(), "gomoose ") {
			t.Errorf("unexpected version output: %q", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("invalid flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runMain([]string{"-doesnotexist"}, &stdout, &stderr); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "Run 'gomoose -help' for usage.") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("invalid config", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runMain([]string{"-nohttp", "-sslport", "0"}, &stdout, &stderr); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "at least one server must be enabled") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})
}

func TestFormatListenTarget(t *testing.T) {
	tests := []struct {
		scheme string
		addr   string
		want   string
	}{
		{"http", "127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"http", "127.0.0.1:80", "http://127.0.0.1"},
		{"https", "127.0.0.1:443", "https://127.0.0.1"},
		{"https", "127.0.0.1:8443", "https://127.0.0.1:8443"},
		{"http", "[::1]:8080", "http://[::1]:8080"},
		{"http", "[::1]:80", "http://[::1]"},
		{"http", "[::]:8080", "[::]:8080 (http://localhost:8080)"},
		{"https", "[::]:443", "[::]:443 (https://localhost)"},
		{"http", "0.0.0.0:80", "0.0.0.0:80 (http://localhost)"},
	}

	for _, tt := range tests {
		if got := formatListenTarget(tt.scheme, tt.addr); got != tt.want {
			t.Errorf("formatListenTarget(%q, %q) = %q, want %q", tt.scheme, tt.addr, got, tt.want)
		}
	}
}

func TestListenErrorPrivilegedPortHint(t *testing.T) {
	err := listenError("HTTP", 80, fmt.Errorf("bind: %w", os.ErrPermission))
	if !strings.Contains(err.Error(), "try -local") {
		t.Errorf("privileged port error missing hint: %v", err)
	}
	unprivErr := listenError("HTTP", 8080, fmt.Errorf("bind: %w", os.ErrPermission))
	if strings.Contains(unprivErr.Error(), "try -local") {
		t.Errorf("unprivileged port error should not include privileged port hint: %v", unprivErr)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "negative HTTP port", config: Config{Port: -1}},
		{name: "HTTP port too large", config: Config{Port: 65536}},
		{name: "negative SSL port", config: Config{SSLPort: -1}},
		{name: "SSL port too large", config: Config{SSLPort: 65536}},
		{name: "no servers enabled", config: Config{NoHTTP: true}},
		{name: "same port on default host", config: Config{Port: 8080, SSLPort: 8080, SSLCert: "cert", SSLKey: "key"}},
		{name: "same port on inherited host", config: Config{Host: "127.0.0.1", Port: 8080, SSLPort: 8080, SSLCert: "cert", SSLKey: "key"}},
		{name: "missing certificate path", config: Config{SSLPort: 443, SSLKey: "key"}},
		{name: "missing key path", config: Config{SSLPort: 443, SSLCert: "cert"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.config.Validate(); err == nil {
				t.Fatal("Validate() returned nil")
			}
		})
	}

	if err := (*Config)(nil).Validate(); err == nil {
		t.Fatal("nil config validation returned nil")
	}
}

func TestServerRun(t *testing.T) {
	tmpDir := t.TempDir()
	outsideDir := t.TempDir()
	testContent := "Hello, Gomoose!"
	if err := os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte(testContent), 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("private"), 0600); err != nil {
		t.Fatalf("Failed to write outside file: %v", err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "secret.txt"), filepath.Join(tmpDir, "outside-link")); err != nil {
		t.Fatalf("Failed to create outside symlink: %v", err)
	}
	if err := os.Symlink("index.html", filepath.Join(tmpDir, "inside-link")); err != nil {
		t.Fatalf("Failed to create inside symlink: %v", err)
	}

	config := &Config{
		Host:    "127.0.0.1",
		Port:    0,
		SSLPort: 0,
		Dir:     tmpDir,
	}
	_, address, _ := startTestServer(t, config, false)
	client := newTestClient(t, nil)

	resp := getWithRetry(t, client, "http://"+address+"/index.html")
	body, err := io.ReadAll(resp.Body)
	closeResource(t, resp.Body, "HTTP response body")
	if err != nil {
		t.Fatalf("Failed to read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
	if string(body) != testContent {
		t.Errorf("Expected body %q, got %q", testContent, string(body))
	}

	resp = getWithRetry(t, client, "http://"+address+"/inside-link")
	body, err = io.ReadAll(resp.Body)
	closeResource(t, resp.Body, "HTTP symlink response body")
	if err != nil {
		t.Fatalf("Failed to read symlink body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected inside symlink status 200, got %d with body %q", resp.StatusCode, body)
	}

	resp = getWithRetry(t, client, "http://"+address+"/outside-link")
	closeResource(t, resp.Body, "HTTP response body")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("Expected outside symlink status 404, got %d", resp.StatusCode)
	}
}

func TestServerRunReturnsAfterShutdown(t *testing.T) {
	config := &Config{Host: "127.0.0.1", Dir: t.TempDir()}
	server, _, done := startTestServer(t, config, false)

	server.Shutdown()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Shutdown")
	}
}

func TestServerBindFailureDoesNotSaveKeys(t *testing.T) {
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeResource(t, listener, "test listener") })

	config := DefaultConfig()
	config.Dir = t.TempDir()
	config.Host = "127.0.0.1"
	config.Port = 0
	config.SSLPort = listener.Addr().(*net.TCPAddr).Port
	config.SSLCert = filepath.Join(config.Dir, "cert.crt")
	config.SSLKey = filepath.Join(config.Dir, "cert.key")
	config.SaveKeys = true
	server, err := NewServer(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "HTTPS listener error") {
		t.Fatalf("Run() = %v, want HTTPS listener error", err)
	}
	for _, filename := range []string{config.SSLCert, config.SSLKey} {
		if _, err := os.Stat(filename); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat %s = %v, want file to be absent", filename, err)
		}
	}
}

func TestGenerateSelfSignedCert(t *testing.T) {
	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert() error = %v", err)
	}

	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Error("generated certificate or key is empty")
	}

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("Failed to parse generated certificate: %v", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("generated certificate is not PEM encoded")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse generated certificate: %v", err)
	}
	if err := cert.VerifyHostname("127.0.0.1"); err != nil {
		t.Errorf("generated certificate does not cover 127.0.0.1: %v", err)
	}
}

func TestGenerateSelfSignedCertWithHosts(t *testing.T) {
	certPEM, _, err := generateSelfSignedCert("192.0.2.10", "dev.example.test", "0.0.0.0", "::", "localhost")
	if err != nil {
		t.Fatalf("generateSelfSignedCert() error = %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("generated certificate is not PEM encoded")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse generated certificate: %v", err)
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1", "192.0.2.10", "dev.example.test"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Errorf("generated certificate does not cover %s: %v", host, err)
		}
	}
	for _, ip := range cert.IPAddresses {
		if ip.IsUnspecified() {
			t.Errorf("generated certificate included unspecified IP %v", ip)
		}
	}
}

func TestServerHTTPSWithGeneratedCert(t *testing.T) {
	tmpDir := t.TempDir()
	testContent := "Hello, HTTPS!"
	if err := os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte(testContent), 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	config := &Config{
		SSLHost: "127.0.0.1",
		SSLPort: freePort(t),
		NoHTTP:  true,
		Dir:     tmpDir,
		SSLCert: filepath.Join(tmpDir, "nonexistent.crt"),
		SSLKey:  filepath.Join(tmpDir, "nonexistent.key"),
	}
	_, address, _ := startTestServer(t, config, true)

	// The server intentionally uses a generated self-signed certificate.
	client := newTestClient(t, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test-only client
	resp := getWithRetry(t, client, "https://"+address+"/index.html")
	defer closeResource(t, resp.Body, "HTTPS response body")

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestServerBlocksPrivateKey(t *testing.T) {
	tmpDir := t.TempDir()
	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("Failed to generate certs: %v", err)
	}
	certFile := filepath.Join(tmpDir, "cert.crt")
	keyFile := filepath.Join(tmpDir, "cert.key")
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		t.Fatalf("Failed to write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatalf("Failed to write key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "regular.txt"), []byte("content"), 0644); err != nil {
		t.Fatalf("Failed to write regular file: %v", err)
	}
	if err := os.Symlink(keyFile, filepath.Join(tmpDir, "key-alias")); err != nil {
		t.Fatalf("Failed to create key symlink: %v", err)
	}

	config := &Config{
		Host:    "127.0.0.1",
		Port:    0,
		SSLPort: freePort(t),
		Dir:     tmpDir,
		SSLCert: certFile,
		SSLKey:  keyFile,
	}
	_, address, _ := startTestServer(t, config, false)
	client := newTestClient(t, nil)

	resp := getWithRetry(t, client, "http://"+address+"/regular.txt")
	closeResource(t, resp.Body, "HTTP response body")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected regular file status 200, got %d", resp.StatusCode)
	}

	for _, file := range []string{"cert.key", "key-alias"} {
		resp = getWithRetry(t, client, "http://"+address+"/"+file)
		closeResource(t, resp.Body, "HTTP response body")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("Expected %s to return 404, got %d", file, resp.StatusCode)
		}
	}
}

func TestServerSSLHostInheritsHost(t *testing.T) {
	tmpDir := t.TempDir()
	config := &Config{
		Host:    "127.0.0.1",
		Port:    0,
		SSLPort: freePort(t),
		Dir:     tmpDir,
		SSLCert: filepath.Join(tmpDir, "missing.crt"),
		SSLKey:  filepath.Join(tmpDir, "missing.key"),
	}
	server, _, _ := startTestServer(t, config, true)
	httpsAddr := server.serverAddress(true)
	host, _, err := net.SplitHostPort(httpsAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q) error = %v", httpsAddr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("HTTPS host = %q, want 127.0.0.1", host)
	}
}

func TestServerHidesPrivateKeyFromDirectoryListing(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "cert.key")
	if err := os.WriteFile(keyPath, []byte("secret-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "visible.txt"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath, filepath.Join(tmpDir, "key-symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keyPath, filepath.Join(tmpDir, "key-hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("key-hardlink", filepath.Join(tmpDir, "hardlink-symlink")); err != nil {
		t.Fatal(err)
	}

	_, address, _ := startTestServer(t, &Config{Host: "127.0.0.1", Dir: tmpDir, SSLKey: keyPath}, false)
	client := newTestClient(t, nil)

	resp := getWithRetry(t, client, "http://"+address+"/")
	body, err := io.ReadAll(resp.Body)
	closeResource(t, resp.Body, "HTTP directory listing body")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected directory listing status 200, got %d", resp.StatusCode)
	}
	listing := string(body)
	if !strings.Contains(listing, "visible.txt") {
		t.Errorf("directory listing missing visible.txt: %s", listing)
	}
	for _, hidden := range []string{"cert.key", "key-symlink", "key-hardlink", "hardlink-symlink"} {
		if strings.Contains(listing, hidden) {
			t.Errorf("directory listing leaked %s: %s", hidden, listing)
		}
	}
}

func TestProtectedDirReadDirChunked(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "b-cert.key")
	for _, name := range []string{"a.txt", "b-cert.key", "c.txt"} {
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeResource(t, root, "os.Root")

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pfs := protectedFS{
		FS:          root.FS(),
		rootPath:    canonicalPath(tmpDir),
		blockedPath: canonicalPath(keyPath),
		blockedInfo: keyInfo,
	}
	f, err := pfs.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer closeResource(t, f, "protected dir")

	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		t.Fatal("opened directory does not implement fs.ReadDirFile")
	}
	var names []string
	for {
		entries, err := dir.ReadDir(1)
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("ReadDir(1) error = %v", err)
		}
	}
	if len(names) != 2 {
		t.Fatalf("got entries %v, want 2 non-key entries", names)
	}
	for _, name := range names {
		if name == "b-cert.key" {
			t.Errorf("chunked ReadDir returned blocked key %q", name)
		}
	}
}

func TestServerSaveKeysBlocksSavedKeyInSymlinkedDir(t *testing.T) {
	baseDir := t.TempDir()
	realDir := filepath.Join(baseDir, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(baseDir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	certPath := filepath.Join(linkDir, "cert.crt")
	keyPath := filepath.Join(linkDir, "cert.key")
	config := &Config{
		Host:     "127.0.0.1",
		Port:     0,
		SSLPort:  freePort(t),
		Dir:      linkDir,
		SSLCert:  certPath,
		SSLKey:   keyPath,
		SaveKeys: true,
	}
	_, address, _ := startTestServer(t, config, false)
	client := newTestClient(t, nil)

	resp := getWithRetry(t, client, "http://"+address+"/cert.key")
	closeResource(t, resp.Body, "HTTP key response body")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected saved cert.key to return 404, got %d", resp.StatusCode)
	}

	resp = getWithRetry(t, client, "http://"+address+"/")
	body, err := io.ReadAll(resp.Body)
	closeResource(t, resp.Body, "HTTP listing body")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "cert.key") {
		t.Errorf("directory listing leaked saved cert.key: %s", body)
	}
}

func TestLoadTLSConfigSaveKeysCleansUpCertOnKeyFailure(t *testing.T) {
	tmpDir := t.TempDir()
	sharedPath := filepath.Join(tmpDir, "same.pem")
	server := &Server{config: &Config{
		SSLCert:  sharedPath,
		SSLKey:   sharedPath,
		SaveKeys: true,
	}}
	if _, err := server.loadTLSConfig(); err == nil {
		t.Fatal("loadTLSConfig() succeeded when cert and key save paths collided")
	}
	if _, err := os.Stat(sharedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be cleaned up on save failure, stat err = %v", sharedPath, err)
	}
}

func TestServerBlocksPrivateKeyIndexes(t *testing.T) {
	for _, keyName := range []string{"cert.key", "index.html"} {
		t.Run(keyName, func(t *testing.T) {
			root := t.TempDir()
			keyPath := filepath.Join(root, keyName)
			const secret = "private-key-test-marker"
			if err := os.WriteFile(keyPath, []byte(secret), 0600); err != nil {
				t.Fatal(err)
			}
			if keyName != "index.html" {
				if err := os.Symlink(keyName, filepath.Join(root, "index.html")); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../"+keyName, filepath.Join(root, "nested", "index.html")); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(keyPath, filepath.Join(root, "hard-link")); err != nil {
				t.Fatal(err)
			}
			_, address, _ := startTestServer(t, &Config{Host: "127.0.0.1", Dir: root, SSLKey: keyPath}, false)
			client := newTestClient(t, nil)
			for _, route := range []string{"/", "/nested/", "/index.html", "/hard-link"} {
				resp := getWithRetry(t, client, "http://"+address+route)
				body, err := io.ReadAll(resp.Body)
				closeResource(t, resp.Body, "HTTP response body")
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(body), secret) {
					t.Errorf("%s disclosed private key", route)
				}
			}
		})
	}
}

func TestLoadTLSConfigRejectsDirectoryPaths(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "cert.crt")
	keyPath := filepath.Join(tmpDir, "cert.key")
	if err := os.Mkdir(certPath, 0700); err != nil {
		t.Fatalf("Failed to create certificate directory: %v", err)
	}
	if err := os.Mkdir(keyPath, 0700); err != nil {
		t.Fatalf("Failed to create key directory: %v", err)
	}

	server := &Server{config: &Config{SSLCert: certPath, SSLKey: keyPath}}
	if _, err := server.loadTLSConfig(); err == nil {
		t.Fatal("loadTLSConfig() accepted directory paths")
	}
}

func TestWriteExclusiveFileDoesNotFollowSymlinks(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target")
	path := filepath.Join(tmpDir, "output")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatalf("Failed to create target file: %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("Failed to create output symlink: %v", err)
	}

	if err := writeExclusiveFile(path, []byte("replacement"), 0600); err == nil {
		t.Fatal("writeExclusiveFile() followed an existing symlink")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("Failed to read target file: %v", err)
	}
	if string(contents) != "original" {
		t.Fatalf("target file changed to %q", contents)
	}
}

func startTestServer(t *testing.T, config *Config, secure bool) (*Server, string, <-chan struct{}) {
	t.Helper()
	server, err := NewServer(config)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = server.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if address := server.serverAddress(secure); address != "" {
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
					if runErr != nil {
						t.Errorf("server shutdown error: %v", runErr)
					}
				case <-time.After(2 * time.Second):
					server.Shutdown()
					t.Error("server did not shut down")
				}
			})
			return server, address, done
		}
		select {
		case <-done:
			t.Fatalf("server stopped during startup: %v", runErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not start listening")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newTestClient(t *testing.T, tlsConfig *tls.Config) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	// Register after server startup so idle and speculative connections close
	// before the server's shutdown cleanup, rather than outliving the test.
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
}

func getWithRetry(t *testing.T, client *http.Client, target string) *http.Response {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatalf("NewRequestWithContext(%s) failed: %v", target, err)
		}
		resp, err := client.Do(req)
		if err == nil {
			return resp
		}
		lastErr = err
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("GET %s failed: %v", target, lastErr)
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve a test port: %v", err)
	}
	defer closeResource(t, listener, "test listener")
	return listener.Addr().(*net.TCPAddr).Port
}

func closeResource(t *testing.T, resource io.Closer, name string) {
	t.Helper()
	if err := resource.Close(); err != nil {
		t.Errorf("failed to close %s: %v", name, err)
	}
}
