package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = ""

type Config struct {
	Host     string
	SSLHost  string
	Port     int
	SSLPort  int
	NoHTTP   bool
	Dir      string
	SSLCert  string
	SSLKey   string
	SaveKeys bool
	Version  bool
}

const (
	maxPort                 = 1<<16 - 1
	defaultLocalHost        = "127.0.0.1"
	defaultLocalPort        = 8080
	defaultLocalSSLPort     = 8443
	serverReadHeaderTimeout = 10 * time.Second
	serverReadTimeout       = 30 * time.Second
	serverWriteTimeout      = 30 * time.Second
	serverIdleTimeout       = 120 * time.Second
	serverShutdownLimit     = 30 * time.Second
)

func DefaultConfig() *Config {
	return &Config{
		Host:     "",
		SSLHost:  "",
		Port:     80,
		SSLPort:  443,
		NoHTTP:   false,
		Dir:      ".",
		SSLCert:  "cert.crt",
		SSLKey:   "cert.key",
		SaveKeys: false,
	}
}

func (c *Config) ParseFlags(args []string) error {
	return c.parseFlags(args, io.Discard)
}

func (c *Config) parseFlags(args []string, helpOutput io.Writer) error {
	if c == nil {
		return errors.New("config is nil")
	}
	var local bool
	fs := flag.NewFlagSet("gomoose", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.Host, "host", c.Host, "Host address to bind")
	fs.StringVar(&c.SSLHost, "sslhost", c.SSLHost, "SSL host address (defaults to -host)")
	fs.IntVar(&c.Port, "port", c.Port, "HTTP port (0 for random port)")
	fs.IntVar(&c.SSLPort, "sslport", c.SSLPort, "SSL port (0 to disable)")
	fs.BoolVar(&c.NoHTTP, "nohttp", c.NoHTTP, "Disable HTTP")
	fs.BoolVar(&local, "local", false, "Bind 127.0.0.1:8080 without HTTPS unless overridden")
	fs.StringVar(&c.SSLCert, "cert", c.SSLCert, "SSL certificate file")
	fs.StringVar(&c.SSLKey, "key", c.SSLKey, "SSL key file")
	fs.StringVar(&c.Dir, "dir", c.Dir, "Directory to serve")
	fs.BoolVar(&c.SaveKeys, "savekeys", c.SaveKeys, "Save generated SSL certificate and key")
	fs.BoolVar(&c.Version, "version", c.Version, "Print version and exit")
	fs.Usage = func() {
		printUsage(helpOutput, fs)
	}

	options, positional := splitArgs(fs, args)
	if err := fs.Parse(options); err != nil {
		return err
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	if local {
		if !explicit["host"] {
			c.Host = defaultLocalHost
		}
		if !explicit["port"] {
			c.Port = defaultLocalPort
		}
		if !explicit["sslport"] {
			if c.NoHTTP {
				c.SSLPort = defaultLocalSSLPort
			} else {
				c.SSLPort = 0
			}
		}
	}

	switch len(positional) {
	case 0:
	case 1:
		if explicit["dir"] {
			return errors.New("cannot specify both -dir and a positional directory argument")
		}
		c.Dir = positional[0]
	default:
		return fmt.Errorf("unexpected arguments: %s (expected at most one directory)", strings.Join(positional[1:], " "))
	}

	return nil
}

// splitArgs lets flags and the directory appear in either order while
// leaving flag syntax and value validation to FlagSet.Parse.
func splitArgs(fs *flag.FlagSet, args []string) (options, positional []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return options, append(positional, args[i+1:]...)
		}
		if len(arg) < 2 || arg[0] != '-' {
			positional = append(positional, arg)
			continue
		}

		options = append(options, arg)
		name, _, inlineValue := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		option := fs.Lookup(name)
		if option == nil || inlineValue || i+1 == len(args) {
			continue
		}
		if boolean, ok := option.Value.(interface{ IsBoolFlag() bool }); ok && boolean.IsBoolFlag() {
			continue
		}
		i++
		options = append(options, args[i])
	}
	return options, positional
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	_, _ = fmt.Fprintln(w, "Usage: gomoose [flags] [dir]")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Serve static files from dir (default \".\") over HTTP and HTTPS.")
	_, _ = fmt.Fprintln(w, "Flags can appear before or after dir. Use -- before a directory that starts with '-'.")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Flags:")
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Examples:")
	_, _ = fmt.Fprintln(w, "  gomoose                    Serve current directory on HTTP :80 and HTTPS :443")
	_, _ = fmt.Fprintln(w, "  gomoose -local             Serve current directory on http://127.0.0.1:8080")
	_, _ = fmt.Fprintln(w, "  gomoose ./site -local      Serve ./site on http://127.0.0.1:8080")
	_, _ = fmt.Fprintln(w, "  gomoose -local -nohttp     Serve current directory on https://127.0.0.1:8443")
}

func versionString() string {
	if v := strings.TrimSpace(version); v != "" {
		return "gomoose " + v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			return "gomoose " + info.Main.Version
		}
		var rev string
		var dirty bool
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				rev = setting.Value
			case "vcs.modified":
				dirty = setting.Value == "true"
			}
		}
		if rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if dirty {
				return fmt.Sprintf("gomoose dev (%s-dirty)", rev)
			}
			return fmt.Sprintf("gomoose dev (%s)", rev)
		}
	}
	return "gomoose dev"
}

func (c *Config) effectiveSSLHost() string {
	if c.SSLHost != "" {
		return c.SSLHost
	}
	return c.Host
}

func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if c.Port < 0 || c.Port > maxPort {
		return fmt.Errorf("HTTP port must be between 0 and %d, got %d", maxPort, c.Port)
	}
	if c.SSLPort < 0 || c.SSLPort > maxPort {
		return fmt.Errorf("SSL port must be between 0 and %d, got %d", maxPort, c.SSLPort)
	}
	if c.NoHTTP && c.SSLPort == 0 {
		return errors.New("at least one server must be enabled")
	}
	if !c.NoHTTP && c.SSLPort > 0 && c.Port > 0 && c.Port == c.SSLPort && c.Host == c.effectiveSSLHost() {
		if c.Host == "" {
			return fmt.Errorf("HTTP and SSL cannot use the same port %d", c.Port)
		}
		return fmt.Errorf("HTTP and SSL cannot use the same port %d on host %q", c.Port, c.Host)
	}
	if c.SSLPort > 0 {
		if strings.TrimSpace(c.SSLCert) == "" {
			return errors.New("SSL certificate path cannot be empty")
		}
		if strings.TrimSpace(c.SSLKey) == "" {
			return errors.New("SSL key path cannot be empty")
		}
	}
	return nil
}

type Server struct {
	config     *Config
	httpServer *http.Server
	tlsServer  *http.Server
	mu         sync.RWMutex
}

func generateSelfSignedCert(hosts ...string) (certPEM, keyPEM []byte, err error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	dnsNames := []string{"localhost"}
	ipAddresses := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			ip := net.IP(addr.Unmap().AsSlice())
			if !ip.IsUnspecified() && !slices.ContainsFunc(ipAddresses, ip.Equal) {
				ipAddresses = append(ipAddresses, ip)
			}
			continue
		}
		if !slices.ContainsFunc(dnsNames, func(existing string) bool {
			return strings.EqualFold(existing, host)
		}) {
			dnsNames = append(dnsNames, host)
		}
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "localhost", Organization: []string{"Gomoose"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddresses,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, nil
}

// protectedFS applies key protection to every open and directory listing,
// including FileServer's implicit directory indexes. File identity also rejects
// hard links and keys renamed after startup; os.Root continues to enforce
// directory containment.
type protectedFS struct {
	fs.FS
	rootPath    string
	blockedPath string
	blockedInfo os.FileInfo
}

func (p protectedFS) Open(name string) (fs.File, error) {
	fullPath := filepath.Join(p.rootPath, filepath.FromSlash(name))
	if p.blockedPath != "" && samePath(fullPath, p.blockedPath) {
		return nil, fs.ErrNotExist
	}
	file, err := p.FS.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if p.blockedInfo != nil && os.SameFile(info, p.blockedInfo) {
		_ = file.Close()
		return nil, fs.ErrNotExist
	}
	if info.IsDir() && (p.blockedPath != "" || p.blockedInfo != nil) {
		if dir, ok := file.(fs.ReadDirFile); ok {
			return &protectedDir{
				ReadDirFile: dir,
				fs:          p,
				dirPath:     canonicalPath(fullPath),
			}, nil
		}
	}
	return file, nil
}

func (p protectedFS) isBlockedEntry(fullPath string, entry fs.DirEntry) bool {
	if p.blockedPath != "" && samePath(fullPath, p.blockedPath) {
		return true
	}
	if p.blockedInfo == nil {
		return false
	}
	if entry.Type()&fs.ModeSymlink == 0 {
		if info, err := entry.Info(); err == nil && os.SameFile(info, p.blockedInfo) {
			return true
		}
		return false
	}
	if info, err := os.Stat(fullPath); err == nil && os.SameFile(info, p.blockedInfo) {
		return true
	}
	return false
}

type protectedDir struct {
	fs.ReadDirFile
	fs      protectedFS
	dirPath string
}

func (d *protectedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		entries, err := d.ReadDirFile.ReadDir(n)
		return d.filter(entries), err
	}
	filtered := make([]fs.DirEntry, 0, n)
	for len(filtered) < n {
		entries, err := d.ReadDirFile.ReadDir(n - len(filtered))
		filtered = append(filtered, d.filter(entries)...)
		if err != nil {
			if len(filtered) > 0 && errors.Is(err, io.EOF) {
				return filtered, nil
			}
			return filtered, err
		}
		if len(entries) == 0 {
			break
		}
	}
	return filtered, nil
}

func (d *protectedDir) filter(entries []fs.DirEntry) []fs.DirEntry {
	filtered := entries[:0]
	for _, entry := range entries {
		if d.fs.isBlockedEntry(filepath.Join(d.dirPath, entry.Name()), entry) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func protectedFileHandler(handler http.Handler, blockedPath string, serverRoot string) http.Handler {
	rootPath := canonicalPath(serverRoot)
	blockedPath = canonicalPath(blockedPath)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := path.Clean("/" + r.URL.Path)
		relativePath := strings.TrimPrefix(cleanPath, "/")
		requestedPath := filepath.Clean(filepath.Join(rootPath, filepath.FromSlash(relativePath)))
		if !pathWithin(rootPath, requestedPath) {
			http.NotFound(w, r)
			return
		}

		if blockedPath != "" && samePath(requestedPath, blockedPath) {
			http.NotFound(w, r)
			return
		}

		if resolvedPath, err := filepath.EvalSymlinks(requestedPath); err == nil {
			resolvedPath = canonicalPath(resolvedPath)
			if !pathWithin(rootPath, resolvedPath) || (blockedPath != "" && samePath(resolvedPath, blockedPath)) {
				http.NotFound(w, r)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
}

func NewServer(config *Config) (*Server, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	cfg := *config
	return &Server{config: &cfg}, nil
}

func (s *Server) Run(ctx context.Context) error {
	if s == nil || s.config == nil {
		return errors.New("server or config is nil")
	}
	if ctx == nil {
		return errors.New("context is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	rootPath, err := filepath.Abs(s.config.Dir)
	if err != nil {
		return fmt.Errorf("unable to resolve directory %s: %w", s.config.Dir, err)
	}
	rootPath, err = filepath.EvalSymlinks(rootPath)
	if err != nil {
		return fmt.Errorf("unable to resolve directory %s: %w", s.config.Dir, err)
	}
	info, err := os.Stat(rootPath)
	if err != nil {
		return fmt.Errorf("unable to access directory %s: %w", rootPath, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("serving path %s is not a directory", rootPath)
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return fmt.Errorf("unable to open serving directory %s: %w", rootPath, err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			log.Printf("serving directory close error: %v", err)
		}
	}()

	log.Println("Serving", rootPath)

	// Reserve all ports before TLS setup can write certificate files.
	var lc net.ListenConfig
	var httpListener net.Listener
	var tlsListener net.Listener
	if !s.config.NoHTTP {
		addr := net.JoinHostPort(s.config.Host, strconv.Itoa(s.config.Port))
		httpListener, err = lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return listenError("HTTP", s.config.Port, err)
		}
		defer func() { _ = httpListener.Close() }()
	}
	if s.config.SSLPort > 0 {
		addr := net.JoinHostPort(s.config.effectiveSSLHost(), strconv.Itoa(s.config.SSLPort))
		tlsListener, err = lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return listenError("HTTPS", s.config.SSLPort, err)
		}
		defer func() { _ = tlsListener.Close() }()
	}

	var tlsConfig *tls.Config
	if s.config.SSLPort > 0 {
		tlsConfig, err = s.loadTLSConfig()
		if err != nil {
			return err
		}
	}

	var blockedPath string
	var blockedInfo os.FileInfo
	if s.config.SSLKey != "" {
		keyPath, err := filepath.Abs(s.config.SSLKey)
		if err != nil {
			return fmt.Errorf("unable to resolve SSL key path %s: %w", s.config.SSLKey, err)
		}
		blockedPath = canonicalPath(keyPath)
		blockedInfo, err = os.Stat(blockedPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unable to inspect SSL key: %w", err)
		}
	}

	// os.Root ensures every file open stays beneath rootPath, including when a
	// symlink changes between request validation and the actual file open.
	baseHandler := http.FileServerFS(protectedFS{FS: root.FS(), rootPath: rootPath, blockedPath: blockedPath, blockedInfo: blockedInfo})
	handler := protectedFileHandler(baseHandler, blockedPath, rootPath)

	var wg sync.WaitGroup
	serveResult := make(chan error, 2)
	var httpServer *http.Server
	var tlsServer *http.Server

	if httpListener != nil {
		httpServer = newHTTPServer(httpListener.Addr().String(), handler, nil)
		log.Printf("HTTP listening on %s", formatListenTarget("http", httpServer.Addr))
	}
	if tlsListener != nil {
		tlsServer = newHTTPServer(tlsListener.Addr().String(), handler, tlsConfig)
		log.Printf("HTTPS listening on %s", formatListenTarget("https", tlsServer.Addr))
	}
	s.setServers(httpServer, tlsServer)
	defer s.clearServers()

	serve := func(server *http.Server, listener net.Listener, protocol string, secure bool) {
		wg.Go(func() {
			var err error
			if secure {
				err = server.ServeTLS(listener, "", "")
			} else {
				err = server.Serve(listener)
			}
			if errors.Is(err, http.ErrServerClosed) {
				serveResult <- nil
				return
			}
			serveResult <- fmt.Errorf("%s server error: %w", protocol, err)
		})
	}
	if httpServer != nil {
		serve(httpServer, httpListener, "HTTP", false)
	}
	if tlsServer != nil {
		serve(tlsServer, tlsListener, "HTTPS", true)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-serveResult:
	}

	log.Println("Shutting down servers...")
	s.Shutdown()
	wg.Wait()
	log.Println("Done - exiting")
	return runErr
}

func formatListenTarget(scheme, addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	formatURL := func(h string) string {
		defaultPort := (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
		if defaultPort {
			if strings.Contains(h, ":") {
				return fmt.Sprintf("%s://[%s]", scheme, h)
			}
			return fmt.Sprintf("%s://%s", scheme, h)
		}
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h, port))
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil && ip.IsUnspecified() {
		return fmt.Sprintf("%s (%s)", addr, formatURL("localhost"))
	}
	return formatURL(host)
}

func listenError(protocol string, port int, err error) error {
	if port > 0 && port < 1024 && errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%s listener error: %w (privileged port %d requires elevated permissions; try -local or an unprivileged port)", protocol, err, port)
	}
	return fmt.Errorf("%s listener error: %w", protocol, err)
}

func newHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    1 << 20,
	}
}

func fileExists(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory", path)
	}
	return true, nil
}

func writeExclusiveFile(path string, data []byte, perm os.FileMode) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()

	written, err := file.Write(data)
	if err != nil {
		return err
	}
	if written != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func canonicalPath(p string) string {
	if p == "" {
		return ""
	}
	if absolute, err := filepath.Abs(p); err == nil {
		p = absolute
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	} else if resolvedDir, dirErr := filepath.EvalSymlinks(filepath.Dir(p)); dirErr == nil {
		p = filepath.Join(resolvedDir, filepath.Base(p))
	}
	return filepath.Clean(p)
}

func pathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

func samePath(first, second string) bool {
	return first != "" && second != "" && canonicalPath(first) == canonicalPath(second)
}

func (s *Server) loadTLSConfig() (*tls.Config, error) {
	certPath, err := filepath.Abs(s.config.SSLCert)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve SSL certificate path %s: %w", s.config.SSLCert, err)
	}
	keyPath, err := filepath.Abs(s.config.SSLKey)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve SSL key path %s: %w", s.config.SSLKey, err)
	}

	certExists, err := fileExists(certPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("unable to access SSL certificate %s: %w", certPath, err)
	}
	keyExists, err := fileExists(keyPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("unable to access SSL key %s: %w", keyPath, err)
	}
	if certExists != keyExists {
		return nil, fmt.Errorf("SSL certificate and key must both exist (cert: %s, key: %s)", certPath, keyPath)
	}

	if certExists {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load SSL certificates: %w", err)
		}
		log.Printf("Using SSL certificate %s and key %s", certPath, keyPath)
		return newTLSConfig(cert), nil
	}

	log.Println("Generating self-signed certificate...")
	certPEM, keyPEM, err := generateSelfSignedCert(s.config.effectiveSSLHost())
	if err != nil {
		return nil, fmt.Errorf("failed to generate self-signed certificate: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse generated certificate: %w", err)
	}

	if s.config.SaveKeys {
		if err := writeExclusiveFile(certPath, certPEM, 0644); err != nil {
			return nil, fmt.Errorf("failed to save certificate to %s: %w", certPath, err)
		}
		if err := writeExclusiveFile(keyPath, keyPEM, 0600); err != nil {
			_ = os.Remove(certPath)
			return nil, fmt.Errorf("failed to save key to %s: %w", keyPath, err)
		}
		log.Printf("Saved certificate to %s", certPath)
		log.Printf("Saved key to %s", keyPath)
	}

	return newTLSConfig(cert), nil
}

func newTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
}

func (s *Server) setServers(httpServer, tlsServer *http.Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.httpServer = httpServer
	s.tlsServer = tlsServer
}

func (s *Server) clearServers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.httpServer = nil
	s.tlsServer = nil
}

func (s *Server) serverAddress(secure bool) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if secure {
		if s.tlsServer == nil {
			return ""
		}
		return s.tlsServer.Addr
	}
	if s.httpServer == nil {
		return ""
	}
	return s.httpServer.Addr
}

func (s *Server) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), serverShutdownLimit)
	defer cancel()

	s.mu.RLock()
	httpServer := s.httpServer
	tlsServer := s.tlsServer
	s.mu.RUnlock()

	var wg sync.WaitGroup
	shutdown := func(server *http.Server, protocol string) {
		if server == nil {
			return
		}
		wg.Go(func() {
			if err := server.Shutdown(ctx); err != nil {
				log.Printf("%s server shutdown error: %v", protocol, err)
			}
		})
	}
	shutdown(httpServer, "HTTP")
	shutdown(tlsServer, "HTTPS")
	wg.Wait()
}

func main() {
	os.Exit(runMain(os.Args[1:], os.Stdout, os.Stderr))
}

func runMain(args []string, stdout, stderr io.Writer) int {
	config := DefaultConfig()
	if err := config.parseFlags(args, stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "gomoose: %v\nRun 'gomoose -help' for usage.\n", err)
		return 2
	}

	if config.Version {
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	}

	server, err := NewServer(config)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "gomoose: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx); err != nil {
		log.Println(err)
		return 1
	}
	return 0
}
