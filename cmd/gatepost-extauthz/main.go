package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	src "github.com/BlackDark/gatepost/src"
)

func main() {
	configPath := configFilePath()

	trustedProxies, err := parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatepost-extauthz: invalid TRUSTED_PROXIES: %v\n", err)
		os.Exit(1)
	}
	if len(trustedProxies) == 0 {
		fmt.Println("gatepost-extauthz: WARNING: TRUSTED_PROXIES is unset - X-Forwarded-* headers will not be trusted from any source, all HTTP-mode requests will be treated as their own literal request (no path/method rewriting)")
	}

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":9002"
	}

	ctx := context.Background()
	router := newHostRouter()
	factory := handlerFactory(src.New)
	var reloadMu sync.Mutex

	if err := reloadFromFile(ctx, router, configPath, http.HandlerFunc(allowRequest), factory); err != nil {
		fmt.Fprintf(os.Stderr, "gatepost-extauthz: config error: %v\n", err)
		os.Exit(1)
	}

	// Lets an operator check the Host -> client routing without guessing from a 403.
	if startupCfg, err := parseMultiConfigFile(configPath); err == nil {
		for _, c := range startupCfg.Clients {
			fmt.Printf("gatepost-extauthz: client %q serving host(s) %v\n", c.ID, c.Hosts)
		}
	}

	reload := func() {
		doReload(ctx, &reloadMu, router, configPath, http.HandlerFunc(allowRequest), factory)
	}
	go watchConfig(ctx, configPath, parseSecretWatchDirs(os.Getenv("SECRET_WATCH_DIRS")), reload)
	go watchSIGHUP(ctx, reload)

	grpcAddr := os.Getenv("GRPC_LISTEN_ADDR")
	if grpcAddr != "" {
		go func() {
			fmt.Printf("gatepost-extauthz (grpc) listening on %s\n", grpcAddr)
			if err := runGRPCServer(grpcAddr, router); err != nil {
				fmt.Fprintf(os.Stderr, "gatepost-extauthz: grpc: %v\n", err)
				os.Exit(1)
			}
		}()
	}

	fmt.Println("gatepost-extauthz: multi-client Host routing — restrict ingress to the gateway (NetworkPolicy); set TRUSTED_PROXIES narrowly for HTTP mode")
	fmt.Printf("gatepost-extauthz listening on %s\n", listenAddr)
	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           forwardedRequest(trustedProxies, router),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := httpServer.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "gatepost-extauthz: %v\n", err)
		os.Exit(1)
	}
}

// allowRequest is the terminal handler: reaching it means Gatepost lets the
// request through. gRPC mode gets the forwarded headers separately from the
// response headers. HTTP mode has only one header set for both.
func allowRequest(rw http.ResponseWriter, req *http.Request) {
	if verdict, ok := req.Context().Value(allowVerdictKey{}).(*allowVerdict); ok {
		verdict.upstreamHeaders = req.Header.Clone()
		return
	}
	for name, values := range req.Header {
		for _, v := range values {
			rw.Header().Add(name, v)
		}
	}
	rw.WriteHeader(http.StatusOK)
}

// forwardedRequest rewrites the request from the X-Forwarded-Method/Proto/Host/Uri
// headers of Traefik forwardAuth and similar. They are honoured only from a
// trusted peer: otherwise anyone reaching the listener could claim to be
// /oidc/callback (same class as CVE-2026-40575 in oauth2-proxy). With no
// trusted proxies the request is processed as received.
func forwardedRequest(trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if !peerIsTrusted(req.RemoteAddr, trustedProxies) {
			next.ServeHTTP(rw, req)
			return
		}

		if method := req.Header.Get("X-Forwarded-Method"); method != "" {
			req.Method = method
		}

		uri := req.Header.Get("X-Forwarded-Uri")
		if uri == "" {
			uri = req.URL.RequestURI()
		}
		parsedURI, err := url.ParseRequestURI(uri)
		if err != nil {
			http.Error(rw, "invalid X-Forwarded-Uri", http.StatusBadRequest)
			return
		}

		// Take the rightmost entry, appended by the closest (trusted) hop.
		if host := lastForwardedValue(req.Header.Get("X-Forwarded-Host")); host != "" {
			req.Host = host
			parsedURI.Host = host
		}
		if proto := lastForwardedValue(req.Header.Get("X-Forwarded-Proto")); proto != "" && validForwardedProto(proto) {
			parsedURI.Scheme = proto
			switch proto {
			case "https", "wss":
				if req.TLS == nil {
					req.TLS = &tls.ConnectionState{}
				}
			case "http", "ws":
				req.TLS = nil
			}
		}

		req.URL = parsedURI
		req.RequestURI = uri

		next.ServeHTTP(rw, req)
	})
}

// Rightmost entry of a comma-separated header, "" if blank.
func lastForwardedValue(value string) string {
	if index := strings.LastIndex(value, ","); index >= 0 {
		value = value[index+1:]
	}

	return strings.TrimSpace(value)
}

// An arbitrary scheme would otherwise end up in absolute URLs we emit.
func validForwardedProto(proto string) bool {
	switch proto {
	case "http", "https", "ws", "wss":
		return true
	default:
		return false
	}
}

func peerIsTrusted(remoteAddr string, trustedProxies []*net.IPNet) bool {
	if len(trustedProxies) == 0 {
		return false
	}

	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr // RemoteAddr without a port, e.g. in some test contexts
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// parseTrustedProxies parses a comma-separated list of IPs or CIDR ranges
// from TRUSTED_PROXIES. A bare IP is treated as a /32 (or /128 for IPv6).
func parseTrustedProxies(value string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP or CIDR: %q", entry)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			entry = fmt.Sprintf("%s/%d", entry, bits)
		}

		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid IP or CIDR: %q: %w", entry, err)
		}
		nets = append(nets, n)
	}
	return nets, nil
}
