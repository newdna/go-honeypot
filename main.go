/* Command honeypot is low interaction HTTPS/HTTPS honeypot that logs every request (every ClientHello) as one JSON object per line */

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type config struct {
	httpAddr		string
	httpsAddr		string
	logDir			string
	certDir			string
	maxLogMB		int
	maxLogFiles		int
	maxConns		int
	maxBody			int64
	serverName 		string // CN/SAN of the self-signed cert
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v:= os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
		log.Printf("ignoring invalid %s=%q", key, v)
	}
	return def
}

func loadConfig() config {
	return config{
		httpAddr:		env("HP_HTTP_ADDR", ":8080"),
		httpsAddr:		env("HP_HTTPS_ADDR", ":8443"),
		logDir:			env("HP_LOG_DIR", "/data/logs"),
		certDir: 		env("HP_CERT_DIR", "/data/certs"),
		maxLogMB:		envInt("HP_MAX_LOG_MB", 100),
		maxLogFiles:	envInt("HP_MAX_LOG_FILES", 10),
		maxConns:		envInt("HP_MAX_CONNS", 512),
		maxBody: 		int64(envInt("HP_MAX_BODY_KB", 64)) * 1024,
		serverName: 	env("HP_SERVER_NAME", "localhost"),
	}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:			h,
		ReadHeaderTimeout: 	10 * time.Second,
		ReadTimeout: 		30 * time.Second,
		WriteTimeout:		30 * time.Second,
		IdleTimeout:		60 * time.Second,
		MaxHeaderBytes:		32 << 10, 

		// Scanners produce endless handshake/protocol errors; don't spam stderr.
		ErrorLog: log.New(discard{}, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				c = tc.NetConn()
			}
			if rc, ok := c.(*recordingConn); ok {
				ctx = context.WithValue(ctx, connKey{}, rc)
			}
			return ctx
		},
	}
}

type discard struct{}
func (discard) Write(p []byte) (int, error) { return len(p), nil }
	

	
