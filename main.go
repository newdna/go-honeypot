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
	
	return def
}
	
