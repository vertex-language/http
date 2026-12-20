// Benchmark server for the Vertex HTTP client (see ../README.md).
//
//	cd benches/server && go run . -ca /tmp/vertex-bench-ca.pem
//
// Serves HTTP/1.1 on 127.0.0.1:18080 and HTTPS (TLS 1.3 only, ALPN h2 and
// http/1.1) on 127.0.0.1:18443 with a throwaway ECDSA P-256 CA, whose
// certificate it writes to -ca so clients can trust it.
//
// With -client it instead runs Go's own net/http client over the same
// workloads, for comparison.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	blob    = bytes.Repeat([]byte("0123456789abcdef"), 10*1024*1024/16)
	chunk   = blob[:64*1024]
	jsonDoc = []byte(`{"items":[` + strings.TrimSuffix(strings.Repeat(`{"id":12345,"name":"benchmark item","ok":true},`, 22), ",") + `]}`)
)

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "12")
		w.Write([]byte("hello world\n"))
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for i := 0; i < 18; i++ {
			h.Set(fmt.Sprintf("X-Bench-Header-%02d", i), "some-reasonably-long-header-value-"+strconv.Itoa(i))
		}
		h.Set("Content-Type", "application/json")
		h.Set("Content-Length", strconv.Itoa(len(jsonDoc)))
		w.Write(jsonDoc)
	})
	mux.HandleFunc("/blob/10m", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		w.Write(blob)
	})
	mux.HandleFunc("/chunked/10m", func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		for i := 0; i < 160; i++ {
			w.Write(chunk)
			f.Flush()
		}
	})
	mux.HandleFunc("/early-hints", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Content-Length", "6")
		w.Write([]byte("final\n"))
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		body := strconv.FormatInt(n, 10)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write([]byte(body))
	})
	return mux
}

func makeCerts(caPath string) tls.Certificate {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Vertex Bench CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDer)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}), 0o644); err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDer}, PrivateKey: leafKey}
}

func serve(caPath string) {
	cert := makeCerts(caPath)
	go func() {
		srv := &http.Server{Addr: "127.0.0.1:18080", Handler: handler()}
		log.Fatal(srv.ListenAndServe())
	}()
	srv := &http.Server{
		Addr:    "127.0.0.1:18443",
		Handler: handler(),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
	log.Printf("serving http://127.0.0.1:18080 and https://127.0.0.1:18443 (CA in %s)", caPath)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// --- Go client, for comparison ---

func goClient(caPath string, keepAlive bool) *http.Client {
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		log.Fatal(err)
	}
	pool.AppendCertsFromPEM(pemBytes)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}},
		DisableKeepAlives:   !keepAlive,
		MaxIdleConnsPerHost: 64,
		ForceAttemptHTTP2:   false,
	}
	return &http.Client{Transport: tr}
}

func reqPerSec(c *http.Client, url string, n, par int) float64 {
	var wg sync.WaitGroup
	start := time.Now()
	for p := 0; p < par; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n/par; i++ {
				res, err := c.Get(url)
				if err != nil {
					log.Fatal(err)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
		}()
	}
	wg.Wait()
	return float64(n) / time.Since(start).Seconds()
}

func mbPerSec(c *http.Client, method, url string, body []byte, n int) float64 {
	var total int64
	start := time.Now()
	for i := 0; i < n; i++ {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
			total += int64(len(body))
		}
		req, _ := http.NewRequest(method, url, r)
		res, err := c.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if body == nil {
			total += int64(len(b))
		}
	}
	return float64(total) / 1e6 / time.Since(start).Seconds()
}

func runClient(caPath string) {
	ka := goClient(caPath, true)
	fresh := goClient(caPath, false)
	const h, s = "http://127.0.0.1:18080", "https://localhost:18443"
	echo := blob[:1024*1024]
	fmt.Printf("%-34s %12.0f req/s\n", "http small seq", reqPerSec(ka, h+"/small", 20000, 1))
	fmt.Printf("%-34s %12.0f req/s\n", "http small x16", reqPerSec(ka, h+"/small", 64000, 16))
	fmt.Printf("%-34s %12.0f req/s\n", "http headers seq", reqPerSec(ka, h+"/headers", 20000, 1))
	fmt.Printf("%-34s %12.0f MB/s\n", "http blob 10m", mbPerSec(ka, "GET", h+"/blob/10m", nil, 50))
	fmt.Printf("%-34s %12.0f MB/s\n", "http chunked 10m", mbPerSec(ka, "GET", h+"/chunked/10m", nil, 50))
	fmt.Printf("%-34s %12.0f MB/s\n", "http echo 1m", mbPerSec(ka, "POST", h+"/echo", echo, 200))
	fmt.Printf("%-34s %12.0f req/s\n", "https small seq (reused)", reqPerSec(ka, s+"/small", 10000, 1))
	fmt.Printf("%-34s %12.0f req/s\n", "https small seq (fresh)", reqPerSec(fresh, s+"/small", 500, 1))
	fmt.Printf("%-34s %12.0f req/s\n", "https small x16", reqPerSec(ka, s+"/small", 32000, 16))
	fmt.Printf("%-34s %12.1f MB/s\n", "https blob 10m", mbPerSec(ka, "GET", s+"/blob/10m", nil, 20))
	fmt.Printf("%-34s %12.1f MB/s\n", "https echo 1m", mbPerSec(ka, "POST", s+"/echo", echo, 50))
}

func main() {
	caPath := flag.String("ca", os.TempDir()+"/vertex-bench-ca.pem", "where to write (server) or read (client) the CA certificate")
	client := flag.Bool("client", false, "run Go's client against a running server instead of serving")
	flag.Parse()
	if *client {
		runClient(*caPath)
	} else {
		serve(*caPath)
	}
}
