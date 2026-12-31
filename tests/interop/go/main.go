// Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
// SPDX-License-Identifier: Apache-2.0

// Interop peer for run_interop_tests.py: crypto/tls restricted to ML-KEM-1024.
//
//	peer client ca.pem https://localhost:PORT/   print the body
//	peer server cert.pem key.pem ADDR            answer every request with 200
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) == 4 && os.Args[1] == "client" {
		client(os.Args[2], os.Args[3])
	} else if len(os.Args) == 5 && os.Args[1] == "server" {
		server(os.Args[2], os.Args[3], os.Args[4])
	} else {
		log.Fatal("usage: peer client CA URL | peer server CERT KEY ADDR")
	}
}

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
}

func client(ca, url string) {
	pem, err := os.ReadFile(ca)
	if err != nil {
		log.Fatal(err)
	}
	cfg := config()
	cfg.RootCAs = x509.NewCertPool()
	if !cfg.RootCAs.AppendCertsFromPEM(pem) {
		log.Fatal("no usable certificate in ", ca)
	}
	c := http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	r, err := c.Get(url)
	if err != nil {
		log.Fatal(err)
	}
	defer r.Body.Close()
	if _, err := io.Copy(os.Stdout, r.Body); err != nil {
		log.Fatal(err)
	}
}

func server(cert, key, addr string) {
	s := http.Server{
		Addr:      addr,
		TLSConfig: config(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "hello from go")
		}),
	}
	log.Fatal(s.ListenAndServeTLS(cert, key))
}
