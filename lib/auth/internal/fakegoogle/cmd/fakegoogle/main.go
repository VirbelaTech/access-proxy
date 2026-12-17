/*
 * Teleport
 * Copyright (C) 2023  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// Command fakegoogle serves the fake Google identity provider for end-to-end
// tests of the OSS OIDC login. With -tls-host it serves HTTPS with a
// generated self-signed certificate (written to -cert-out), so it can pose as
// https://accounts.google.com for a Teleport instance that trusts that cert.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gravitational/teleport/lib/auth/internal/fakegoogle"
)

func main() {
	addr := flag.String("addr", ":443", "listen address")
	issuer := flag.String("issuer", "https://accounts.google.com", "issuer URL")
	clientID := flag.String("client-id", "fake-client.apps.googleusercontent.com", "OAuth client ID")
	clientSecret := flag.String("client-secret", "fake-secret", "OAuth client secret")
	tlsHosts := flag.String("tls-host", "", "comma-separated DNS names for a self-signed certificate (empty: plain HTTP)")
	certOut := flag.String("cert-out", "", "where to write the self-signed certificate (PEM)")
	saOut := flag.String("sa-out", "", "where to write the service account key file (JSON)")
	flag.Parse()

	fg, err := fakegoogle.New(*clientID, *clientSecret)
	if err != nil {
		log.Fatal(err)
	}
	fg.SetIssuer(*issuer)

	if *saOut != "" {
		data, err := fg.ServiceAccountJSON()
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*saOut, data, 0o600); err != nil {
			log.Fatal(err)
		}
	}

	fgHandler := fg.Handler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		fgHandler.ServeHTTP(w, r)
	})
	server := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	if *tlsHosts == "" {
		log.Printf("fake Google (HTTP) on %s, issuer %s", *addr, *issuer)
		log.Fatal(server.ListenAndServe())
	}

	cert, certPEM, err := selfSigned(strings.Split(*tlsHosts, ","))
	if err != nil {
		log.Fatal(err)
	}
	if *certOut != "" {
		if err := os.WriteFile(*certOut, certPEM, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	log.Printf("fake Google (HTTPS %s) on %s, issuer %s", *tlsHosts, *addr, *issuer)
	log.Fatal(server.ListenAndServeTLS("", ""))
}

// selfSigned creates a self-signed CA certificate valid for the given names.
func selfSigned(hosts []string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: hosts[0], Organization: []string{"Fake Google (tests only)"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certPEM, err
}
