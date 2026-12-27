// Package transport establishes TLS 1.3 machine identities. Pairing and
// application session authorization are separate from proof of possession.
package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"

	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/peer"
)

// Fingerprint validates a self-issued, self-signed Ed25519 identity. TLS itself
// proves possession of the corresponding private key during the handshake.
func Fingerprint(cs tls.ConnectionState) (string, error) {
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) != 1 {
		return "", errors.New("expected TLS 1.3 and one peer certificate")
	}
	cert := cs.PeerCertificates[0]
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
		cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", errors.New("invalid Ed25519 machine certificate")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errors.New("peer certificate outside validity period")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return "", err
	}
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(hash[:]), nil
}

func config(id identity.Identity) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{id.Certificate},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
}

// Server admits cryptographically authenticated identities to the protocol
// dispatcher. It grants no application authority: the dispatcher must require
// locally persisted trust for every non-pairing operation.
func Server(id identity.Identity) *tls.Config {
	c := config(id)
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := Fingerprint(cs)
		return err
	}
	return c
}

// Client pins a single fingerprint. A discovery claim is only an untrusted
// pairing candidate; trust is granted separately by explicit operator consent.
func Client(id identity.Identity, expected string) (*tls.Config, error) {
	if !peer.ValidFingerprint(expected) || expected == id.Fingerprint {
		return nil, errors.New("invalid remote fingerprint")
	}
	c := config(id)
	// Web PKI is not used. The custom verifier below validates certificates
	// and the exact expected public key on every handshake.
	c.InsecureSkipVerify = true
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		actual, err := Fingerprint(cs)
		if err != nil {
			return err
		}
		if actual != expected {
			return errors.New("remote machine key does not match expected fingerprint")
		}
		return nil
	}
	return c, nil
}
