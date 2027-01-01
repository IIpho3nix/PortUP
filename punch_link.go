package main

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const secretSize = 16

type Broker struct {
	URL      string
	Username string
	Password string
}

type Keys struct {
	topic  string
	signal []byte
	punch  []byte
}

var defaultPorts = map[string]string{
	"mqtt":  "1883",
	"mqtts": "8883",
	"ws":    "80",
	"wss":   "443",
}

func parseBroker(raw string) (Broker, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Broker{}, errors.New("invalid broker URL")
	}

	switch u.Scheme {
	case "tcp":
		u.Scheme = "mqtt"
	case "ssl", "tls":
		u.Scheme = "mqtts"
	}

	port, ok := defaultPorts[u.Scheme]
	if !ok || u.Hostname() == "" {
		return Broker{}, errors.New("invalid broker URL, expected mqtt://, mqtts://, ws:// or wss://")
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}

	b := Broker{}
	if u.User != nil {
		b.Username = u.User.Username()
		b.Password, _ = u.User.Password()
		u.User = nil
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	b.URL = u.String()
	return b, nil
}

func parseLink(raw string) (Broker, []byte, error) {
	i := strings.LastIndex(raw, "/")
	if i < 0 {
		return Broker{}, nil, errors.New("invalid link, expected <broker>/<code>")
	}
	secret, err := base64.RawURLEncoding.DecodeString(raw[i+1:])
	if err != nil || len(secret) != secretSize {
		return Broker{}, nil, errors.New("invalid code in link, make sure you copied all of it")
	}
	b, err := parseBroker(raw[:i])
	return b, secret, err
}

func formatLink(b Broker, secret []byte) string {
	return b.URL + "/" + base64.RawURLEncoding.EncodeToString(secret)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func deriveKeys(secret []byte) (Keys, error) {
	topic, err := hkdf.Key(sha256.New, secret, nil, "portup v1 topic", 16)
	if err != nil {
		return Keys{}, err
	}
	signal, err := hkdf.Key(sha256.New, secret, nil, "portup v1 signal", chacha20poly1305.KeySize)
	if err != nil {
		return Keys{}, err
	}
	punch, err := hkdf.Key(sha256.New, secret, nil, "portup v1 punch", 32)
	if err != nil {
		return Keys{}, err
	}
	return Keys{topic: "portup/" + hex.EncodeToString(topic), signal: signal, punch: punch}, nil
}

func (k Keys) hostTopic() string {
	return k.topic + "/host"
}

func (k Keys) clientTopic(id string) string {
	return k.topic + "/client/" + id
}

func (k Keys) seal(topic string, v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(k.signal)
	if err != nil {
		return nil, err
	}
	nonce := randomBytes(aead.NonceSize())
	return aead.Seal(nonce, nonce, plain, []byte(topic)), nil
}

func (k Keys) open(topic string, data []byte, v any) error {
	aead, err := chacha20poly1305.NewX(k.signal)
	if err != nil {
		return err
	}
	if len(data) < aead.NonceSize() {
		return errors.New("message too short")
	}
	n := aead.NonceSize()
	plain, err := aead.Open(nil, data[:n], data[n:], []byte(topic))
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	return json.Unmarshal(plain, v)
}

func (k Keys) punchTag(role, kind byte, session sessionID) []byte {
	mac := hmac.New(sha256.New, k.punch)
	mac.Write([]byte{role, kind})
	mac.Write(session[:])
	return mac.Sum(nil)[:16]
}

func (k Keys) punchPacket(role, kind byte, session sessionID) []byte {
	msg := make([]byte, 0, punchSize)
	msg = append(msg, punchMagic, kind)
	msg = append(msg, session[:]...)
	return append(msg, k.punchTag(role, kind, session)...)
}

func (k Keys) parsePunch(role byte, b []byte) (byte, sessionID, bool) {
	var session sessionID
	if len(b) != punchSize || b[0] != punchMagic {
		return 0, session, false
	}
	copy(session[:], b[2:10])
	peer := byte(roleHost)
	if role == roleHost {
		peer = roleClient
	}
	return b[1], session, hmac.Equal(b[10:], k.punchTag(peer, b[1], session))
}
