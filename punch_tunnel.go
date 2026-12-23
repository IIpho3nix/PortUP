package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpn             = "portup/1"
	codeHostStopped  = 0x100
	codeClientLeft   = 0x101
	codeReplaced     = 0x102
	streamAborted    = 0x1
	streamDialFailed = 0x2
	streamHello      = 0x1
	flowHeader       = 4
	maxPacket        = 65535
)

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  5 * time.Second,
		MaxIdleTimeout:        15 * time.Second,
		KeepAlivePeriod:       5 * time.Second,
		MaxIncomingStreams:    4096,
		MaxIncomingUniStreams: 256,
		EnableDatagrams:       true,
	}
}

func newIdentity() (tls.Certificate, []byte, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, fingerprint(der), nil
}

func fingerprint(der []byte) []byte {
	sum := sha256.Sum256(der)
	return sum[:]
}

func peerFingerprint(cs tls.ConnectionState) []byte {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	return fingerprint(cs.PeerCertificates[0].Raw)
}

func hostTLS(cert tls.Certificate, allowed func([]byte) bool) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{alpn},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !allowed(peerFingerprint(cs)) {
				return errors.New("unknown client certificate")
			}
			return nil
		},
	}
}

func clientTLS(cert tls.Certificate, expected []byte) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{alpn},
		ServerName:         "portup",
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(expected) != sha256.Size || !bytes.Equal(peerFingerprint(cs), expected) {
				return errors.New("host certificate does not match")
			}
			return nil
		},
	}
}

func pipe(tcp *net.TCPConn, stream *quic.Stream) error {
	var once sync.Once
	var failure error
	abort := func(err error) {
		once.Do(func() {
			failure = err
			tcp.SetLinger(0)
			tcp.Close()
			stream.CancelRead(streamAborted)
			stream.CancelWrite(streamAborted)
		})
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := io.Copy(stream, tcp); err != nil {
			abort(err)
			return
		}
		stream.Close()
	})
	wg.Go(func() {
		if _, err := io.Copy(tcp, stream); err != nil {
			abort(err)
			return
		}
		tcp.CloseWrite()
	})
	wg.Wait()
	tcp.Close()
	return failure
}

func sendPacket(conn *quic.Conn, packet []byte) {
	err := conn.SendDatagram(packet)
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return
	}
	stream, err := conn.OpenUniStream()
	if err != nil {
		return
	}
	data := bytes.Clone(packet)
	go func() {
		stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := stream.Write(data); err != nil {
			stream.CancelWrite(streamAborted)
			return
		}
		stream.Close()
	}()
}

func receivePackets(ctx context.Context, conn *quic.Conn, handle func(flow uint32, payload []byte)) {
	deliver := func(b []byte) {
		if len(b) >= flowHeader {
			handle(binary.BigEndian.Uint32(b), b[flowHeader:])
		}
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			b, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			deliver(b)
		}
	})
	wg.Go(func() {
		for {
			stream, err := conn.AcceptUniStream(ctx)
			if err != nil {
				return
			}
			go func() {
				stream.SetReadDeadline(time.Now().Add(10 * time.Second))
				b, err := io.ReadAll(io.LimitReader(stream, maxPacket+flowHeader))
				if err != nil {
					stream.CancelRead(streamAborted)
					return
				}
				deliver(b)
			}()
		}
	})
	wg.Wait()
}
