package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	refreshInterval = 20 * time.Second
	sessionLifetime = time.Minute
	maxSessions     = 64
	maxFlows        = 1024
	hostFlowIdle    = 3 * time.Minute
	dialTimeout     = 5 * time.Second
)

type hostSession struct {
	offer   Offer
	answer  Answer
	addrs   []netip.AddrPort
	created time.Time
	done    context.CancelFunc
}

type hostPeer struct {
	conn *quic.Conn
	num  int
}

type PunchHost struct {
	protocol string
	force    bool
	target   string
	keys     Keys
	fp       []byte
	sock     *Socket
	sig      *Signaler
	tls      *tls.Config

	mu       sync.Mutex
	endpoint Endpoint
	sessions map[sessionID]*hostSession
	peers    map[string]*hostPeer
	numbers  map[string]int
}

func runPunchHost(ctx context.Context, opts punchOptions, protocol, target string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	broker, err := parseBroker(opts.broker)
	if err != nil {
		return err
	}

	secret := randomBytes(secretSize)
	keys, err := deriveKeys(secret)
	if err != nil {
		return err
	}
	cert, fp, err := newIdentity()
	if err != nil {
		return err
	}

	if protocol == "tcp" {
		if c, err := net.DialTimeout("tcp", target, time.Second); err != nil {
			logger.Warnf("Nothing is listening on %s.", target)
		} else {
			c.Close()
		}
	}

	h := &PunchHost{
		protocol: protocol,
		force:    opts.force,
		target:   target,
		keys:     keys,
		fp:       fp,
		sessions: map[sessionID]*hostSession{},
		peers:    map[string]*hostPeer{},
		numbers:  map[string]int{},
	}
	h.sock, err = newSocket(keys, roleHost, h.onPunch)
	if err != nil {
		return err
	}
	defer h.sock.close()

	h.tls = hostTLS(cert, h.allowed)
	listener, err := h.sock.tr.Listen(h.tls, quicConfig())
	if err != nil {
		return err
	}

	logger.Info("Discovering public address...")
	h.refresh(ctx, opts.stun)
	if ctx.Err() != nil {
		return nil
	}
	if e := h.current(); !e.Public.IsValid() {
		logger.Warn("No STUN server replied, PortUP may not work.")
	} else if e.Strict {
		logger.Warn("Strict NAT detected, PortUP may not work.")
	}

	logger.Info("Connecting to broker...")
	sigReady := make(chan struct{})
	h.sig, err = dialSignaler(ctx, broker, keys, keys.hostTopic(), func(b []byte) {
		select {
		case <-sigReady:
			h.onOffer(ctx, b)
		case <-ctx.Done():
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("failed to connect to broker: %w", err)
	}
	close(sigReady)
	defer h.sig.close()

	go h.refreshLoop(ctx, opts.stun)
	go h.acceptLoop(ctx, listener)

	link := formatLink(broker, secret)
	if jsonOut {
		printJSON(punchReadyOut{Event: "ready", Protocol: protocol, Target: target, Link: link})
	} else {
		printLogo()
		fmt.Printf("Currently Sharing %s%s%s:\n", purple, target, reset)
		fmt.Printf("  PortUP connect %s%s%s\n", cyan, link, reset)
	}

	<-ctx.Done()
	h.mu.Lock()
	peers := make([]*hostPeer, 0, len(h.peers))
	for _, p := range h.peers {
		peers = append(peers, p)
	}
	h.mu.Unlock()
	for _, p := range peers {
		p.conn.CloseWithError(codeHostStopped, "host stopped")
	}
	return nil
}

func (h *PunchHost) current() Endpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.endpoint
}

func (h *PunchHost) refresh(ctx context.Context, stun []string) {
	e := h.sock.gather(ctx, resolveStun(ctx, stun))
	h.mu.Lock()
	defer h.mu.Unlock()
	if !e.Public.IsValid() && h.endpoint.Public.IsValid() {
		return
	}
	h.endpoint = e
}

func (h *PunchHost) refreshLoop(ctx context.Context, stun []string) {
	tick := time.NewTicker(refreshInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			h.refresh(ctx, stun)
		}
	}
}

func (h *PunchHost) allowed(fp []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessionFor(fp) != nil
}

func (h *PunchHost) sessionFor(fp []byte) *hostSession {
	var newest *hostSession
	for _, s := range h.sessions {
		if string(s.offer.Fingerprint) == string(fp) && (newest == nil || s.created.After(newest.created)) {
			newest = s
		}
	}
	return newest
}

func (h *PunchHost) onOffer(ctx context.Context, data []byte) {
	var offer Offer
	if h.keys.open(h.keys.hostTopic(), data, &offer) != nil || len(offer.Fingerprint) != 32 {
		return
	}

	h.mu.Lock()
	for id, s := range h.sessions {
		if time.Since(s.created) > sessionLifetime {
			s.done()
			delete(h.sessions, id)
		}
	}
	if s, known := h.sessions[offer.Session]; known {
		h.mu.Unlock()
		h.answer(s)
		return
	}
	if len(h.sessions) >= maxSessions {
		h.mu.Unlock()
		logger.Warn("Too many clients connecting at once.")
		return
	}
	sctx, done := context.WithTimeout(ctx, punchTimeout)
	s := &hostSession{
		offer:   offer,
		addrs:   usableAddrs(offer.Addrs),
		created: time.Now(),
		done:    done,
		answer: Answer{
			Session:     offer.Session,
			Addrs:       h.endpoint.Addrs,
			Fingerprint: h.fp,
			Strict:      h.endpoint.Strict,
			Protocol:    h.protocol,
			Force:       h.force || offer.Force,
		},
	}
	h.sessions[offer.Session] = s
	h.mu.Unlock()

	go h.punch(sctx, s)
	if s.answer.Force && offer.Strict != s.answer.Strict {
		if offer.Strict {
			go spray(sctx, h.sock, offer.Session, publicV4(offer.Addrs))
		} else {
			go h.runSwarm(sctx, s)
		}
	}
	h.answer(s)
}

func (h *PunchHost) answer(s *hostSession) {
	if err := h.sig.send(h.keys.clientTopic(topicID(s.offer.Client)), s.answer); err != nil {
		logger.Warnf("Failed to answer a client: %v", err)
	}
}

func (h *PunchHost) runSwarm(ctx context.Context, s *hostSession) {
	sw := openSwarm(h.keys, roleHost, s.offer.Session)
	defer sw.close()
	go sw.ping(ctx, publicV4(s.offer.Addrs))
	for promoted := 0; promoted < maxPromoted; {
		select {
		case <-ctx.Done():
			return
		case hit := <-sw.hits:
			if hit.conn.detached {
				continue
			}
			promoted++
			sock := sw.detach(hit.conn, h.onPunch)
			listener, err := sock.tr.Listen(h.tls, quicConfig())
			if err != nil {
				sock.close()
				continue
			}
			sock.sendPunch(punchPong, s.offer.Session, hit.from)
			go h.acceptOne(sock, listener)
		}
	}
	<-ctx.Done()
}

func (h *PunchHost) acceptOne(sock *Socket, l *quic.Listener) {
	defer sock.close()
	ctx, cancel := context.WithTimeout(context.Background(), punchTimeout)
	defer cancel()
	if conn, err := l.Accept(ctx); err == nil {
		h.serve(conn)
	}
}

func (h *PunchHost) punch(ctx context.Context, s *hostSession) {
	defer s.done()
	tick := time.NewTicker(punchInterval)
	defer tick.Stop()
	for {
		h.mu.Lock()
		addrs := slices.Clone(s.addrs)
		h.mu.Unlock()
		for _, a := range addrs {
			h.sock.sendPunch(punchPing, s.offer.Session, a)
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				logger.Warn("Client failed to connect.")
			}
			return
		case <-tick.C:
		}
	}
}

func (h *PunchHost) onPunch(kind byte, id sessionID, from netip.AddrPort) {
	h.mu.Lock()
	s := h.sessions[id]
	if s == nil {
		h.mu.Unlock()
		return
	}
	if !slices.Contains(s.addrs, from) && len(s.addrs) < 2*maxCandidates {
		s.addrs = append(s.addrs, from)
	}
	h.mu.Unlock()
	if kind == punchPing {
		h.sock.sendPunch(punchPong, id, from)
	}
}

func (h *PunchHost) acceptLoop(ctx context.Context, l *quic.Listener) {
	for {
		conn, err := l.Accept(ctx)
		if err != nil {
			if ctx.Err() == nil {
				logger.Errorf("Stopped accepting clients: %v", err)
			}
			return
		}
		go h.serve(conn)
	}
}

func (h *PunchHost) serve(conn *quic.Conn) {
	fp := string(peerFingerprint(conn.ConnectionState().TLS))

	h.mu.Lock()
	if s := h.sessionFor([]byte(fp)); s != nil {
		s.done()
	}
	old := h.peers[fp]
	if h.numbers[fp] == 0 {
		h.numbers[fp] = len(h.numbers) + 1
	}
	peer := &hostPeer{conn: conn, num: h.numbers[fp]}
	h.peers[fp] = peer
	h.mu.Unlock()

	if old != nil {
		old.conn.CloseWithError(codeReplaced, "replaced")
	}

	addr := displayAddr(conn.RemoteAddr())
	logger.Infof("Client connected: %s", addr)
	if jsonOut {
		printJSON(punchPeerOut{Event: "client_connected", Client: peer.num, Address: addr})
	}

	if h.protocol == "udp" {
		h.serveUDP(conn)
	} else {
		h.serveTCP(conn)
	}
	<-conn.Context().Done()

	h.mu.Lock()
	replaced := h.peers[fp] != peer
	if !replaced {
		delete(h.peers, fp)
	}
	h.mu.Unlock()
	if replaced {
		return
	}
	logger.Infof("Client disconnected: %s", addr)
	if jsonOut {
		printJSON(punchPeerOut{Event: "client_disconnected", Client: peer.num, Address: addr})
	}
}

func (h *PunchHost) serveTCP(conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go h.serveStream(conn.Context(), stream)
	}
}

func (h *PunchHost) serveStream(ctx context.Context, stream *quic.Stream) {
	hello := make([]byte, 1)
	if _, err := io.ReadFull(stream, hello); err != nil || hello[0] != streamHello {
		stream.CancelRead(streamAborted)
		stream.CancelWrite(streamAborted)
		return
	}
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", h.target)
	if err != nil {
		if ctx.Err() == nil {
			logger.Warnf("Failed to reach %s: %v", h.target, err)
		}
		stream.CancelRead(streamDialFailed)
		stream.CancelWrite(streamDialFailed)
		return
	}
	pipe(c.(*net.TCPConn), stream)
}

func (h *PunchHost) serveUDP(conn *quic.Conn) {
	var mu sync.Mutex
	flows := map[uint32]*net.UDPConn{}

	receivePackets(conn.Context(), conn, func(id uint32, payload []byte) {
		mu.Lock()
		defer mu.Unlock()
		c := flows[id]
		if c == nil {
			if len(flows) >= maxFlows {
				return
			}
			dialed, err := net.Dial("udp", h.target)
			if err != nil {
				logger.Warnf("Failed to reach %s: %v", h.target, err)
				return
			}
			c = dialed.(*net.UDPConn)
			flows[id] = c
			go func() {
				relayReplies(conn, c, id)
				mu.Lock()
				delete(flows, id)
				mu.Unlock()
				c.Close()
			}()
		}
		c.SetReadDeadline(time.Now().Add(hostFlowIdle))
		c.Write(payload)
	})

	mu.Lock()
	defer mu.Unlock()
	for _, c := range flows {
		c.Close()
	}
}

func relayReplies(conn *quic.Conn, c *net.UDPConn, id uint32) {
	buf := make([]byte, flowHeader+maxPacket)
	binary.BigEndian.PutUint32(buf, id)
	for {
		n, err := c.Read(buf[flowHeader:])
		if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) || conn.Context().Err() != nil {
			return
		}
		if err != nil {
			continue
		}
		c.SetReadDeadline(time.Now().Add(hostFlowIdle))
		sendPacket(conn, buf[:flowHeader+n])
	}
}
