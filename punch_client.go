package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	offerInterval  = 2 * time.Second
	offerTimeout   = 8 * time.Second
	firstAttempts  = 2
	maxBackoff     = 30 * time.Second
	tunnelWait     = 20 * time.Second
	clientFlowIdle = 3 * time.Minute
)

var errNoAnswer = errors.New("host did not respond")

type punchError struct {
	local, remote, hopeless bool
}

func (e punchError) Error() string {
	msg := "hole punching failed"
	hint := ""
	if e.hopeless {
		hint = ", try --force"
	}
	switch {
	case e.local && e.remote:
		return msg + ", strict NAT on both sides"
	case e.local:
		return msg + ", strict NAT on this side" + hint
	case e.remote:
		return msg + ", strict NAT on the host side" + hint
	}
	return msg
}

type PunchClient struct {
	stun  []string
	force bool
	keys  Keys
	id    sessionID
	cert  tls.Certificate
	fp    []byte
	sig   *Signaler

	mu      sync.Mutex
	session sessionID
	answers chan Answer

	tunnel tunnelHolder
	udp    *udpProxy
}

type tunnel struct {
	conn   *quic.Conn
	sock   *Socket
	answer Answer
}

func (t *tunnel) close() {
	t.conn.CloseWithError(codeClientLeft, "client left")
	t.sock.close()
}

type tunnelHolder struct {
	mu    sync.Mutex
	conn  *quic.Conn
	ready chan struct{}
}

func (h *tunnelHolder) set(conn *quic.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ready == nil {
		h.ready = make(chan struct{})
	}
	if h.conn == nil && conn != nil {
		close(h.ready)
	}
	if h.conn != nil && conn == nil {
		h.ready = make(chan struct{})
	}
	h.conn = conn
}

func (h *tunnelHolder) get() *quic.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conn
}

func (h *tunnelHolder) wait(ctx context.Context) *quic.Conn {
	for {
		h.mu.Lock()
		conn, ready := h.conn, h.ready
		h.mu.Unlock()
		if conn != nil {
			return conn
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return nil
		}
	}
}

func topicID(id sessionID) string {
	return hex.EncodeToString(id[:])
}

func runPunchClient(ctx context.Context, opts punchOptions, raw string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	broker, secret, err := parseLink(raw)
	if err != nil {
		return err
	}

	c := &PunchClient{stun: opts.stun, force: opts.force, answers: make(chan Answer, 1)}
	c.tunnel.set(nil)
	copy(c.id[:], randomBytes(len(c.id)))
	if c.keys, err = deriveKeys(secret); err != nil {
		return err
	}
	if c.cert, c.fp, err = newIdentity(); err != nil {
		return err
	}

	logger.Info("Connecting to host...")
	c.sig, err = dialSignaler(ctx, broker, c.keys, c.keys.clientTopic(topicID(c.id)), c.onAnswer)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("failed to connect to broker: %w", err)
	}
	defer c.sig.close()

	var t *tunnel
	for i := 1; ; i++ {
		t, err = c.attempt(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		var pe punchError
		if errors.Is(err, errNoAnswer) || errors.As(err, &pe) && pe.hopeless || i == firstAttempts {
			return err
		}
	}

	local, err := c.startProxy(ctx, t.answer.Protocol)
	if err != nil {
		t.close()
		return err
	}
	c.announce(t, local, true)

	for {
		c.tunnel.set(t.conn)
		proxyDone := make(chan struct{})
		go func() {
			defer close(proxyDone)
			c.udpReplies(t.conn)
		}()

		select {
		case <-ctx.Done():
			t.close()
			return nil
		case <-t.conn.Context().Done():
		}
		c.tunnel.set(nil)
		<-proxyDone
		cause := context.Cause(t.conn.Context())
		t.sock.close()

		var app *quic.ApplicationError
		if errors.As(cause, &app) && app.Remote && app.ErrorCode == codeHostStopped {
			logger.Info("Host stopped sharing.")
			return nil
		}
		logger.Warn("Connection lost, reconnecting...")
		if jsonOut {
			printJSON(reconnectingOut{Event: "reconnecting"})
		}

		if t = c.reconnect(ctx); t == nil {
			return nil
		}
		c.announce(t, local, false)
	}
}

func (c *PunchClient) reconnect(ctx context.Context) *tunnel {
	for backoff := time.Second; ; backoff = min(2*backoff, maxBackoff) {
		t, err := c.attempt(ctx)
		if err == nil {
			return t
		}
		if ctx.Err() != nil {
			return nil
		}
		logger.Warnf("Failed to reconnect: %v", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
	}
}

func (c *PunchClient) announce(t *tunnel, local string, first bool) {
	peer := displayAddr(t.conn.RemoteAddr())
	if jsonOut {
		event := "ready"
		if !first {
			event = "reconnected"
		}
		printJSON(connectReadyOut{Event: event, Protocol: t.answer.Protocol, Local: local, Peer: peer})
		return
	}
	if !first {
		logger.Info("Reconnected.")
		return
	}
	printLogo()
	fmt.Println("Connected:")
	fmt.Printf("  %s%s%s %s->%s %s%s%s\n", cyan, local, reset, green, reset, purple, peer, reset)
}

func (c *PunchClient) onAnswer(data []byte) {
	var a Answer
	if c.keys.open(c.keys.clientTopic(topicID(c.id)), data, &a) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.Session != c.session {
		return
	}
	select {
	case c.answers <- a:
	default:
	}
}

func (c *PunchClient) newSession() sessionID {
	c.mu.Lock()
	defer c.mu.Unlock()
	copy(c.session[:], randomBytes(len(c.session)))
	select {
	case <-c.answers:
	default:
	}
	return c.session
}

func (c *PunchClient) attempt(ctx context.Context) (*tunnel, error) {
	session := c.newSession()
	reached := make(chan netip.AddrPort, 1)
	heard := make(chan netip.AddrPort, maxCandidates)

	var sock *Socket
	created := make(chan struct{})
	sock, err := newSocket(c.keys, roleClient, func(kind byte, id sessionID, from netip.AddrPort) {
		<-created
		if id != session {
			return
		}
		if kind == punchPong {
			select {
			case reached <- from:
			default:
			}
			return
		}
		sock.sendPunch(punchPong, id, from)
		select {
		case heard <- from:
		default:
		}
	})
	if err != nil {
		return nil, err
	}
	close(created)

	active := sock
	ok := false
	defer func() {
		if !ok || active != sock {
			sock.close()
		}
		if !ok && active != sock {
			active.close()
		}
	}()

	endpoint := sock.gather(ctx, resolveStun(ctx, c.stun))
	answer, err := c.negotiate(ctx, Offer{
		Client:      c.id,
		Session:     session,
		Addrs:       endpoint.Addrs,
		Fingerprint: c.fp,
		Strict:      endpoint.Strict,
		Force:       c.force,
	})
	if err != nil {
		return nil, err
	}

	force := (c.force || answer.Force) && endpoint.Strict != answer.Strict
	hopeless := !force && (endpoint.Strict || answer.Strict)
	timeout := punchTimeout
	if hopeless {
		timeout = hopelessTimeout
	}
	pctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()

	var sw *swarm
	var hits chan swarmHit
	if force && endpoint.Strict {
		sw = openSwarm(c.keys, roleClient, session)
		defer sw.close()
		hits = sw.hits
		go sw.ping(pctx, publicV4(answer.Addrs))
	} else if force {
		go spray(pctx, sock, session, publicV4(answer.Addrs))
	}
	hit, addr, err := punchHost(pctx, sock, session, usableAddrs(answer.Addrs), reached, heard, sw, hits)
	stop()
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, punchError{local: endpoint.Strict, remote: answer.Strict, hopeless: hopeless}
	}
	if err != nil {
		return nil, err
	}

	if hit != nil {
		active = sw.detach(hit, func(byte, sessionID, netip.AddrPort) {})
	}

	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := active.tr.Dial(dctx, net.UDPAddrFromAddrPort(addr), clientTLS(c.cert, answer.Fingerprint), quicConfig())
	if err != nil {
		return nil, fmt.Errorf("handshake failed: %w", err)
	}
	ok = true
	return &tunnel{conn: conn, sock: active, answer: answer}, nil
}

func (c *PunchClient) negotiate(ctx context.Context, offer Offer) (Answer, error) {
	timeout := time.NewTimer(offerTimeout)
	defer timeout.Stop()
	tick := time.NewTicker(offerInterval)
	defer tick.Stop()
	for {
		err := c.sig.send(c.keys.hostTopic(), offer)
		select {
		case a := <-c.answers:
			if a.Protocol != "tcp" && a.Protocol != "udp" {
				return a, errors.New("the host uses an unsupported protocol")
			}
			return a, nil
		case <-timeout.C:
			if err != nil {
				return Answer{}, fmt.Errorf("broker: %w", err)
			}
			return Answer{}, errNoAnswer
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		case <-tick.C:
		}
	}
}

func punchHost(ctx context.Context, sock *Socket, session sessionID, addrs []netip.AddrPort, reached, heard <-chan netip.AddrPort, sw *swarm, hits <-chan swarmHit) (*swarmConn, netip.AddrPort, error) {
	tick := time.NewTicker(punchInterval)
	defer tick.Stop()

	targets := map[netip.AddrPort]bool{}
	for _, a := range addrs {
		targets[a] = true
	}
	for {
		for a := range targets {
			sock.sendPunch(punchPing, session, a)
		}
	wait:
		for {
			select {
			case a := <-reached:
				return nil, a, nil
			case hit := <-hits:
				if hit.kind == punchPong {
					return hit.conn, hit.from, nil
				}
				sw.reply(hit, punchPong, punchPing)
			case a := <-heard:
				if !targets[a] && len(targets) < 2*maxCandidates {
					targets[a] = true
					sock.sendPunch(punchPing, session, a)
				}
			case <-ctx.Done():
				return nil, netip.AddrPort{}, ctx.Err()
			case <-tick.C:
				break wait
			}
		}
	}
}

func (c *PunchClient) startProxy(ctx context.Context, protocol string) (string, error) {
	loopback := net.IPv4(127, 0, 0, 1)
	if protocol == "udp" {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback})
		if err != nil {
			return "", err
		}
		c.udp = newUDPProxy(pc)
		go c.udp.run(ctx, &c.tunnel)
		return fmt.Sprintf("localhost:%d", pc.LocalAddr().(*net.UDPAddr).Port), nil
	}

	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback})
	if err != nil {
		return "", err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	go c.acceptTCP(ctx, l)
	return fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port), nil
}

func (c *PunchClient) udpReplies(conn *quic.Conn) {
	if c.udp != nil {
		receivePackets(conn.Context(), conn, c.udp.reply)
	}
}

func (c *PunchClient) acceptTCP(ctx context.Context, l *net.TCPListener) {
	for {
		tcp, err := l.AcceptTCP()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			logger.Warnf("Failed to accept a connection: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go c.forwardTCP(ctx, tcp)
	}
}

func (c *PunchClient) forwardTCP(ctx context.Context, tcp *net.TCPConn) {
	refuse := func() {
		tcp.SetLinger(0)
		tcp.Close()
	}

	wctx, cancel := context.WithTimeout(ctx, tunnelWait)
	defer cancel()
	conn := c.tunnel.wait(wctx)
	if conn == nil {
		refuse()
		return
	}
	stream, err := conn.OpenStreamSync(wctx)
	if err != nil {
		refuse()
		return
	}
	if _, err := stream.Write([]byte{streamHello}); err != nil {
		stream.CancelRead(streamAborted)
		stream.CancelWrite(streamAborted)
		refuse()
		return
	}

	err = pipe(tcp, stream)
	var se *quic.StreamError
	if errors.As(err, &se) && se.Remote && se.ErrorCode == streamDialFailed {
		logger.Warn("Host could not reach the shared port.")
	}
}

type udpFlow struct {
	id   uint32
	addr netip.AddrPort
	last time.Time
}

type udpProxy struct {
	pc     *net.UDPConn
	mu     sync.Mutex
	next   uint32
	byID   map[uint32]*udpFlow
	byAddr map[netip.AddrPort]*udpFlow
}

func newUDPProxy(pc *net.UDPConn) *udpProxy {
	return &udpProxy{pc: pc, byID: map[uint32]*udpFlow{}, byAddr: map[netip.AddrPort]*udpFlow{}}
}

func (p *udpProxy) run(ctx context.Context, holder *tunnelHolder) {
	context.AfterFunc(ctx, func() { p.pc.Close() })
	go p.sweep(ctx)

	buf := make([]byte, flowHeader+maxPacket)
	for {
		n, from, err := p.pc.ReadFromUDPAddrPort(buf[flowHeader:])
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		conn := holder.get()
		if conn == nil {
			continue
		}
		binary.BigEndian.PutUint32(buf, p.flow(from))
		sendPacket(conn, buf[:flowHeader+n])
	}
}

func (p *udpProxy) flow(from netip.AddrPort) uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.byAddr[from]
	if f == nil {
		p.next++
		f = &udpFlow{id: p.next, addr: from}
		p.byAddr[from] = f
		p.byID[f.id] = f
	}
	f.last = time.Now()
	return f.id
}

func (p *udpProxy) reply(id uint32, payload []byte) {
	p.mu.Lock()
	f := p.byID[id]
	if f != nil {
		f.last = time.Now()
	}
	p.mu.Unlock()
	if f != nil {
		p.pc.WriteToUDPAddrPort(payload, f.addr)
	}
}

func (p *udpProxy) sweep(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p.mu.Lock()
		for id, f := range p.byID {
			if time.Since(f.last) > clientFlowIdle {
				delete(p.byID, id)
				delete(p.byAddr, f.addr)
			}
		}
		p.mu.Unlock()
	}
}
