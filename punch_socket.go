package main

import (
	"context"
	"crypto/hmac"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	punchMagic    = 0x10
	punchSize     = 26
	punchPing     = 1
	punchPong     = 2
	roleHost      = 1
	roleClient    = 2
	punchInterval = 200 * time.Millisecond
	punchTimeout  = 12 * time.Second
)

type punchFunc func(kind byte, session sessionID, from netip.AddrPort)

type Endpoint struct {
	Addrs  []netip.AddrPort
	Public netip.AddrPort
	Strict bool
}

type Socket struct {
	conn    *net.UDPConn
	tr      *quic.Transport
	keys    Keys
	role    byte
	onPunch punchFunc
	mu      sync.Mutex
	stun    map[stunID]chan stunReply
}

func newSocket(keys Keys, role byte, onPunch punchFunc) (*Socket, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	s := &Socket{
		conn:    conn,
		tr:      &quic.Transport{Conn: conn},
		keys:    keys,
		role:    role,
		onPunch: onPunch,
		stun:    map[stunID]chan stunReply{},
	}
	go s.readLoop()
	return s, nil
}

func (s *Socket) close() {
	s.tr.Close()
	s.conn.Close()
}

func (s *Socket) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, from, err := s.tr.ReadNonQUICPacket(context.Background(), buf)
		if err != nil {
			return
		}
		udp, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		s.handle(buf[:n], cleanAddr(udp.AddrPort()))
	}
}

func (s *Socket) handle(b []byte, from netip.AddrPort) {
	if isStun(b) {
		r, err := parseStunResponse(b)
		if err != nil {
			return
		}
		s.mu.Lock()
		ch := s.stun[r.id]
		delete(s.stun, r.id)
		s.mu.Unlock()
		if ch != nil {
			ch <- r
		}
		return
	}

	if len(b) != punchSize || b[0] != punchMagic {
		return
	}
	kind := b[1]
	var session sessionID
	copy(session[:], b[2:10])
	peer := byte(roleHost)
	if s.role == roleHost {
		peer = roleClient
	}
	if !hmac.Equal(b[10:], s.keys.punchTag(peer, kind, session)) {
		return
	}
	s.onPunch(kind, session, from)
}

func (s *Socket) sendPunch(kind byte, session sessionID, to netip.AddrPort) {
	msg := make([]byte, 0, punchSize)
	msg = append(msg, punchMagic, kind)
	msg = append(msg, session[:]...)
	msg = append(msg, s.keys.punchTag(s.role, kind, session)...)
	s.tr.WriteTo(msg, net.UDPAddrFromAddrPort(to))
}

func (s *Socket) gather(ctx context.Context, servers []netip.AddrPort) Endpoint {
	replies := make(chan stunReply, len(servers))
	pending := map[stunID][]byte{}
	targets := map[stunID]netip.AddrPort{}

	s.mu.Lock()
	for _, server := range servers {
		id, msg := newStunRequest()
		pending[id] = msg
		targets[id] = server
		s.stun[id] = replies
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		for id := range targets {
			delete(s.stun, id)
		}
		s.mu.Unlock()
	}()

	send := func() {
		for id, msg := range pending {
			s.tr.WriteTo(msg, net.UDPAddrFromAddrPort(targets[id]))
		}
	}

	var mapped []netip.AddrPort
	start := time.Now()
	tick := time.NewTicker(stunRetry)
	defer tick.Stop()
	send()

loop:
	for len(pending) > 0 {
		select {
		case r := <-replies:
			delete(pending, r.id)
			mapped = append(mapped, r.addr)
		case <-tick.C:
			elapsed := time.Since(start)
			if elapsed > stunTimeout || len(mapped) > 0 && elapsed > stunSettle {
				break loop
			}
			send()
		case <-ctx.Done():
			break loop
		}
	}

	return s.endpoint(mapped)
}

func (s *Socket) endpoint(mapped []netip.AddrPort) Endpoint {
	var e Endpoint
	var v4 []netip.AddrPort
	add := func(a netip.AddrPort) {
		if len(e.Addrs) < maxCandidates && !slices.Contains(e.Addrs, a) {
			e.Addrs = append(e.Addrs, a)
		}
	}

	for _, a := range mapped {
		add(a)
		if a.Addr().Is4() && !slices.Contains(v4, a) {
			v4 = append(v4, a)
		}
	}
	e.Strict = len(v4) > 1
	if len(v4) > 0 {
		e.Public = v4[0]
	} else if len(mapped) > 0 {
		e.Public = mapped[0]
	}

	port := uint16(s.conn.LocalAddr().(*net.UDPAddr).Port)
	for _, ip := range localIPs() {
		add(netip.AddrPortFrom(ip, port))
	}
	return e
}

func localIPs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ip = ip.Unmap(); ok && ip.IsGlobalUnicast() {
			out = append(out, ip)
		}
	}
	return out
}

func cleanAddr(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func usableAddrs(addrs []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range addrs {
		a = cleanAddr(a)
		if a.Port() != 0 && a.Addr().IsGlobalUnicast() && len(out) < maxCandidates {
			out = append(out, a)
		}
	}
	return out
}
