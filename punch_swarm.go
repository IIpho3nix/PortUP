package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

const (
	swarmSize     = 256
	swarmInterval = time.Second
	maxPromoted   = 4
	sprayInterval = 10 * time.Millisecond
	sprayBurst    = 5
	lowestPort    = 1024
	highestPort   = 65535
	maxSprayIPs   = 2
)

type swarmConn struct {
	conn     *net.UDPConn
	done     chan struct{}
	detached bool
}

type swarmHit struct {
	conn *swarmConn
	kind byte
	from netip.AddrPort
}

type swarm struct {
	keys    Keys
	role    byte
	session sessionID
	conns   []*swarmConn
	hits    chan swarmHit
}

func openSwarm(keys Keys, role byte, session sessionID) *swarm {
	s := &swarm{
		keys:    keys,
		role:    role,
		session: session,
		hits:    make(chan swarmHit, 64),
	}
	for range swarmSize {
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			break
		}
		c := &swarmConn{conn: conn, done: make(chan struct{})}
		s.conns = append(s.conns, c)
		go s.read(c)
	}
	return s
}

func (s *swarm) read(c *swarmConn) {
	defer close(c.done)
	buf := make([]byte, 1500)
	for {
		n, from, err := c.conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
		if err != nil {
			continue
		}
		if kind, session, ok := s.keys.parsePunch(s.role, buf[:n]); ok && session == s.session {
			select {
			case s.hits <- swarmHit{conn: c, kind: kind, from: cleanAddr(from)}:
			default:
			}
		}
	}
}

func (s *swarm) ping(ctx context.Context, targets []netip.AddrPort) {
	msg := s.keys.punchPacket(s.role, punchPing, s.session)
	tick := time.NewTicker(swarmInterval)
	defer tick.Stop()
	for {
		for i, c := range s.conns {
			for _, t := range targets {
				c.conn.WriteToUDPAddrPort(msg, t)
			}
			if i%8 == 7 {
				time.Sleep(time.Millisecond)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *swarm) reply(hit swarmHit, kinds ...byte) {
	for _, kind := range kinds {
		hit.conn.conn.WriteToUDPAddrPort(s.keys.punchPacket(s.role, kind, s.session), hit.from)
	}
}

func (s *swarm) detach(c *swarmConn, onPunch punchFunc) *Socket {
	c.detached = true
	c.conn.SetReadDeadline(time.Unix(1, 0))
	<-c.done
	c.conn.SetReadDeadline(time.Time{})
	return wrapSocket(c.conn, s.keys, s.role, onPunch)
}

func (s *swarm) close() {
	for _, c := range s.conns {
		if !c.detached {
			c.conn.Close()
		}
	}
}

func publicV4(addrs []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range usableAddrs(addrs) {
		known := slices.ContainsFunc(out, func(o netip.AddrPort) bool { return o.Addr() == a.Addr() })
		if a.Addr().Is4() && !a.Addr().IsPrivate() && !known && len(out) < maxSprayIPs {
			out = append(out, a)
		}
	}
	return out
}

func spray(ctx context.Context, sock *Socket, session sessionID, targets []netip.AddrPort) {
	msg := sock.keys.punchPacket(sock.role, punchPing, session)
	tick := time.NewTicker(sprayInterval)
	defer tick.Stop()
	for n, offset := range rand.Perm(highestPort - lowestPort + 1) {
		for _, t := range targets {
			sock.tr.WriteTo(msg, net.UDPAddrFromAddrPort(netip.AddrPortFrom(t.Addr(), uint16(lowestPort+offset))))
		}
		if n%sprayBurst != sprayBurst-1 {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
