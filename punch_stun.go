package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	stunMagic       = 0x2112A442
	stunRequest     = 0x0001
	stunSuccess     = 0x0101
	stunXORMapped   = 0x0020
	stunMapped      = 0x0001
	stunRetry       = 250 * time.Millisecond
	stunSettle      = time.Second
	stunTimeout     = 3 * time.Second
	maxCandidates   = 16
	resolverTimeout = 3 * time.Second
)

type stunID [12]byte

type stunReply struct {
	id   stunID
	addr netip.AddrPort
}

func newStunRequest() (stunID, []byte) {
	var id stunID
	copy(id[:], randomBytes(len(id)))
	msg := make([]byte, 20)
	binary.BigEndian.PutUint16(msg[0:], stunRequest)
	binary.BigEndian.PutUint32(msg[4:], stunMagic)
	copy(msg[8:], id[:])
	return id, msg
}

func isStun(b []byte) bool {
	return len(b) >= 20 && binary.BigEndian.Uint32(b[4:]) == stunMagic
}

func parseStunResponse(b []byte) (stunReply, error) {
	var r stunReply
	if !isStun(b) || binary.BigEndian.Uint16(b) != stunSuccess {
		return r, errors.New("not a STUN response")
	}
	copy(r.id[:], b[8:20])
	size := int(binary.BigEndian.Uint16(b[2:]))
	if len(b) < 20+size {
		return r, errors.New("truncated STUN response")
	}

	attrs := b[20 : 20+size]
	for len(attrs) >= 4 {
		kind := binary.BigEndian.Uint16(attrs)
		n := int(binary.BigEndian.Uint16(attrs[2:]))
		if len(attrs) < 4+n {
			break
		}
		if kind == stunXORMapped || kind == stunMapped {
			if addr, ok := parseStunAddr(attrs[4:4+n], b[4:20], kind == stunXORMapped); ok {
				r.addr = addr
				if kind == stunXORMapped {
					return r, nil
				}
			}
		}
		next := 4 + (n+3)&^3
		if next > len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	if !r.addr.IsValid() {
		return r, errors.New("no address in STUN response")
	}
	return r, nil
}

func parseStunAddr(v, key []byte, xor bool) (netip.AddrPort, bool) {
	if len(v) != 8 && len(v) != 20 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:])
	raw := append([]byte(nil), v[4:]...)
	if xor {
		port ^= stunMagic >> 16
		for i := range raw {
			raw[i] ^= key[i]
		}
	}
	ip, ok := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(ip.Unmap(), port), ok && port != 0
}

func resolveStun(ctx context.Context, servers []string) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, resolverTimeout)
	defer cancel()

	found := make([][]netip.AddrPort, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		wg.Go(func() {
			host, portStr, err := net.SplitHostPort(server)
			if err != nil {
				host, portStr = server, "3478"
			}
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				logger.Warnf("Invalid STUN server: %s", server)
				return
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				logger.Warnf("Failed to resolve STUN server %s: %v", server, err)
				return
			}
			var v4, v6 bool
			for _, ip := range ips {
				ip = ip.Unmap()
				if ip.Is4() && v4 || ip.Is6() && v6 {
					continue
				}
				v4 = v4 || ip.Is4()
				v6 = v6 || ip.Is6()
				found[i] = append(found[i], netip.AddrPortFrom(ip, uint16(port)))
			}
		})
	}
	wg.Wait()

	var out []netip.AddrPort
	for _, f := range found {
		out = append(out, f...)
	}
	return out
}
