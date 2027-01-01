package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

type punchReadyOut struct {
	Event    string `json:"event"`
	Protocol string `json:"protocol"`
	Target   string `json:"target"`
	Link     string `json:"link"`
}

type connectReadyOut struct {
	Event    string `json:"event"`
	Protocol string `json:"protocol"`
	Local    string `json:"local"`
	Peer     string `json:"peer"`
}

type punchPeerOut struct {
	Event   string `json:"event"`
	Client  int    `json:"client"`
	Address string `json:"address"`
}

type reconnectingOut struct {
	Event string `json:"event"`
}

type punchOptions struct {
	broker string
	stun   []string
	force  bool
}

func parsePunchFlags(args []string) (punchOptions, []string, error) {
	opts := punchOptions{
		broker: "mqtts://broker.emqx.io:8883",
		stun:   []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"},
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--force" {
			opts.force = true
			continue
		}
		name, value, hasValue := strings.Cut(args[i], "=")
		if !strings.HasPrefix(name, "--") {
			rest = append(rest, args[i])
			continue
		}
		if name != "--broker" && name != "--stun" {
			return opts, nil, fmt.Errorf("unknown flag: %s", name)
		}
		if !hasValue && i+1 < len(args) {
			i++
			value = args[i]
		}
		if value == "" || strings.HasPrefix(value, "--") {
			return opts, nil, fmt.Errorf("missing value for %s", name)
		}
		if name == "--broker" {
			opts.broker = value
		} else {
			opts.stun = strings.Split(value, ",")
		}
	}
	return opts, rest, nil
}

func displayAddr(a net.Addr) string {
	if udp, ok := a.(*net.UDPAddr); ok {
		return cleanAddr(udp.AddrPort()).String()
	}
	return a.String()
}

func parseTarget(arg string) (string, error) {
	host, port := "localhost", arg
	if strings.Contains(arg, ":") {
		var err error
		if host, port, err = net.SplitHostPort(arg); err != nil || host == "" {
			return "", fmt.Errorf("invalid address: %s", arg)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || !isValidPort(p) {
		return "", fmt.Errorf("invalid port: %s", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}

func parsePunchArgs(args []string) (string, string, error) {
	protocol := "tcp"
	if len(args) == 2 {
		protocol = strings.ToLower(args[0])
		if protocol != "tcp" && protocol != "udp" {
			return "", "", fmt.Errorf("invalid protocol: %s, must be tcp or udp", args[0])
		}
		args = args[1:]
	}
	if len(args) != 1 {
		return "", "", errors.New("punch takes one port, optionally after tcp or udp")
	}
	target, err := parseTarget(args[0])
	return protocol, target, err
}

func runPunch(command string, args []string) {
	var protocol, target string
	opts, args, err := parsePunchFlags(args)
	if err != nil {
		printUsage()
		fail("%v", err)
	}
	if command == "punch" {
		if _, err = parseBroker(opts.broker); err == nil {
			protocol, target, err = parsePunchArgs(args)
		}
	} else if len(args) != 1 {
		err = errors.New("connect takes the link printed by the host")
	} else {
		_, _, err = parseLink(args[0])
	}
	if err != nil {
		printUsage()
		fail("%v", err)
	}

	os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if command == "punch" {
		err = runPunchHost(ctx, opts, protocol, target)
	} else {
		err = runPunchClient(ctx, opts, args[0])
	}
	if err != nil {
		fail("%v", err)
	}
	logger.Info("Shutdown complete.")
	if jsonOut {
		printJSON(stoppedOut{Event: "stopped"})
	}
}
