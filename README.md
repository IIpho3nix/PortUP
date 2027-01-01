# ![PortUP Logo](./assets/Logo.png "PortUP Logo")

[![GitHub release](https://img.shields.io/github/release/IIpho3nix/PortUP?include_prereleases=&sort=semver&color=brightgreen)](https://github.com/IIpho3nix/PortUP/releases/)
[![License](https://img.shields.io/badge/License-MIT-brightgreen)](#license)
[![issues - PortUP](https://img.shields.io/github/issues/IIpho3nix/PortUP)](https://github.com/IIpho3nix/PortUP/issues)
[![stars - PortUP](https://img.shields.io/github/stars/IIpho3nix/PortUP?style=social)](https://github.com/IIpho3nix/PortUP)
[![forks - PortUP](https://img.shields.io/github/forks/IIpho3nix/PortUP?style=social)](https://github.com/IIpho3nix/PortUP)

![PortUP Showcase](./assets/PortUP.gif "PortUP Showcase")

🚀 **PortUP** is a simple command-line tool that uses UPnP to expose local ports, making your services accessible from the internet.

---

## 🌐 Features

- ✅ Supports **TCP** and **UDP** port forwarding
- ✅ Add **multiple port mappings** at once
- ✅ Supports **IGDv2** and **IGDv1**
- ✅ **Hole punching** for when there is no UPnP
- ✅ Friendly **console output** with colorized formatting

---

## 🛠️ Installation

```bash
go install github.com/IIpho3nix/PortUP@latest
```

or download the binaries from [Releases](https://github.com/IIpho3nix/PortUP/releases)

---

## ⚙️ Usage

```bash
PortUP <tcp|udp> <port mapping> [<port mapping> ...]
```

### 🧾 Port Mapping Formats

- `<port>`  
  Forward local port to the same remote port.

- `<local>~<remote>`  
  Forward local port to a different remote port.

- `<ip:port>`  
  Forward from a specific local IP and port to same remote port.

- `<ip:port>~<remote>`  
  Forward from specific local IP and port to remote port.

### 📌 Examples

```bash
PortUP tcp 8080
```

> Forwards local TCP port 8080 to external port 8080.

```bash
PortUP udp 5000~6000
```

> Forwards local UDP port 5000 to external port 6000.

```bash
PortUP tcp 8080~12345 9090 7070~7071
```

> Forwards multiple TCP ports with custom mappings.

```bash
PortUP tcp 192.168.1.50:8080~80
```

> Forwards external TCP port 80 to 192.168.1.50's port 8080.

```bash
PortUP cleanup
```

> Cleans up previous port mappings left behind after a improper shutdown.

```bash
PortUP tcp auto
```

> Picks a port that is free locally and on the router, and forwards it.

```bash
PortUP tcp auto 2
```

> Same as above, but picks multiple ports (1 to 16, default 1).

## 🤖 Scripting

Add `--json` to any command for machine readable output, STDOUT carries events, STDERR has warnings and errors, non zero exit code on fatal error.

The process keeps running until SIGINT/SIGTERM, so dont wait for a exit.

Examples:

```bash
PortUP tcp auto --json
```

> `{"event":"ready","public_ip":"...","mappings":[{"protocol":"tcp","local_ip":"...","local_port":49213,"remote_port":49213}]}`

## ✨ mDNS mode!

with the new mDNS mode, you can register .local domains for your services on your local network!

```bash
PortUP mdns machine
```

> registers machine.local for the current computer

```bash
PortUP mdns 192.168.1.50~service
```

> registers service.local for 192.168.1.50

## 🥊 Hole punching mode!

no UPnP? share a port directly with someone else who has PortUP!

```bash
PortUP punch 8080
```

> shares local TCP port 8080 and prints a link

```bash
PortUP punch udp 5000
```

> same, but for UDP

```bash
PortUP connect <link>
```

> opens the shared port on a random local port

```bash
PortUP punch 8080 --broker mqtts://example.com:8883 --stun stun.example.com:3478
```

> uses your own broker and STUN server

```bash
PortUP connect <link> --force
```

> tries to get through a strict NAT on one side, can also be used with `punch`

## ⚠️ Requirements

- A router that supports **UPnP** and has it enabled, or no strict NAT for hole punching.

---

## 🙌 Acknowledgments

- [charmbracelet/log](https://github.com/charmbracelet/log) — for beautiful logging
- [huin/goupnp](https://github.com/huin/goupnp) — for UPnP
- [pion/mdns](https://github.com/pion/mdns) — for mDNS
- [quic-go/quic-go](https://github.com/quic-go/quic-go) — for QUIC
- [eclipse/paho.mqtt.golang](https://github.com/eclipse/paho.mqtt.golang) — for MQTT

---

## 📝 License

Released under [MIT](/LICENSE) by [IIpho3nix](https://github.com/IIpho3nix).
