package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

const (
	brokerTimeout  = 15 * time.Second
	maxSignalBytes = 16 * 1024
)

type sessionID [8]byte

func (s sessionID) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(s[:])), nil
}

func (s *sessionID) UnmarshalText(b []byte) error {
	if hex.DecodedLen(len(b)) != len(s) {
		return errors.New("invalid session id")
	}
	_, err := hex.Decode(s[:], b)
	return err
}

type Offer struct {
	Client      sessionID        `json:"client"`
	Session     sessionID        `json:"session"`
	Addrs       []netip.AddrPort `json:"addrs"`
	Fingerprint []byte           `json:"fingerprint"`
	Strict      bool             `json:"strict"`
	Force       bool             `json:"force,omitempty"`
}

type Answer struct {
	Session     sessionID        `json:"session"`
	Addrs       []netip.AddrPort `json:"addrs"`
	Fingerprint []byte           `json:"fingerprint"`
	Strict      bool             `json:"strict"`
	Force       bool             `json:"force,omitempty"`
	Protocol    string           `json:"protocol"`
}

type Signaler struct {
	client mqtt.Client
	keys   Keys
}

func dialSignaler(ctx context.Context, b Broker, keys Keys, topic string, handle func([]byte)) (*Signaler, error) {
	subscribed := make(chan error, 1)

	opts := mqtt.NewClientOptions()
	opts.AddBroker(b.URL)
	opts.SetClientID("pu" + hex.EncodeToString(randomBytes(10)))
	opts.SetUsername(b.Username)
	opts.SetPassword(b.Password)
	opts.SetCleanSession(true)
	opts.SetOrderMatters(false)
	opts.SetKeepAlive(30 * time.Second)
	opts.SetConnectTimeout(brokerTimeout)
	opts.SetWriteTimeout(10 * time.Second)
	opts.SetMaxReconnectInterval(30 * time.Second)
	opts.SetConnectionLostHandler(func(mqtt.Client, error) {
		if topic == keys.hostTopic() {
			logger.Warn("Lost connection to broker, reconnecting...")
		}
	})
	opts.SetOnConnectHandler(func(c mqtt.Client) {
		tok := c.Subscribe(topic, 1, func(_ mqtt.Client, m mqtt.Message) {
			if len(m.Payload()) <= maxSignalBytes {
				handle(m.Payload())
			}
		})
		var err error
		if !tok.WaitTimeout(brokerTimeout) {
			err = errors.New("timed out")
		} else {
			err = tok.Error()
			if st, ok := tok.(*mqtt.SubscribeToken); ok && err == nil && st.Result()[topic] >= 0x80 {
				err = errors.New("rejected by the broker")
			}
		}
		select {
		case subscribed <- err:
		default:
			if err != nil {
				logger.Warnf("Failed to resubscribe on the broker: %v", err)
			}
		}
	})

	s := &Signaler{client: mqtt.NewClient(opts), keys: keys}
	tok := s.client.Connect()
	select {
	case <-tok.Done():
		if tok.Error() != nil {
			return nil, tok.Error()
		}
	case <-time.After(brokerTimeout):
		s.close()
		return nil, errors.New("timed out")
	case <-ctx.Done():
		s.close()
		return nil, ctx.Err()
	}

	select {
	case err := <-subscribed:
		if err != nil {
			s.close()
			return nil, fmt.Errorf("subscribe: %w", err)
		}
		subscribed <- nil
		return s, nil
	case <-ctx.Done():
		s.close()
		return nil, ctx.Err()
	}
}

func (s *Signaler) send(topic string, v any) error {
	data, err := s.keys.seal(topic, v)
	if err != nil {
		return err
	}
	if !s.client.IsConnectionOpen() {
		return errors.New("not connected to the broker")
	}
	tok := s.client.Publish(topic, 1, false, data)
	if !tok.WaitTimeout(5 * time.Second) {
		return errors.New("timed out")
	}
	return tok.Error()
}

func (s *Signaler) close() {
	s.client.Disconnect(100)
}
