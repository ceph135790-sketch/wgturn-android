/*
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Helpers for the VK Teams TURN credential provider.
 * Protocol flow adapted from qWDTT; see LICENSES/GPL-3.0.txt.
 */
package vkteamsutil

import (
	"fmt"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"
)

type Endpoint struct {
	Host      string
	Port      string
	Transport string
}

func ParseTURNURLs(rawURLs []string, desiredTransport string) ([]Endpoint, error) {
	desiredTransport = strings.ToLower(strings.TrimSpace(desiredTransport))
	if desiredTransport != "udp" && desiredTransport != "tcp" {
		return nil, fmt.Errorf("unsupported TURN transport %q", desiredTransport)
	}

	sawPlainTURN := false
	sawDesiredTransport := false
	var endpoints []Endpoint

	for _, raw := range rawURLs {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok {
			continue
		}
		scheme = strings.ToLower(scheme)
		if scheme != "turn" {
			// turns:/stun:/stuns: are not supported by the current WG Turn client.
			continue
		}
		sawPlainTURN = true

		endpoint, query, _ := strings.Cut(rest, "?")
		endpoint = strings.TrimPrefix(endpoint, "//")
		parsed, err := neturl.Parse("//" + endpoint)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil {
			continue
		}

		transport := "udp"
		if query != "" {
			params, err := neturl.ParseQuery(query)
			if err != nil {
				continue
			}
			if value := strings.ToLower(params.Get("transport")); value != "" {
				transport = value
			}
		}
		if transport != "udp" && transport != "tcp" {
			continue
		}
		if transport != desiredTransport {
			continue
		}
		sawDesiredTransport = true

		host := parsed.Hostname()
		port := parsed.Port()
		if port == "" {
			port = "3478"
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			continue
		}
		if ip := net.ParseIP(host); ip == nil && strings.ContainsAny(host, " \t\r\n/") {
			continue
		}
		endpoints = append(endpoints, Endpoint{
			Host: host, Port: strconv.Itoa(portNumber), Transport: transport,
		})
	}

	if len(endpoints) > 0 {
		return endpoints, nil
	}
	if !sawPlainTURN {
		return nil, fmt.Errorf("no plain TURN URL supported by this client")
	}
	if !sawDesiredTransport {
		return nil, fmt.Errorf("no TURN/%s URL returned", strings.ToUpper(desiredTransport))
	}
	return nil, fmt.Errorf("no valid TURN/%s endpoint in provider response", strings.ToUpper(desiredTransport))
}

func CredentialExpiry(username, serverDate string, now time.Time, fallback, safetyMargin time.Duration) time.Time {
	fallbackExpiry := now.Add(fallback)
	expiryText, _, _ := strings.Cut(username, ":")
	expiryUnix, err := strconv.ParseInt(expiryText, 10, 64)
	if err != nil {
		return fallbackExpiry
	}

	serverNow := now
	if parsed, err := http.ParseTime(serverDate); err == nil {
		serverNow = parsed
	}
	remaining := time.Unix(expiryUnix, 0).Sub(serverNow) - safetyMargin
	if remaining <= 0 || remaining > 48*time.Hour {
		return fallbackExpiry
	}
	return now.Add(remaining)
}
