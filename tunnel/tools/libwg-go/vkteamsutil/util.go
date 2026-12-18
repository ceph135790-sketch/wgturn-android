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

const DefaultTLSServerName = "mycdn.me"

// NormalizeTLSServerName validates a DNS hostname suitable for TLS SNI.
// A blank value selects the default VK Teams certificate hostname.
func NormalizeTLSServerName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = DefaultTLSServerName
	}
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if len(value) == 0 || len(value) > 253 || net.ParseIP(value) != nil {
		return "", fmt.Errorf("invalid TLS SNI hostname")
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid TLS SNI hostname")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("invalid TLS SNI hostname")
			}
		}
	}
	if !strings.Contains(value, ".") {
		return "", fmt.Errorf("TLS SNI must be a fully qualified DNS hostname")
	}
	return value, nil
}
type Endpoint struct {
	Host      string
	Port      string
	Transport string
}

type TURNURLDescription struct {
	Scheme    string
	Host      string
	Port      string
	Transport string
	Security  string
	Support   string
}

// DescribeTURNURLs returns safe endpoint summaries for diagnostics. It never
// includes raw URI text, userinfo, paths, fragments, or query parameter values
// other than the normalized transport classification.
func DescribeTURNURLs(rawURLs []string) []TURNURLDescription {
	out := make([]TURNURLDescription, 0, len(rawURLs))
	for _, raw := range rawURLs {
		out = append(out, describeTURNURL(raw))
	}
	return out
}

func describeTURNURL(raw string) TURNURLDescription {
	desc := TURNURLDescription{Scheme: "unknown", Support: "invalid-uri"}
	value := strings.TrimSpace(raw)
	scheme, rest, ok := strings.Cut(value, ":")
	if !ok {
		return desc
	}
	scheme = strings.ToLower(scheme)
	if !isSafeTURNToken(scheme) {
		scheme = "unknown"
	}
	desc.Scheme = scheme
	if scheme != "turn" && scheme != "turns" {
		desc.Support = "unsupported-scheme"
		return desc
	}

	// RFC 7065 TURN URIs use scheme:host[:port][?transport=...], not
	// generic hierarchical URLs. Keep parsing the authority explicitly.
	authority, query, hasQuery := strings.Cut(rest, "?")
	if strings.ContainsAny(authority, "/#") || strings.HasPrefix(authority, "//") {
		return desc
	}
	host, port, hasPort, valid := splitTURNAuthority(authority)
	if !valid {
		return desc
	}

	transportParam := ""
	if hasQuery {
		params, err := neturl.ParseQuery(query)
		if err != nil {
			return desc
		}
		values := params["transport"]
		if len(values) > 1 {
			return desc
		}
		if len(values) == 1 {
			transportParam = strings.ToLower(strings.TrimSpace(values[0]))
			if transportParam == "" {
				return desc
			}
		}
	}

	switch scheme {
	case "turn":
		desc.Security = "plain"
		switch transportParam {
		case "":
			desc.Transport = "UDP(default)"
		case "udp":
			desc.Transport = "UDP"
		case "tcp":
			desc.Transport = "TCP"
		default:
			desc.Transport = "unsupported"
			desc.Support = "unsupported-transport"
			return desc
		}
		desc.Support = "current-client"
	case "turns":
		desc.Security = "encrypted"
		switch transportParam {
		case "", "tcp":
			desc.Transport = "TLS/TCP"
		case "udp":
			desc.Transport = "DTLS/UDP"
		default:
			desc.Transport = "unsupported"
			desc.Support = "unsupported-transport"
			return desc
		}
		desc.Support = "not-yet-supported"
	}

	if !hasPort {
		if scheme == "turns" {
			desc.Port = "5349(default)"
		} else {
			desc.Port = "3478(default)"
		}
	} else {
		desc.Port = port
	}
	desc.Host = host
	return desc
}

func splitTURNAuthority(authority string) (host, port string, hasPort, ok bool) {
	if authority == "" || strings.ContainsAny(authority, "@/?#\t\r\n ") {
		return "", "", false, false
	}

	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", "", false, false
		}
		host = authority[1:end]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return "", "", false, false
		}
		suffix := authority[end+1:]
		if suffix == "" {
			return host, "", false, true
		}
		if !strings.HasPrefix(suffix, ":") || len(suffix) == 1 {
			return "", "", false, false
		}
		port = suffix[1:]
		hasPort = true
	} else {
		if strings.ContainsAny(authority, "[]") || strings.Count(authority, ":") > 1 {
			return "", "", false, false
		}
		if strings.Contains(authority, ":") {
			host, port, _ = strings.Cut(authority, ":")
			if port == "" {
				return "", "", false, false
			}
			hasPort = true
		} else {
			host = authority
		}
		if !validTURNHost(host) {
			return "", "", false, false
		}
	}

	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", false, false
		}
		port = strconv.Itoa(n)
	}
	return host, port, hasPort, true
}

func validTURNHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func isSafeTURNToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.') {
			return false
		}
	}
	return true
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


// ParseTURNURLsTLS selects endpoints for the experimental TLS-over-TCP
// transport. VK Teams currently returns plain "turn:" URIs without an
// explicit transport parameter, but the provider endpoints were independently
// verified to expose TURN over TLS on the same host and port. This is an
// explicit client-side transport override, not an interpretation of "turn:"
// as a secure URI. Explicit "transport=udp" URLs are not overridden.
func ParseTURNURLsTLS(rawURLs []string) ([]Endpoint, error) {
	var endpoints []Endpoint
	sawPlainTURN := false

	for _, raw := range rawURLs {
		description := describeTURNURL(raw)
		if description.Scheme != "turn" || description.Support != "current-client" {
			continue
		}
		sawPlainTURN = true

		// TLS is enabled only as an explicit override for provider URLs that
		// omit transport, and only when the provider supplied a concrete port.
		// Explicit UDP/TCP choices and the unverified default port are preserved.
		if description.Transport != "UDP(default)" || strings.HasSuffix(description.Port, "(default)") {
			continue
		}

		port := strings.TrimSpace(description.Port)
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			continue
		}
		if description.Host == "" {
			continue
		}
		endpoints = append(endpoints, Endpoint{
			Host: description.Host, Port: strconv.Itoa(portNumber), Transport: "tls",
		})
	}

	if len(endpoints) > 0 {
		return endpoints, nil
	}
	if !sawPlainTURN {
		return nil, fmt.Errorf("no plain TURN URL available for experimental TLS/TCP")
	}
	return nil, fmt.Errorf("no TURN endpoint suitable for experimental TLS/TCP")
}
