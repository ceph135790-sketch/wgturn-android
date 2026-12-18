package vkteamsutil

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseTURNURLsDefaultsToUDPAndPreservesEndpoints(t *testing.T) {
	got, err := ParseTURNURLs([]string{
		"turn:192.0.2.10:19302",
		"turn:192.0.2.11:19302?transport=tcp",
		"turns:192.0.2.12:5349",
	}, "udp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "192.0.2.10" || got[0].Port != "19302" || got[0].Transport != "udp" {
		t.Fatalf("unexpected endpoints: %#v", got)
	}
}

func TestParseTURNURLsFindsExplicitTCP(t *testing.T) {
	got, err := ParseTURNURLs([]string{
		"turn:192.0.2.10:19302",
		"turn:192.0.2.11:443?transport=tcp",
	}, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "192.0.2.11" || got[0].Port != "443" {
		t.Fatalf("unexpected endpoints: %#v", got)
	}
}

func TestParseTURNURLsRejectsUnsupportedTransport(t *testing.T) {
	_, err := ParseTURNURLs([]string{"turn:192.0.2.10:19302"}, "tcp")
	if err == nil || !strings.Contains(err.Error(), "TURN/TCP") {
		t.Fatalf("expected TURN/TCP mismatch, got %v", err)
	}
}

func TestCredentialExpiryUsesServerDate(t *testing.T) {
	serverNow := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	deviceNow := serverNow.Add(-24 * time.Hour)
	expiryUnix := serverNow.Add(8 * time.Hour).Unix()
	date := serverNow.Format("Mon, 02 Jan 2006 15:04:05 GMT")
	got := CredentialExpiry(strconv.FormatInt(expiryUnix, 10)+":u", date,
		deviceNow, 9*time.Minute, 10*time.Minute)
	if want := 8*time.Hour - 10*time.Minute; got.Sub(deviceNow) != want {
		t.Fatalf("expiry in %v, want %v", got.Sub(deviceNow), want)
	}
}

func TestCredentialExpiryFallsBackForInvalidUsername(t *testing.T) {
	now := time.Now()
	got := CredentialExpiry("not-an-expiry", "", now, 9*time.Minute, 10*time.Minute)
	if want := now.Add(9*time.Minute); !got.Equal(want) {
		t.Fatalf("fallback expiry = %v, want %v", got, want)
	}
}

func TestParseTURNURLsRejectsUnsupportedSchemesAndMalformedPorts(t *testing.T) {
	_, err := ParseTURNURLs([]string{
		"turns:192.0.2.10:5349",
		"stun:192.0.2.11:3478",
		"turn:192.0.2.12:notaport",
	}, "udp")
	if err == nil {
		t.Fatal("expected malformed/unsupported URL set to be rejected")
	}
}

func TestParseTURNURLsRejectsInvalidDesiredTransport(t *testing.T) {
	_, err := ParseTURNURLs([]string{"turn:192.0.2.10:19302"}, "tls")
	if err == nil {
		t.Fatal("expected unsupported desired transport to be rejected")
	}
}

func TestCredentialExpiryFallsBackForExpiredAndImplausibleValues(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	date := now.Format("Mon, 02 Jan 2006 15:04:05 GMT")
	for _, expiry := range []time.Time{
		now.Add(5 * time.Minute),
		now.Add(72 * time.Hour),
	} {
		got := CredentialExpiry(strconv.FormatInt(expiry.Unix(), 10)+":u", date,
			now, 9*time.Minute, 10*time.Minute)
		if want := now.Add(9 * time.Minute); !got.Equal(want) {
			t.Fatalf("expiry %v produced %v, want fallback %v", expiry, got, want)
		}
	}
}

func TestDescribeTURNURLsDistinguishesPlainTLSAndDTLS(t *testing.T) {
	got := DescribeTURNURLs([]string{
		"turn:relay.example.net:19302?transport=udp",
		"turn:relay.example.net:443?transport=tcp",
		"turns:tls.example.net:5349?transport=tcp",
		"turns:dtls.example.net:5349?transport=udp",
		"turns:default-tls.example.net",
	})

	if len(got) != 5 {
		t.Fatalf("got %d descriptions, want 5", len(got))
	}
	checks := []struct {
		index int
		scheme, host, port, transport, security, support string
	}{
		{0, "turn", "relay.example.net", "19302", "UDP", "plain", "current-client"},
		{1, "turn", "relay.example.net", "443", "TCP", "plain", "current-client"},
		{2, "turns", "tls.example.net", "5349", "TLS/TCP", "encrypted", "not-yet-supported"},
		{3, "turns", "dtls.example.net", "5349", "DTLS/UDP", "encrypted", "not-yet-supported"},
		{4, "turns", "default-tls.example.net", "5349(default)", "TLS/TCP", "encrypted", "not-yet-supported"},
	}
	for _, check := range checks {
		item := got[check.index]
		if item.Scheme != check.scheme || item.Host != check.host || item.Port != check.port ||
			item.Transport != check.transport || item.Security != check.security || item.Support != check.support {
			t.Errorf("description[%d] = %#v; want scheme=%s host=%s port=%s transport=%s security=%s support=%s",
				check.index, item, check.scheme, check.host, check.port, check.transport, check.security, check.support)
		}
	}
}

func TestDescribeTURNURLsNeverLeaksSecretsOrUntrustedURIFragments(t *testing.T) {
	got := DescribeTURNURLs([]string{
		"turn:relay.example.net:3478?transport=udp&token=TOP_SECRET",
		"turn:user:password@relay.example.net:3478",
		"turn:relay.example.net:3478/path?token=TOP_SECRET",
		"stun:relay.example.net:3478",
	})
	if len(got) != 4 {
		t.Fatalf("got %d descriptions, want 4", len(got))
	}
	for i, item := range got {
		combined := item.Scheme + " " + item.Host + " " + item.Port + " " +
			item.Transport + " " + item.Security + " " + item.Support
		if strings.Contains(combined, "TOP_SECRET") || strings.Contains(combined, "password") || strings.Contains(combined, "user") {
			t.Errorf("description[%d] leaked URI data: %q", i, combined)
		}
	}
	if got[1].Support != "invalid-uri" || got[2].Support != "invalid-uri" {
		t.Errorf("userinfo/path URIs should be rejected: %#v", got)
	}
	if got[3].Support != "unsupported-scheme" || got[3].Scheme != "stun" {
		t.Errorf("STUN URI should be reported as unsupported scheme: %#v", got[3])
	}
}

func TestDescribeTURNURLsValidatesIPv6AndPorts(t *testing.T) {
	got := DescribeTURNURLs([]string{
		"turn:[2001:db8::1]:19302?transport=udp",
		"turn:2001:db8::1:19302?transport=udp",
		"turn:relay.example.net:70000?transport=udp",
	})
	if got[0].Host != "2001:db8::1" || got[0].Support != "current-client" {
		t.Errorf("valid IPv6 TURN URI was not parsed: %#v", got[0])
	}
	if got[1].Support != "invalid-uri" || got[2].Support != "invalid-uri" {
		t.Errorf("invalid authority/port should be rejected: %#v", got)
	}
}


func TestParseTURNURLsTLSOnlyOverridesImplicitTransport(t *testing.T) {
	got, err := ParseTURNURLsTLS([]string{
		"turn:90.156.236.113:19302",
		"turn:90.156.236.94:19302",
		"turn:implicit-port.example",
		"turn:explicit-udp.example:19302?transport=udp",
		"turn:plain-tcp.example:19302?transport=tcp",
		"turns:secure.example:5349",
	})
	if err != nil {
		t.Fatalf("ParseTURNURLsTLS() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ParseTURNURLsTLS() returned %d endpoints, want 2: %#v", len(got), got)
	}
	wantHosts := []string{"90.156.236.113", "90.156.236.94"}
	for i, host := range wantHosts {
		if got[i].Host != host {
			t.Errorf("endpoint[%d].Host = %q, want %q", i, got[i].Host, host)
		}
		if got[i].Port != "19302" {
			t.Errorf("endpoint[%d].Port = %q, want 19302", i, got[i].Port)
		}
		if got[i].Transport != "tls" {
			t.Errorf("endpoint[%d].Transport = %q, want tls", i, got[i].Transport)
		}
	}
}

func TestParseTURNURLsTLSRejectsExplicitUDPOnly(t *testing.T) {
	_, err := ParseTURNURLsTLS([]string{"turn:server.example:19302?transport=udp"})
	if err == nil {
		t.Fatal("ParseTURNURLsTLS() accepted explicit UDP-only URL")
	}
}

func TestNormalizeTLSServerName(t *testing.T) {
	tests := []struct {
		name string
		input string
		want string
		wantErr bool
	}{
		{name: "default when empty", input: "", want: "mycdn.me"},
		{name: "lowercase and trim", input: "  MYCDN.ME.  ", want: "mycdn.me"},
		{name: "valid alternate hostname", input: "edge.okcdn.ru", want: "edge.okcdn.ru"},
		{name: "reject IP address", input: "90.156.236.113", wantErr: true},
		{name: "reject hostname without dot", input: "localhost", wantErr: true},
		{name: "reject port", input: "mycdn.me:443", wantErr: true},
		{name: "reject URL", input: "https://mycdn.me", wantErr: true},
		{name: "reject wildcard", input: "*.mycdn.me", wantErr: true},
		{name: "reject empty label", input: "mycdn..me", wantErr: true},
		{name: "reject leading hyphen", input: "-edge.mycdn.me", wantErr: true},
		{name: "reject underscore", input: "bad_name.mycdn.me", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeTLSServerName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NormalizeTLSServerName(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("NormalizeTLSServerName(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
