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
