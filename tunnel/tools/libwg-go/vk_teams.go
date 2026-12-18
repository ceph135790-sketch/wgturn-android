/*
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * VK Teams guest TURN credential provider.
 * Protocol flow adapted from qWDTT (https://github.com/makriq-org/qwdtt).
 * Original qWDTT contributors retain copyright in the portions derived from
 * that project. See LICENSES/GPL-3.0.txt.
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/kiper292/tls-client"
	"github.com/kiper292/tls-client/profiles"
	"github.com/google/uuid"
)

const (
	vkTeamsLinkPlaceholder = "vkteams"

	vkTeamsBaseURL = "https://u.myteam.vmailru.net/api/v149"
	vkTeamsOKURL   = "https://calls.okcdn.ru/fb.do"
	vkTeamsAppKey  = "CIAPPDKGDIHBABABA"
	vkTeamsWimKey  = "ic1zmlWFTdkiTnkL"

	vkTeamsUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	vkTeamsHTTPTimeout = 20 * time.Second
	vkTeamsMaxBody     = 1 << 20
	vkTeamsExpiryMargin = 10 * time.Minute
	vkTeamsMinInterval = time.Second
	vkTeamsRetryBaseDelay = time.Second
	vkTeamsRateLockout = time.Minute
	vkTeamsMaxAttempts = 3
	vkTeamsBudgetWindow = 10 * time.Minute
	vkTeamsBudget = 20
)

var errVkTeamsRateLimited = errors.New("VK Teams rate limit")

type vkTeamsPost func(context.Context, string, string, string, map[string]string) (map[string]interface{}, string, error)

type vkTeamsCredentials struct {
	Username  string
	Password  string
	URLs      []string
	ExpiresAt time.Time
}

type vkTeamsHTTPError struct {
	StatusCode int
}

func (e *vkTeamsHTTPError) Error() string {
	if e.StatusCode == http.StatusTooManyRequests {
		return fmt.Sprintf("HTTP %d: %v", e.StatusCode, errVkTeamsRateLimited)
	}
	return fmt.Sprintf("HTTP status %d", e.StatusCode)
}

func (e *vkTeamsHTTPError) Is(target error) bool {
	return target == errVkTeamsRateLimited && e.StatusCode == http.StatusTooManyRequests
}

var (
	vkTeamsNewPost = newVkTeamsPost
	vkTeamsCredentialsCache = struct {
		sync.Mutex
		entries     map[int]vkTeamsCredentials
		lastFetch   time.Time
		lockedUntil time.Time
		recent      []time.Time
	}{
		entries: make(map[int]vkTeamsCredentials),
	}
)

// getVkTeamsCredsCached returns credentials for the selected TURN transport.
// The cache is process-local; guest tokens and TURN passwords are never written
// to disk. A single mutex serializes minting across all streams.
func getVkTeamsCredsCached(ctx context.Context, streamID int, useUDP bool) (string, string, string, error) {
	cacheID := getCacheID(streamID)
	vkTeamsCredentialsCache.Lock()
	defer vkTeamsCredentialsCache.Unlock()

	if err := ctx.Err(); err != nil {
		return "", "", "", err
	}

	now := time.Now()
	if cached, ok := vkTeamsCredentialsCache.entries[cacheID]; ok {
		if now.Before(cached.ExpiresAt) {
			addr, err := vkTeamsSelectServer(ctx, cached.URLs, useUDP)
			if err != nil {
				turnLog("[STREAM %d] [VK Teams] Кэш действителен ещё %v, но нет совместимого TURN endpoint: %v",
					streamID, time.Until(cached.ExpiresAt).Truncate(time.Minute), err)
				return "", "", "", err
			}
			turnLog("[STREAM %d] [VK Teams] Cache HIT (group=%d, осталось %v)",
				streamID, cacheID, time.Until(cached.ExpiresAt).Truncate(time.Minute))
			return cached.Username, cached.Password, addr, nil
		}
		delete(vkTeamsCredentialsCache.entries, cacheID)
		turnLog("[STREAM %d] [VK Teams] Cache EXPIRED (group=%d); требуется обновление", streamID, cacheID)
	}

	turnLog("[STREAM %d] [VK Teams] Cache MISS (group=%d)", streamID, cacheID)
	var lastErr error
	for attempt := 1; attempt <= vkTeamsMaxAttempts; attempt++ {
		if err := vkTeamsWait(ctx, attempt); err != nil {
			turnLog("[STREAM %d] [VK Teams] Регистрация остановлена: %v", streamID, err)
			return "", "", "", err
		}

		post, closePost, err := vkTeamsNewPost()
		if err != nil {
			turnLog("[STREAM %d] [VK Teams] Не удалось создать HTTP-клиент: %v", streamID, err)
			return "", "", "", err
		}

		vkTeamsCredentialsCache.lastFetch = time.Now()
		vkTeamsCredentialsCache.recent = append(vkTeamsCredentialsCache.recent, vkTeamsCredentialsCache.lastFetch)
		turnLog("[STREAM %d] [VK Teams] Начинаю Guest API flow (попытка %d/%d)",
			streamID, attempt, vkTeamsMaxAttempts)
		creds, fetchErr := vkTeamsMintCredentials(ctx, streamID, post, time.Now)
		closePost()

		if fetchErr == nil {
			// Store even when the selected transport has no matching URL: the
			// next reconnect must not mint another guest/conversation immediately.
			vkTeamsCredentialsCache.entries[cacheID] = creds
			turnLog("[STREAM %d] [VK Teams] Credentials saved in memory (group=%d, URLs=%d, lifetime ~%v)",
				streamID, cacheID, len(creds.URLs), time.Until(creds.ExpiresAt).Truncate(time.Minute))
			addr, selectErr := vkTeamsSelectServer(ctx, creds.URLs, useUDP)
			if selectErr != nil {
				turnLog("[STREAM %d] [VK Teams] No endpoint for selected transport (%s): %v",
					streamID, vkTeamsTransportName(useUDP), selectErr)
				return "", "", "", selectErr
			}
			turnLog("[STREAM %d] [VK Teams] Selected TURN endpoint %s (%s)",
				streamID, addr, vkTeamsTransportName(useUDP))
			return creds.Username, creds.Password, addr, nil
		}

		lastErr = fetchErr
		if errors.Is(fetchErr, errVkTeamsRateLimited) {
			vkTeamsCredentialsCache.lockedUntil = time.Now().Add(vkTeamsRateLockout)
			turnLog("[STREAM %d] [VK Teams] Получен rate limit; пауза %v", streamID, vkTeamsRateLockout)
			return "", "", "", fetchErr
		}
		turnLog("[STREAM %d] [VK Teams] Guest API flow failed (попытка %d/%d): %v",
			streamID, attempt, vkTeamsMaxAttempts, fetchErr)
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
	}
	return "", "", "", fmt.Errorf("VK Teams: не удалось получить TURN credentials после %d попыток: %w",
		vkTeamsMaxAttempts, lastErr)
}

func vkTeamsWait(ctx context.Context, attempt int) error {
	now := time.Now()
	if left := time.Until(vkTeamsCredentialsCache.lockedUntil); left > 0 {
		return fmt.Errorf("rate-limit cooldown ещё %v", left.Truncate(time.Second))
	}

	recent := vkTeamsCredentialsCache.recent[:0]
	for _, stamp := range vkTeamsCredentialsCache.recent {
		if now.Sub(stamp) < vkTeamsBudgetWindow {
			recent = append(recent, stamp)
		}
	}
	vkTeamsCredentialsCache.recent = recent
	if len(recent) >= vkTeamsBudget {
		return fmt.Errorf("достигнут лимит %d регистраций за %v", vkTeamsBudget, vkTeamsBudgetWindow)
	}

	wait := vkTeamsMinInterval - now.Sub(vkTeamsCredentialsCache.lastFetch)
	if attempt > 1 {
		retryWait := time.Duration(attempt-1) * vkTeamsRetryBaseDelay
		if retryWait > wait {
			wait = retryWait
		}
	}
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// newVkTeamsPost uses the same protected dialer and DNS resolver as the
// existing VK provider. It does not use a default unprotected HTTP transport.
func newVkTeamsPost() (vkTeamsPost, func(), error) {
	client, err := tlsclient.NewHttpClient(
		tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(int(vkTeamsHTTPTimeout/time.Second)),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
		tlsclient.WithDialer(getCustomNetDialer()),
		tlsclient.WithDialContext(getCustomDialContext),
	)
	if err != nil {
		return nil, func() {}, fmt.Errorf("VK Teams: TLS client initialization failed: %w", err)
	}

	post := func(ctx context.Context, endpoint, contentType, body string, headers map[string]string) (map[string]interface{}, string, error) {
		req, err := fhttp.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
		if err != nil {
			return nil, "", fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", vkTeamsUserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", "https://myteam.mail.ru")
		req.Header.Set("Referer", "https://myteam.mail.ru/")
		for key, value := range headers {
			req.Header.Set(key, value)
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, "", fmt.Errorf("request transport failed: %w", err)
		}
		defer resp.Body.Close()

		raw, err := io.ReadAll(io.LimitReader(resp.Body, vkTeamsMaxBody+1))
		if err != nil {
			return nil, resp.Header.Get("Date"), fmt.Errorf("read response failed: %w", err)
		}
		if len(raw) > vkTeamsMaxBody {
			return nil, resp.Header.Get("Date"), fmt.Errorf("response exceeds %d bytes", vkTeamsMaxBody)
		}
		if resp.StatusCode >= 300 {
			return nil, resp.Header.Get("Date"), &vkTeamsHTTPError{StatusCode: resp.StatusCode}
		}

		var result map[string]interface{}
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, resp.Header.Get("Date"), fmt.Errorf("HTTP %d: response is not valid JSON", resp.StatusCode)
		}
		if vkTeamsResponseRateLimited(result) {
			return result, resp.Header.Get("Date"), errVkTeamsRateLimited
		}
		return result, resp.Header.Get("Date"), nil
	}
	return post, client.CloseIdleConnections, nil
}

func vkTeamsMintCredentials(ctx context.Context, streamID int, post vkTeamsPost, now func() time.Time) (vkTeamsCredentials, error) {
	deviceID := uuid.NewString()
	var serverDate string

	call := func(step, endpoint, contentType, body string, headers map[string]string) (map[string]interface{}, error) {
		turnLog("[STREAM %d] [VK Teams] %s: запрос", streamID, step)
		result, date, err := post(ctx, endpoint, contentType, body, headers)
		if err != nil {
			if errors.Is(err, errVkTeamsRateLimited) {
				turnLog("[STREAM %d] [VK Teams] %s: rate limit", streamID, step)
			} else {
				turnLog("[STREAM %d] [VK Teams] %s: запрос завершился ошибкой: %v", streamID, step, err)
			}
			return nil, fmt.Errorf("%s: %w", step, err)
		}
		serverDate = date
		if vkTeamsResponseRateLimited(result) {
			turnLog("[STREAM %d] [VK Teams] %s: API сообщил rate limit", streamID, step)
			return nil, fmt.Errorf("%s: %w", step, errVkTeamsRateLimited)
		}
		if vkTeamsResponseHasError(result) {
			return nil, fmt.Errorf("%s: API error (code=%s)", step, vkTeamsSafeErrorCode(result))
		}
		turnLog("[STREAM %d] [VK Teams] %s: OK", streamID, step)
		return result, nil
	}

	postJSON := func(step, path string, payload interface{}, headers map[string]string) (map[string]interface{}, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("%s: encode request failed", step)
		}
		return call(step, vkTeamsBaseURL+path, "application/json", string(body), headers)
	}
	postForm := func(step, endpoint string, form neturl.Values) (map[string]interface{}, error) {
		return call(step, endpoint, "application/x-www-form-urlencoded", form.Encode(), nil)
	}
	require := func(step string, result map[string]interface{}, key string) (string, error) {
		if value, ok := vkTeamsFind(result, key).(string); ok && value != "" {
			return value, nil
		}
		return "", fmt.Errorf("%s: ответ не содержит поле %s (code=%s)", step, key, vkTeamsSafeErrorCode(result))
	}

	// 1. Register a guest. No VK account or invitation link is involved.
	result, err := postJSON("guest registration", "/rapi/auth/guest", map[string]interface{}{
		"reqId": fmt.Sprintf("78200-%d", now().Unix()),
		"params": map[string]interface{}{
			"name": generateName(),
			"scopes": []string{"calls/probe"},
		},
	}, nil)
	if err != nil {
		return vkTeamsCredentials{}, err
	}
	guestToken, err := require("guest registration", result, "token")
	if err != nil {
		return vkTeamsCredentials{}, err
	}
	serialNumber, err := require("guest registration", result, "sn")
	if err != nil {
		return vkTeamsCredentials{}, err
	}

	// 2. Start the Teams IM session.
	result, err = postForm("start session", vkTeamsBaseURL+"/wim/aim/startSession", neturl.Values{
		"ts":             {strconv.FormatInt(now().Unix(), 10)},
		"a":              {guestToken},
		"userSn":         {serialNumber},
		"k":              {vkTeamsWimKey},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"deviceId":       {deviceID},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {"094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"},
		"events":         {"myInfo,presence,webrtcMsg"},
	})
	if err != nil {
		return vkTeamsCredentials{}, err
	}
	aimsid, err := require("start session", result, "aimsid")
	if err != nil {
		return vkTeamsCredentials{}, err
	}

	// 3. Obtain the OK Calls token tied to the Teams guest session.
	result, err = postJSON("get OK Calls token", "/rapi/okcalls/getAuthToken", map[string]interface{}{
		"reqId":  fmt.Sprintf("10711-%d", now().Unix()),
		"aimsid": aimsid,
	}, map[string]string{"X-Teams-Aimsid": aimsid})
	if err != nil {
		return vkTeamsCredentials{}, err
	}
	authToken, err := require("get OK Calls token", result, "token")
	if err != nil {
		return vkTeamsCredentials{}, err
	}

	// 4. Log in to OK Calls anonymously.
	sessionData, err := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	})
	if err != nil {
		return vkTeamsCredentials{}, fmt.Errorf("anonymous login: encode session failed")
	}
	result, err = postForm("anonymous login", vkTeamsOKURL, neturl.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {vkTeamsAppKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	})
	if err != nil {
		return vkTeamsCredentials{}, err
	}
	sessionKey, err := require("anonymous login", result, "session_key")
	if err != nil {
		return vkTeamsCredentials{}, err
	}

	// 5. Create a new conversation and obtain TURN credentials.
	result, err = postForm("create conversation", vkTeamsOKURL, neturl.Values{
		"method":          {"vchat.startConversation"},
		"application_key": {vkTeamsAppKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"anonymToken":     {authToken},
		"conversationId":  {uuid.NewString()},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	})
	if err != nil {
		return vkTeamsCredentials{}, err
	}

	turnServer, ok := vkTeamsFind(result, "turn_server").(map[string]interface{})
	if !ok {
		return vkTeamsCredentials{}, fmt.Errorf("create conversation: response has no turn_server (code=%s)",
			vkTeamsSafeErrorCode(result))
	}
	username, _ := turnServer["username"].(string)
	password, _ := turnServer["credential"].(string)
	rawURLs, _ := turnServer["urls"].([]interface{})
	urls := make([]string, 0, len(rawURLs))
	for _, item := range rawURLs {
		if value, ok := item.(string); ok && value != "" {
			urls = append(urls, value)
		}
	}
	if username == "" || password == "" || len(urls) == 0 {
		return vkTeamsCredentials{}, fmt.Errorf("create conversation: incomplete TURN response")
	}

	expiry := vkTeamsExpiry(username, serverDate, now())
	turnLog("[STREAM %d] [VK Teams] TURN credentials received (URLs=%d, expires in ~%v)",
		streamID, len(urls), time.Until(expiry).Truncate(time.Minute))
	return vkTeamsCredentials{
		Username: username,
		Password: password,
		URLs: urls,
		ExpiresAt: expiry,
	}, nil
}

func vkTeamsExpiry(username, serverDate string, now time.Time) time.Time {
	fallback := now.Add(credentialLifetime - cacheSafetyMargin)
	expiryText, _, _ := strings.Cut(username, ":")
	expiryUnix, err := strconv.ParseInt(expiryText, 10, 64)
	if err != nil {
		return fallback
	}
	serverNow := now
	if parsed, err := http.ParseTime(serverDate); err == nil {
		serverNow = parsed
	}
	remaining := time.Unix(expiryUnix, 0).Sub(serverNow) - vkTeamsExpiryMargin
	if remaining <= 0 || remaining > 48*time.Hour {
		return fallback
	}
	return now.Add(remaining)
}

func vkTeamsSelectServer(ctx context.Context, urls []string, useUDP bool) (string, error) {
	wantTransport := "tcp"
	if useUDP {
		wantTransport = "udp"
	}
	var matchingTransport bool
	var lastErr error

	for _, raw := range urls {
		scheme, rest, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		scheme = strings.ToLower(scheme)
		if scheme != "turn" {
			// The current WG Turn client handles plain TURN over UDP/TCP only.
			continue
		}

		endpoint, query, _ := strings.Cut(rest, "?")
		endpoint = strings.TrimPrefix(endpoint, "//")
		parsed, err := neturl.Parse("//" + endpoint)
		if err != nil || parsed.Hostname() == "" {
			lastErr = fmt.Errorf("invalid TURN URL")
			continue
		}
		transport := "udp"
		if query != "" {
			params, parseErr := neturl.ParseQuery(query)
			if parseErr != nil {
				lastErr = fmt.Errorf("invalid TURN URL query")
				continue
			}
			if value := strings.ToLower(params.Get("transport")); value != "" {
				transport = value
			}
		}
		if transport != "udp" && transport != "tcp" {
			continue
		}
		if transport != wantTransport {
			continue
		}
		matchingTransport = true

		host := parsed.Hostname()
		port := parsed.Port()
		if port == "" {
			port = "3478"
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			lastErr = fmt.Errorf("invalid TURN port")
			continue
		}

		resolvedIP := host
		if net.ParseIP(host) == nil {
			resolvedIP, err = hostCache.Resolve(ctx, host)
			if err != nil {
				lastErr = fmt.Errorf("TURN DNS resolution failed for %s: %w", host, err)
				continue
			}
		}
		return net.JoinHostPort(resolvedIP, strconv.Itoa(portNumber)), nil
	}

	if !matchingTransport && wantTransport == "tcp" {
		return "", fmt.Errorf("VK Teams не вернул TURN/TCP URL; включите UseUDP")
	}
	if !matchingTransport {
		return "", fmt.Errorf("VK Teams не вернул поддерживаемый TURN/UDP URL")
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("VK Teams: нет пригодного TURN endpoint")
}

// invalidateVkTeamsCredentials drops the process-local credential group after
// TURN reports an authentication failure. The next reconnect performs one new
// guest flow instead of reusing known-bad credentials.
func invalidateVkTeamsCredentials(streamID int) {
	cacheID := getCacheID(streamID)
	vkTeamsCredentialsCache.Lock()
	delete(vkTeamsCredentialsCache.entries, cacheID)
	vkTeamsCredentialsCache.Unlock()
	turnLog("[STREAM %d] [VK Teams] Cached credentials invalidated (group=%d)", streamID, cacheID)
}

func vkTeamsTransportName(useUDP bool) string {
	if useUDP {
		return "UDP"
	}
	return "TCP"
}

func vkTeamsFind(node interface{}, key string) interface{} {
	switch value := node.(type) {
	case map[string]interface{}:
		if found, ok := value[key]; ok && found != nil && found != "" {
			return found
		}
		for _, child := range value {
			if found := vkTeamsFind(child, key); found != nil {
				return found
			}
		}
	case []interface{}:
		for _, child := range value {
			if found := vkTeamsFind(child, key); found != nil {
				return found
			}
		}
	}
	return nil
}

func vkTeamsResponseRateLimited(response map[string]interface{}) bool {
	for _, key := range []string{"error", "error_msg", "reason", "message", "statusText"} {
		if value, ok := vkTeamsFind(response, key).(string); ok {
			lower := strings.ToLower(value)
			if strings.Contains(lower, "rate limit") ||
				strings.Contains(lower, "too many requests") ||
				strings.Contains(lower, "too many registration") ||
				strings.Contains(lower, "flood") {
				return true
			}
		}
	}
	return false
}

func vkTeamsResponseHasError(response map[string]interface{}) bool {
	for _, key := range []string{"error", "error_msg"} {
		if value := vkTeamsFind(response, key); value != nil {
			if text, ok := value.(string); !ok || strings.TrimSpace(text) != "" {
				return true
			}
		}
	}
	return false
}

func vkTeamsSafeErrorCode(response map[string]interface{}) string {
	for _, key := range []string{"error_code", "statusCode", "code"} {
		switch value := vkTeamsFind(response, key).(type) {
		case string:
			value = strings.TrimSpace(value)
			if value != "" && len(value) <= 32 && !strings.ContainsAny(value, " \t\r\n") {
				return value
			}
		case float64:
			return strconv.FormatInt(int64(value), 10)
		}
	}
	return "unknown"
}
