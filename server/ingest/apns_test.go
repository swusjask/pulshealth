package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestP8File(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(t.TempDir(), "AuthKey_TESTKEY123.p8")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write p8: %v", err)
	}
	return key, path
}

func TestLoadAPNSConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// All empty -> disabled cleanly.
	cfg, err := loadAPNSConfig(env(map[string]string{}))
	if err != nil || cfg != nil {
		t.Fatalf("empty env = (%v, %v), want (nil, nil)", cfg, err)
	}

	// Partial -> fail fast.
	if _, err := loadAPNSConfig(env(map[string]string{
		"APNS_KEY_ID": "ABC1234567",
	})); err == nil || !strings.Contains(err.Error(), "APNS_KEY_PATH") {
		t.Fatalf("partial env err = %v, want missing vars error", err)
	}

	// Placeholder -> fail fast.
	if _, err := loadAPNSConfig(env(map[string]string{
		"APNS_KEY_PATH":  "/tmp/key.p8",
		"APNS_KEY_ID":    "change-me",
		"APNS_TEAM_ID":   "TEAM123456",
		"APNS_BUNDLE_ID": "com.example.app",
	})); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("placeholder err = %v, want placeholder error", err)
	}

	// Invalid key/team ID format -> fail fast.
	if _, err := loadAPNSConfig(env(map[string]string{
		"APNS_KEY_PATH":  "/tmp/key.p8",
		"APNS_KEY_ID":    "short",
		"APNS_TEAM_ID":   "TEAM123456",
		"APNS_BUNDLE_ID": "com.example.app",
	})); err == nil {
		t.Fatal("short APNS_KEY_ID accepted, want error")
	}

	// Complete valid config.
	cfg, err = loadAPNSConfig(env(map[string]string{
		"APNS_KEY_PATH":  "/tmp/key.p8",
		"APNS_KEY_ID":    "KEY1234567",
		"APNS_TEAM_ID":   "TEAM123456",
		"APNS_BUNDLE_ID": "com.example.app",
	}))
	if err != nil || cfg == nil {
		t.Fatalf("valid env = (%v, %v), want non-nil config", cfg, err)
	}
	if cfg.BundleID != "com.example.app" {
		t.Errorf("BundleID = %q, want com.example.app", cfg.BundleID)
	}
}

func TestAPNSClientJWTSigningAndCaching(t *testing.T) {
	key, p8Path := generateTestP8File(t)
	client, err := NewAPNSClient(apnsConfig{
		KeyPath:  p8Path,
		KeyID:    "KEY1234567",
		TeamID:   "TEAM123456",
		BundleID: "com.example.puls",
	}, nil)
	if err != nil {
		t.Fatalf("NewAPNSClient: %v", err)
	}

	now := time.Unix(1_760_000_000, 0)
	client.now = func() time.Time { return now }

	tok1, err := client.providerToken()
	if err != nil {
		t.Fatalf("providerToken: %v", err)
	}
	parts := strings.Split(tok1, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d, want 3", len(parts))
	}

	// Verify header and claims.
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var hdr map[string]string
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if hdr["alg"] != "ES256" || hdr["kid"] != "KEY1234567" {
		t.Errorf("header = %v, want alg=ES256 kid=KEY1234567", hdr)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims.Iss != "TEAM123456" || claims.Iat != now.Unix() {
		t.Errorf("claims = %+v, want iss=TEAM123456 iat=%d", claims, now.Unix())
	}

	// Verify raw 64-byte r||s ECDSA signature.
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	if len(sigBytes) != 64 {
		t.Fatalf("raw signature length = %d, want 64", len(sigBytes))
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("ECDSA signature verification failed")
	}

	// Within 45m -> cached token reused.
	now = now.Add(44 * time.Minute)
	tok2, err := client.providerToken()
	if err != nil {
		t.Fatalf("providerToken cached: %v", err)
	}
	if tok2 != tok1 {
		t.Error("expected cached JWT within 45m TTL")
	}

	// Past 45m -> refreshed token.
	now = now.Add(2 * time.Minute)
	tok3, err := client.providerToken()
	if err != nil {
		t.Fatalf("providerToken refreshed: %v", err)
	}
	if tok3 == tok1 {
		t.Error("expected refreshed JWT after 45m TTL")
	}
}

func TestAPNSClientSendSilentSync(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	var (
		gotPath    string
		gotHeaders http.Header
		gotBody    []byte
		respStatus = http.StatusOK
		respBody   = ""
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("apns-id", "apns-uuid-1")
		w.WriteHeader(respStatus)
		_, _ = w.Write([]byte(respBody))
	}))
	defer ts.Close()

	client, err := newAPNSClientWithKey(key, "KEY1234567", "TEAM123456", "com.example.default", ts.Client())
	if err != nil {
		t.Fatalf("newAPNSClientWithKey: %v", err)
	}
	fixedNow := time.Unix(1_760_000_000, 0)
	client.now = func() time.Time { return fixedNow }
	client.baseURL = func(string) string { return ts.URL }

	// 1. Success with fallback bundle ID.
	res, err := client.SendSilentSync(context.Background(), "deadbeef0123456789abcdef01234567", "production", "", "req-123")
	if err != nil {
		t.Fatalf("SendSilentSync: %v", err)
	}
	if res.StatusCode != 200 || res.InvalidToken || res.APNSID != "apns-uuid-1" {
		t.Fatalf("res = %+v, want 200 valid with apns-id", res)
	}
	if gotPath != "/3/device/deadbeef0123456789abcdef01234567" {
		t.Errorf("path = %q", gotPath)
	}
	if !strings.HasPrefix(gotHeaders.Get("authorization"), "bearer ") {
		t.Errorf("authorization = %q", gotHeaders.Get("authorization"))
	}
	if got := gotHeaders.Get("apns-topic"); got != "com.example.default" {
		t.Errorf("apns-topic = %q, want com.example.default", got)
	}
	if got := gotHeaders.Get("apns-push-type"); got != "background" {
		t.Errorf("apns-push-type = %q, want background", got)
	}
	if got := gotHeaders.Get("apns-priority"); got != "5" {
		t.Errorf("apns-priority = %q, want 5", got)
	}
	if got := gotHeaders.Get("apns-expiration"); got != "1760000060" {
		t.Errorf("apns-expiration = %q, want 1760000060", got)
	}
	if got := gotHeaders.Get("apns-collapse-id"); got != "puls-health-sync" {
		t.Errorf("apns-collapse-id = %q, want puls-health-sync", got)
	}
	wantBody := `{"aps":{"content-available":1},"puls":{"request_id":"req-123"}}`
	if string(gotBody) != wantBody {
		t.Errorf("body = %s, want %s", string(gotBody), wantBody)
	}

	// 2. Explicit bundle ID + 410 Unregistered -> InvalidToken = true.
	respStatus = http.StatusGone
	respBody = `{"reason":"Unregistered","timestamp":1760000000000}`
	res, err = client.SendSilentSync(context.Background(), "deadbeef0123456789abcdef01234567", "sandbox", "com.example.override", "req-124")
	if err != nil {
		t.Fatalf("SendSilentSync 410: %v", err)
	}
	if got := gotHeaders.Get("apns-topic"); got != "com.example.override" {
		t.Errorf("apns-topic = %q, want com.example.override", got)
	}
	if !res.InvalidToken || res.Reason != "Unregistered" {
		t.Errorf("410 res = %+v, want InvalidToken=true Reason=Unregistered", res)
	}

	// 3. 400 BadDeviceToken -> InvalidToken = true.
	respStatus = http.StatusBadRequest
	respBody = `{"reason":"BadDeviceToken"}`
	res, err = client.SendSilentSync(context.Background(), "deadbeef0123456789abcdef01234567", "production", "", "req-125")
	if err != nil {
		t.Fatalf("SendSilentSync 400: %v", err)
	}
	if !res.InvalidToken || res.Reason != "BadDeviceToken" {
		t.Errorf("400 BadDeviceToken res = %+v, want InvalidToken=true", res)
	}

	// 4. 400 DeviceTokenNotForTopic -> InvalidToken = true.
	respBody = `{"reason":"DeviceTokenNotForTopic"}`
	res, err = client.SendSilentSync(context.Background(), "deadbeef0123456789abcdef01234567", "production", "", "req-126")
	if err != nil {
		t.Fatalf("SendSilentSync 400 topic: %v", err)
	}
	if !res.InvalidToken || res.Reason != "DeviceTokenNotForTopic" {
		t.Errorf("400 DeviceTokenNotForTopic res = %+v, want InvalidToken=true", res)
	}

	// 5. 429 TooManyRequests -> InvalidToken = false.
	respStatus = http.StatusTooManyRequests
	respBody = `{"reason":"TooManyRequests"}`
	res, err = client.SendSilentSync(context.Background(), "deadbeef0123456789abcdef01234567", "production", "", "req-127")
	if err != nil {
		t.Fatalf("SendSilentSync 429: %v", err)
	}
	if res.InvalidToken || res.Reason != "TooManyRequests" {
		t.Errorf("429 res = %+v, want InvalidToken=false", res)
	}

	// 6. Default endpoints for production vs sandbox.
	if got := defaultAPNSBaseURL("production"); got != apnsProdBaseURL {
		t.Errorf("prod base = %q", got)
	}
	if got := defaultAPNSBaseURL("sandbox"); got != apnsSandboxBaseURL {
		t.Errorf("sandbox base = %q", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPNSClientTransportErrorScrubsToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const secretToken = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{
				Op:  "Post",
				URL: r.URL.String(),
				Err: errors.New("dial tcp 17.188.165.10:443: connect: connection refused"),
			}
		}),
	}
	client, err := newAPNSClientWithKey(key, "KEY1234567", "TEAM123456", "com.example.puls", hc)
	if err != nil {
		t.Fatalf("newAPNSClientWithKey: %v", err)
	}
	_, err = client.SendSilentSync(context.Background(), secretToken, "production", "", "req-scrub")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("error leaked APNs device token: %q", err.Error())
	}
	if strings.Contains(err.Error(), "/3/device/") {
		t.Fatalf("error leaked /3/device/ path: %q", err.Error())
	}
}

func TestAPNSClient403ClearsCachedProviderToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var (
		authHeaders []string
		respStatus  = http.StatusOK
		respBody    = ""
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaders = append(authHeaders, r.Header.Get("authorization"))
		w.WriteHeader(respStatus)
		_, _ = w.Write([]byte(respBody))
	}))
	defer ts.Close()

	client, err := newAPNSClientWithKey(key, "KEY1234567", "TEAM123456", "com.example.puls", ts.Client())
	if err != nil {
		t.Fatalf("newAPNSClientWithKey: %v", err)
	}
	now := time.Unix(1_760_000_000, 0)
	client.now = func() time.Time { return now }
	client.baseURL = func(string) string { return ts.URL }

	// 1. Initial 200 populates cache.
	if _, err := client.SendSilentSync(context.Background(), "00112233445566778899aabbccddeeff", "production", "", "req-1"); err != nil {
		t.Fatalf("first send: %v", err)
	}

	// 2. 403 ExpiredProviderToken clears cache (still within 45m TTL).
	now = now.Add(5 * time.Minute)
	respStatus = http.StatusForbidden
	respBody = `{"reason":"ExpiredProviderToken"}`
	res, err := client.SendSilentSync(context.Background(), "00112233445566778899aabbccddeeff", "production", "", "req-2")
	if err != nil {
		t.Fatalf("403 send: %v", err)
	}
	if res.StatusCode != http.StatusForbidden || res.Reason != "ExpiredProviderToken" {
		t.Fatalf("403 res = %+v", res)
	}
	client.mu.Lock()
	cachedAfter403 := client.cachedToken
	client.mu.Unlock()
	if cachedAfter403 != "" {
		t.Fatalf("cachedToken was not cleared after 403")
	}

	// 3. Next request mints a fresh JWT even though still within 45m of original issue.
	now = now.Add(1 * time.Minute)
	respStatus = http.StatusOK
	respBody = ""
	if _, err := client.SendSilentSync(context.Background(), "00112233445566778899aabbccddeeff", "production", "", "req-3"); err != nil {
		t.Fatalf("third send: %v", err)
	}
	if len(authHeaders) != 3 {
		t.Fatalf("authHeaders count = %d, want 3", len(authHeaders))
	}
	if authHeaders[0] != authHeaders[1] {
		t.Errorf("second request should have reused cached JWT before 403")
	}
	if authHeaders[2] == authHeaders[1] {
		t.Errorf("third request reused invalidated JWT after 403")
	}
}
