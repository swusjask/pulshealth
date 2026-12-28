package main

import (
	"bytes"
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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	apnsProdBaseURL    = "https://api.push.apple.com"
	apnsSandboxBaseURL = "https://api.sandbox.push.apple.com"
	apnsTokenTTL       = 45 * time.Minute
	apnsRequestTimeout = 10 * time.Second
	apnsPushExpiration = 30 * time.Second
	apnsCollapseID     = "puls-health-sync"
)

var apnsIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{10}$`)

// apnsConfig holds the optional APNs provider credentials read from env.
type apnsConfig struct {
	KeyPath  string
	KeyID    string
	TeamID   string
	BundleID string
}

// loadAPNSConfig reads APNS_* env vars. All empty disables APNs cleanly;
// any partial configuration or placeholder value fails startup fast.
// APNS_BUNDLE_ID and APNS_TOPIC are accepted interchangeably.
func loadAPNSConfig(getenv func(string) string) (*apnsConfig, error) {
	bundleID := strings.TrimSpace(getenv("APNS_BUNDLE_ID"))
	bundleEnvName := "APNS_BUNDLE_ID"
	if bundleID == "" {
		bundleID = strings.TrimSpace(getenv("APNS_TOPIC"))
		if bundleID != "" {
			bundleEnvName = "APNS_TOPIC"
		}
	}
	cfg := apnsConfig{
		KeyPath:  strings.TrimSpace(getenv("APNS_KEY_PATH")),
		KeyID:    strings.TrimSpace(getenv("APNS_KEY_ID")),
		TeamID:   strings.TrimSpace(getenv("APNS_TEAM_ID")),
		BundleID: bundleID,
	}
	if cfg.KeyPath == "" && cfg.KeyID == "" && cfg.TeamID == "" && cfg.BundleID == "" {
		return nil, nil
	}
	for _, pair := range [][2]string{
		{"APNS_KEY_PATH", cfg.KeyPath},
		{"APNS_KEY_ID", cfg.KeyID},
		{"APNS_TEAM_ID", cfg.TeamID},
		{bundleEnvName, cfg.BundleID},
	} {
		if err := refusePlaceholder(pair[0], pair[1]); err != nil {
			return nil, err
		}
	}
	var missing []string
	if cfg.KeyPath == "" {
		missing = append(missing, "APNS_KEY_PATH")
	}
	if cfg.KeyID == "" {
		missing = append(missing, "APNS_KEY_ID")
	}
	if cfg.TeamID == "" {
		missing = append(missing, "APNS_TEAM_ID")
	}
	if cfg.BundleID == "" {
		missing = append(missing, "APNS_BUNDLE_ID/APNS_TOPIC")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("incomplete APNs configuration: missing %s", strings.Join(missing, ", "))
	}
	if !apnsIDPattern.MatchString(cfg.KeyID) {
		return nil, errors.New("APNS_KEY_ID must be a 10-character alphanumeric key identifier")
	}
	if !apnsIDPattern.MatchString(cfg.TeamID) {
		return nil, errors.New("APNS_TEAM_ID must be a 10-character alphanumeric team identifier")
	}
	return &cfg, nil
}

// PushResult is the outcome of one APNs HTTP/2 delivery attempt.
type PushResult struct {
	StatusCode   int
	Reason       string
	InvalidToken bool
	APNSID       string
}

// APNSClient sends silent push notifications to Apple Push Notification service
// over HTTP/2 using ES256 provider JWTs.
type APNSClient struct {
	key      *ecdsa.PrivateKey
	keyID    string
	teamID   string
	bundleID string
	http     *http.Client
	now      func() time.Time
	baseURL  func(env string) string

	mu          sync.Mutex
	cachedToken string
	tokenIssued time.Time
}

// NewAPNSClient loads the PKCS#8 ECDSA P-256 .p8 key file and builds an APNs client.
func NewAPNSClient(cfg apnsConfig, hc *http.Client) (*APNSClient, error) {
	pemBytes, err := os.ReadFile(cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("read APNS_KEY_PATH: %w", err)
	}
	key, err := parseAPNSPrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse APNS_KEY_PATH: %w", err)
	}
	return newAPNSClientWithKey(key, cfg.KeyID, cfg.TeamID, cfg.BundleID, hc)
}

func newAPNSClientWithKey(key *ecdsa.PrivateKey, keyID, teamID, bundleID string, hc *http.Client) (*APNSClient, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("APNs key must be an ECDSA P-256 private key")
	}
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = true
		hc = &http.Client{
			Transport: tr,
			Timeout:   apnsRequestTimeout,
		}
	}
	return &APNSClient{
		key:      key,
		keyID:    keyID,
		teamID:   teamID,
		bundleID: bundleID,
		http:     hc,
		now:      time.Now,
		baseURL:  defaultAPNSBaseURL,
	}, nil
}

func defaultAPNSBaseURL(env string) string {
	if env == "sandbox" {
		return apnsSandboxBaseURL
	}
	return apnsProdBaseURL
}

func parseAPNSPrivateKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected ECDSA private key, got %T", parsed)
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("APNs private key must use P-256 curve")
	}
	return key, nil
}

// providerToken returns a valid ES256 provider JWT, reusing a cached token for
// up to apnsTokenTTL (45 minutes; Apple allows 60 minutes).
func (c *APNSClient) providerToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if c.cachedToken != "" && now.Sub(c.tokenIssued) < apnsTokenTTL {
		return c.cachedToken, nil
	}

	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{Alg: "ES256", Kid: c.keyID})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{Iss: c.teamID, Iat: now.Unix()})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign APNs JWT: %w", err)
	}
	var rawSig [64]byte
	r.FillBytes(rawSig[0:32])
	s.FillBytes(rawSig[32:64])

	tok := signingInput + "." + base64.RawURLEncoding.EncodeToString(rawSig[:])
	c.cachedToken = tok
	c.tokenIssued = now
	return tok, nil
}

type apnsSilentPayload struct {
	APS  apnsAPS  `json:"aps"`
	Puls apnsPuls `json:"puls"`
}

type apnsAPS struct {
	ContentAvailable int `json:"content-available"`
}

type apnsPuls struct {
	RequestID string `json:"request_id"`
}

func sanitizeAPNSError(err error, token string) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	for errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[redacted]")
		msg = strings.ReplaceAll(msg, strings.ToLower(token), "[redacted]")
		msg = strings.ReplaceAll(msg, strings.ToUpper(token), "[redacted]")
	}
	if strings.Contains(msg, "/3/device/") {
		return errors.New("APNs request failed: transport error")
	}
	return fmt.Errorf("APNs request failed: %s", msg)
}

// SendSilentSync delivers a background content-available push requesting a
// full incremental HealthKit sync.
func (c *APNSClient) SendSilentSync(ctx context.Context, token, environment, bundleID, requestID string) (PushResult, error) {
	jwt, err := c.providerToken()
	if err != nil {
		return PushResult{}, err
	}
	topic := strings.TrimSpace(bundleID)
	if topic == "" {
		topic = c.bundleID
	}
	body, err := json.Marshal(apnsSilentPayload{
		APS:  apnsAPS{ContentAvailable: 1},
		Puls: apnsPuls{RequestID: requestID},
	})
	if err != nil {
		return PushResult{}, err
	}

	endpoint := strings.TrimRight(c.baseURL(environment), "/") + "/3/device/" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return PushResult{}, sanitizeAPNSError(err, token)
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", "background")
	req.Header.Set("apns-priority", "5")
	req.Header.Set("apns-expiration", strconv.FormatInt(c.now().Add(apnsPushExpiration).Unix(), 10))
	req.Header.Set("apns-collapse-id", apnsCollapseID)
	req.Header.Set("content-type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return PushResult{}, sanitizeAPNSError(err, token)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	res := PushResult{
		StatusCode: resp.StatusCode,
		APNSID:     resp.Header.Get("apns-id"),
	}
	if resp.StatusCode == http.StatusForbidden {
		c.mu.Lock()
		c.cachedToken = ""
		c.tokenIssued = time.Time{}
		c.mu.Unlock()
	}
	if resp.StatusCode != http.StatusOK {
		var errPayload struct {
			Reason string `json:"reason"`
		}
		if json.Unmarshal(respBody, &errPayload) == nil && errPayload.Reason != "" {
			res.Reason = errPayload.Reason
		} else {
			res.Reason = http.StatusText(resp.StatusCode)
		}
		res.InvalidToken = resp.StatusCode == http.StatusGone ||
			(resp.StatusCode == http.StatusBadRequest &&
				(res.Reason == "BadDeviceToken" || res.Reason == "DeviceTokenNotForTopic"))
	}
	return res, nil
}
