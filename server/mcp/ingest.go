package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultIngestTimeout   = 35 * time.Second
	maxIngestResponseBytes = 1 << 20
)

// IngestClient triggers on-demand silent-push sync on server/ingest.
type IngestClient struct {
	base  *url.URL
	token string
	http  *http.Client
}

// SyncResult mirrors POST /v1/sync/request on server/ingest.
type SyncResult struct {
	RequestID       string `json:"request_id"`
	SyncStatus      string `json:"sync_status"`
	WaitedMS        int64  `json:"waited_ms"`
	BatchesReceived int64  `json:"batches_received"`
	SamplesReceived int64  `json:"samples_received"`
	DevicesPushed   int    `json:"devices_pushed"`
	APNSStatus      int    `json:"apns_status,omitempty"`
	APNSID          string `json:"apns_id,omitempty"`
	APNSEnvironment string `json:"apns_environment,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// NewIngestClient validates baseURL (discarding any userinfo, like NewAPIClient)
// and returns a client for POST /v1/sync/request.
func NewIngestClient(baseURL, token string, hc *http.Client) (*IngestClient, error) {
	trimmed := strings.TrimSpace(baseURL)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		shown := trimmed
		if u != nil {
			shown = u.Redacted()
		}
		return nil, fmt.Errorf("PULS_INGEST_URL %q must be an absolute http(s) URL such as http://ingest:8080", shown)
	}
	u.User = nil
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	if hc == nil {
		hc = &http.Client{Timeout: defaultIngestTimeout}
	}
	return &IngestClient{base: u, token: token, http: hc}, nil
}

// BaseURL returns the normalized ingest URL without credentials.
func (c *IngestClient) BaseURL() string { return c.base.Redacted() }

// SyncRequest is the POST /v1/sync/request body sent to server/ingest.
type SyncRequest struct {
	TimeoutSeconds int  `json:"timeout_seconds"`
	MaxAgeSeconds  *int `json:"max_age_seconds,omitempty"`
	Force          bool `json:"force,omitempty"`
}

// RequestSync asks server/ingest to send a silent push and wait for the phone to upload.
func (c *IngestClient) RequestSync(ctx context.Context, userID string, syncReq SyncRequest) (*SyncResult, error) {
	u := *c.base
	u.Path = c.base.Path + "/v1/sync/request"
	payload, err := json.Marshal(syncReq)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if userID != "" {
		req.Header.Set("X-User-ID", userID)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ingest unreachable at %s: %w", c.BaseURL(), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIngestResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading ingest response: %w", err)
	}
	if len(body) > maxIngestResponseBytes {
		return nil, fmt.Errorf("ingest response exceeds %d bytes", maxIngestResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("ingest returned %d %s: %s", resp.StatusCode, http.StatusText(resp.StatusCode), apiErrorMessage(body))
	}
	var out SyncResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("ingest returned malformed JSON: %w", err)
	}
	return &out, nil
}
