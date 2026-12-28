package main

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultSyncTimeoutSeconds = 25
	minSyncTimeoutSeconds     = 1
	maxSyncTimeoutSeconds     = 25
	maxFreshnessMaxAgeSeconds = 86400
	maxAPILatestTypesPerCall  = 50
)

const descRequestSync = `Wake the user's iPhone via silent push to trigger an immediate raw-only sync of all applied Apple Health sample types (quantities, categories, sleep, workouts; activity rings and daily aggregates catch up on foreground or background processing syncs), ` +
	`wait up to timeout_seconds (1 to 25; default 25) for fresh batches to arrive, and return the latest quantity readings (metrics) with age_seconds. ` +
	`When a recent batch arrived within max_age_seconds (or the server's freshness default) and force is false, the server skips APNs and returns fresh_cached. ` +
	`Set force: true to bypass both freshness short-circuit and per-device push cooldown. ` +
	`Omit types to return all available latest quantity metrics, or name 1 to 10 quantity types. ` +
	`Call get_sleep, list_workouts, or get_activity_rings after sync to read non-quantity types. ` +
	`If the phone is locked, paused, offline, in cooldown, or ingest fails, the tool still returns the last-known metrics with sync_status explaining why.`

type requestSyncInput struct {
	Types          []string `json:"types,omitempty" jsonschema:"Data types by plain name or HealthKit identifier, e.g. heart rate, steps, weight. Optional; omit for all available latest metrics"`
	TimeoutSeconds *int     `json:"timeout_seconds,omitempty" jsonschema:"Seconds to wait for the phone to finish syncing, 1 to 25; default 25"`
	MaxAgeSeconds  *int     `json:"max_age_seconds,omitempty" jsonschema:"Optional freshness threshold in seconds. Skip APNs and return fresh_cached if a batch arrived within this window; 0 disables freshness short-circuit; omit for server default"`
	Force          bool     `json:"force,omitempty" jsonschema:"If true, bypass freshness short-circuit and per-device push cooldown"`
	User           string   `json:"user,omitempty" jsonschema:"A user_id from list_users. Optional; omit for the default person"`
}

type syncMetricEntry struct {
	Identifier string   `json:"identifier"`
	Unit       *string  `json:"unit,omitempty"`
	Value      *float64 `json:"value"`
	Timestamp  string   `json:"timestamp"`
	AgeSeconds int64    `json:"age_seconds"`
}

type requestSyncOutput struct {
	UserID          string            `json:"user_id,omitempty"`
	AsOf            string            `json:"as_of"`
	RequestID       string            `json:"request_id,omitempty"`
	SyncStatus      string            `json:"sync_status"`
	WaitedMS        int64             `json:"waited_ms"`
	DevicesPushed   int               `json:"devices_pushed"`
	APNSStatus      int               `json:"apns_status,omitempty"`
	APNSID          string            `json:"apns_id,omitempty"`
	APNSEnvironment string            `json:"apns_environment,omitempty"`
	BatchesReceived int64             `json:"batches_received"`
	SamplesReceived int64             `json:"samples_received"`
	Detail          string            `json:"detail,omitempty"`
	Metrics         []syncMetricEntry `json:"metrics"`
	Missing         []string          `json:"missing,omitempty"`
}

func requestSyncTool() *mcp.Tool {
	no := false
	yes := true
	return &mcp.Tool{
		Name:        "request_sync",
		Title:       "Request live sync",
		Description: descRequestSync,
		Annotations: &mcp.ToolAnnotations{
			Title:           "Request live sync",
			ReadOnlyHint:    false,
			IdempotentHint:  true,
			DestructiveHint: &no,
			OpenWorldHint:   &yes,
		},
	}
}

func clampSyncTimeoutSeconds(v *int) int {
	sec := defaultSyncTimeoutSeconds
	if v != nil {
		sec = *v
	}
	if sec < minSyncTimeoutSeconds {
		return minSyncTimeoutSeconds
	}
	if sec > maxSyncTimeoutSeconds {
		return maxSyncTimeoutSeconds
	}
	return sec
}

func (s *service) requestSync(ctx context.Context, req *mcp.CallToolRequest, in requestSyncInput) (*mcp.CallToolResult, any, error) {
	s = s.forContext(ctx)
	api, userID, err := s.scope(req, in.User)
	if err != nil {
		return nil, nil, err
	}

	var requestedTypes []string
	if len(cleanTypes(in.Types)) > 0 {
		requestedTypes, err = s.resolveTypes(ctx, api, in.Types)
		if err != nil {
			return nil, nil, err
		}
	}

	timeoutSec := clampSyncTimeoutSeconds(in.TimeoutSeconds)
	if in.MaxAgeSeconds != nil && (*in.MaxAgeSeconds < 0 || *in.MaxAgeSeconds > maxFreshnessMaxAgeSeconds) {
		return nil, nil, fmt.Errorf("max_age_seconds must be between 0 and %d", maxFreshnessMaxAgeSeconds)
	}
	syncRes, syncErr := s.ingest.RequestSync(ctx, userID, SyncRequest{
		TimeoutSeconds: timeoutSec,
		MaxAgeSeconds:  in.MaxAgeSeconds,
		Force:          in.Force,
	})

	out := requestSyncOutput{
		UserID:  userID,
		Metrics: []syncMetricEntry{},
	}
	if syncErr != nil {
		out.SyncStatus = "ingest_error"
		out.Detail = syncErr.Error()
	} else {
		out.RequestID = syncRes.RequestID
		out.SyncStatus = syncRes.SyncStatus
		out.WaitedMS = syncRes.WaitedMS
		out.DevicesPushed = syncRes.DevicesPushed
		out.APNSStatus = syncRes.APNSStatus
		out.APNSID = syncRes.APNSID
		out.APNSEnvironment = syncRes.APNSEnvironment
		out.BatchesReceived = syncRes.BatchesReceived
		out.SamplesReceived = syncRes.SamplesReceived
		out.Detail = syncRes.Detail
	}

	var metrics []LatestMetric
	if len(requestedTypes) > 0 {
		metrics, err = api.LatestMetrics(ctx, requestedTypes)
		if err != nil {
			return nil, nil, err
		}
	} else {
		metrics, err = fetchAllLatestQuantityMetrics(ctx, api)
		if err != nil {
			return nil, nil, err
		}
	}

	now := s.now()
	out.AsOf = now.In(s.location()).Format(time.RFC3339)
	out.Metrics = make([]syncMetricEntry, 0, len(metrics))
	returned := make(map[string]struct{}, len(metrics))
	for _, m := range metrics {
		returned[m.Identifier] = struct{}{}
		age := int64(now.Sub(time.UnixMilli(m.Timestamp)).Seconds())
		if age < 0 {
			age = 0
		}
		out.Metrics = append(out.Metrics, syncMetricEntry{
			Identifier: m.Identifier,
			Unit:       m.Unit,
			Value:      round4Ptr(m.Value),
			Timestamp:  formatInstant(m.Timestamp, s.location()),
			AgeSeconds: age,
		})
	}
	if len(requestedTypes) > 0 {
		out.Missing = missingTypes(requestedTypes, returned)
	}
	return jsonResult(out)
}

// fetchAllLatestQuantityMetrics discovers every quantity type in the user's
// catalog and fetches /v1/metrics/latest in chunks of maxAPILatestTypesPerCall
// (the product API rejects an empty types parameter and caps each request at 50).
func fetchAllLatestQuantityMetrics(ctx context.Context, api *APIClient) ([]LatestMetric, error) {
	catalog, err := api.CatalogTypes(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range catalog {
		if c.Kind == "quantity" {
			ids = append(ids, c.Identifier)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var all []LatestMetric
	for start := 0; start < len(ids); start += maxAPILatestTypesPerCall {
		end := min(start+maxAPILatestTypesPerCall, len(ids))
		batch, err := api.LatestMetrics(ctx, ids[start:end])
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
	}
	return all, nil
}

const descGetPushDiagnostics = `Inspect bounded, non-secret on-demand push sync diagnostics from server/ingest (GET /v1/push/diagnostics): ` +
	`recent push attempts, APNs status and IDs, per-device delivery or cooldown results, matched and late acknowledgements, and freshness/cooldown skips. ` +
	`Contains no APNs device tokens, keys, or secrets.`

type getPushDiagnosticsInput struct {
	Limit *int   `json:"limit,omitempty" jsonschema:"Maximum number of recent requests to return, 1 to 50; default 20"`
	User  string `json:"user,omitempty" jsonschema:"A user_id from list_users. Optional; omit for the default person"`
}

func (s *service) getPushDiagnostics(ctx context.Context, req *mcp.CallToolRequest, in getPushDiagnosticsInput) (*mcp.CallToolResult, any, error) {
	s = s.forContext(ctx)
	_, userID, err := s.scope(req, in.User)
	if err != nil {
		return nil, nil, err
	}
	limit := 0
	if in.Limit != nil {
		if *in.Limit < 1 || *in.Limit > 50 {
			return nil, nil, fmt.Errorf("limit must be between 1 and 50")
		}
		limit = *in.Limit
	}
	diag, err := s.ingest.GetPushDiagnostics(ctx, userID, limit)
	if err != nil {
		return nil, nil, err
	}
	return jsonResult(diag)
}
