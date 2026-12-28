package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestLoadConfigIngestPlaceholderRefused(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	if _, err := loadConfig(env(map[string]string{
		"PULS_API_TOKEN":    "real-api-token",
		"PULS_INGEST_URL":   "http://ingest:8080",
		"PULS_INGEST_TOKEN": "change-me",
	})); err == nil || !strings.Contains(err.Error(), "PULS_INGEST_TOKEN") {
		t.Fatalf("placeholder PULS_INGEST_TOKEN err = %v, want placeholder error", err)
	}
	cfg, err := loadConfig(env(map[string]string{
		"PULS_API_TOKEN":  "real-api-token",
		"PULS_INGEST_URL": "http://ingest:8080",
	}))
	if err != nil {
		t.Fatalf("empty PULS_INGEST_TOKEN err = %v, want nil", err)
	}
	if cfg.ingestToken != "" {
		t.Errorf("ingestToken = %q, want empty", cfg.ingestToken)
	}
}

func TestRequestSyncToolRegistrationAndAnnotations(t *testing.T) {
	f := newFakeAPI(t)
	s := f.service(t, "UTC")

	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"request_id":"r1","sync_status":"up_to_date"}`))
	}))
	defer ingestSrv.Close()

	ic, err := NewIngestClient(ingestSrv.URL, "ingest-secret", ingestSrv.Client())
	if err != nil {
		t.Fatalf("NewIngestClient: %v", err)
	}
	s.ingest = ic

	server := s.newServer("test")
	ctx := context.Background()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(toolNames(tools), "request_sync") {
		t.Fatalf("request_sync missing from tools: %v", toolNames(tools))
	}
	for _, tool := range tools.Tools {
		if tool.Name != "request_sync" {
			continue
		}
		a := tool.Annotations
		if a == nil {
			t.Fatal("request_sync missing annotations")
		}
		if a.ReadOnlyHint {
			t.Error("ReadOnlyHint = true, want false")
		}
		if !a.IdempotentHint {
			t.Error("IdempotentHint = false, want true")
		}
		if a.DestructiveHint == nil || *a.DestructiveHint {
			t.Errorf("DestructiveHint = %v, want false", a.DestructiveHint)
		}
		if a.OpenWorldHint == nil || !*a.OpenWorldHint {
			t.Errorf("OpenWorldHint = %v, want true", a.OpenWorldHint)
		}
		if !strings.Contains(tool.Description, "default 25") || !strings.Contains(tool.Description, "max_age_seconds") || !strings.Contains(tool.Description, "force") {
			t.Errorf("description missing P1/P2 guidance: %q", tool.Description)
		}
	}
}

func TestRequestSync_WithTypesAndAgeSeconds(t *testing.T) {
	f := newFakeAPI(t)
	now := time.Date(2026, 9, 7, 8, 0, 0, 0, time.UTC)
	hrTs := now.Add(-45 * time.Second).UnixMilli()
	bpm := "count/min"
	hrVal := 68.5

	f.respond("/v1/catalog/types", http.StatusOK, map[string]any{
		"types": []CatalogType{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Kind: "quantity", Unit: &bpm},
			{Identifier: "HKQuantityTypeIdentifierBodyMass", Kind: "quantity"},
		},
	})
	f.respond("/v1/metrics/latest", http.StatusOK, map[string]any{
		"metrics": []LatestMetric{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Unit: &bpm, Value: &hrVal, Timestamp: hrTs},
		},
	})

	var gotAuth, gotUser string
	var gotTimeout int
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUser = r.Header.Get("X-User-ID")
		var body struct {
			TimeoutSeconds int `json:"timeout_seconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotTimeout = body.TimeoutSeconds
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-1","sync_status":"synced","waited_ms":1200,"batches_received":2,"samples_received":40,"devices_pushed":1}`))
	}))
	defer ingestSrv.Close()

	s := f.service(t, "UTC")
	s.now = func() time.Time { return now }
	ic, _ := NewIngestClient(ingestSrv.URL, "ingest-tok", ingestSrv.Client())
	s.ingest = ic

	tooHigh := 99
	var out requestSyncOutput
	res, _, err := s.requestSync(context.Background(), nil, requestSyncInput{
		Types:          []string{"heart rate", "HKQuantityTypeIdentifierBodyMass"},
		TimeoutSeconds: &tooHigh,
	})
	resultJSON(t, res, err, &out)

	if gotAuth != "Bearer ingest-tok" {
		t.Errorf("ingest auth = %q", gotAuth)
	}
	if gotUser != "" {
		t.Errorf("ingest X-User-ID = %q, want empty for default user", gotUser)
	}
	if gotTimeout != 25 {
		t.Errorf("timeout_seconds = %d, want clamped 25", gotTimeout)
	}
	if out.SyncStatus != "synced" || out.WaitedMS != 1200 || out.BatchesReceived != 2 || out.SamplesReceived != 40 {
		t.Errorf("sync output = %+v", out)
	}
	if len(out.Metrics) != 1 || out.Metrics[0].AgeSeconds != 45 {
		t.Errorf("metrics = %+v, want 1 metric with age_seconds=45", out.Metrics)
	}
	if len(out.Missing) != 1 || out.Missing[0] != "HKQuantityTypeIdentifierBodyMass" {
		t.Errorf("missing = %v, want [HKQuantityTypeIdentifierBodyMass]", out.Missing)
	}
}

func TestRequestSync_OmittedTypesFetchesCatalogQuantityMetrics(t *testing.T) {
	f := newFakeAPI(t)
	now := time.Date(2026, 9, 7, 8, 0, 0, 0, time.UTC)
	ts := now.Add(-10 * time.Second).UnixMilli()
	bpm := "count/min"
	val := 72.0

	f.respond("/v1/catalog/types", http.StatusOK, map[string]any{
		"types": []CatalogType{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Kind: "quantity"},
			{Identifier: "HKCategoryTypeIdentifierSleepAnalysis", Kind: "category"},
		},
	})
	var gotTypesParam string
	f.routes["/v1/metrics/latest"] = func(w http.ResponseWriter, r *http.Request) {
		gotTypesParam = r.URL.Query().Get("types")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metrics": []LatestMetric{
				{Identifier: "HKQuantityTypeIdentifierHeartRate", Unit: &bpm, Value: &val, Timestamp: ts},
			},
		})
	}

	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-2","sync_status":"up_to_date","waited_ms":500,"devices_pushed":1}`))
	}))
	defer ingestSrv.Close()

	s := f.service(t, "UTC")
	s.now = func() time.Time { return now }
	ic, _ := NewIngestClient(ingestSrv.URL, "ingest-tok", ingestSrv.Client())
	s.ingest = ic

	var out requestSyncOutput
	res, _, err := s.requestSync(context.Background(), nil, requestSyncInput{})
	resultJSON(t, res, err, &out)

	if gotTypesParam != "HKQuantityTypeIdentifierHeartRate" {
		t.Errorf("latest types query = %q, want only quantity type", gotTypesParam)
	}
	if out.SyncStatus != "up_to_date" || len(out.Metrics) != 1 || out.Metrics[0].AgeSeconds != 10 {
		t.Errorf("output = %+v", out)
	}
}

func TestRequestSync_IngestErrorStillReturnsLastKnownMetrics(t *testing.T) {
	f := newFakeAPI(t)
	now := time.Date(2026, 9, 7, 8, 0, 0, 0, time.UTC)
	ts := now.Add(-300 * time.Second).UnixMilli()
	bpm := "count/min"
	val := 61.0

	f.respond("/v1/catalog/types", http.StatusOK, map[string]any{
		"types": []CatalogType{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Kind: "quantity", Unit: &bpm},
			{Identifier: "HKQuantityTypeIdentifierBodyMass", Kind: "quantity"},
		},
	})
	f.respond("/v1/metrics/latest", http.StatusOK, map[string]any{
		"metrics": []LatestMetric{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Unit: &bpm, Value: &val, Timestamp: ts},
		},
	})

	// Closed test server simulates network failure to ingest.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	s := f.service(t, "UTC")
	s.now = func() time.Time { return now }
	ic, _ := NewIngestClient(deadURL, "ingest-tok", nil)
	s.ingest = ic

	var out requestSyncOutput
	res, _, err := s.requestSync(context.Background(), nil, requestSyncInput{
		Types: []string{"HKQuantityTypeIdentifierHeartRate"},
	})
	resultJSON(t, res, err, &out)

	if out.SyncStatus != "ingest_error" {
		t.Fatalf("sync_status = %q, want ingest_error", out.SyncStatus)
	}
	if out.Detail == "" {
		t.Error("expected non-empty detail on ingest_error")
	}
	if len(out.Metrics) != 1 || out.Metrics[0].AgeSeconds != 300 {
		t.Errorf("metrics = %+v, want last-known metric with age_seconds=300", out.Metrics)
	}
}

func TestRequestSync_EnforcesPinnedUserScope(t *testing.T) {
	f := newFakeAPI(t)
	s := f.service(t, "UTC")
	s.api = s.api.ForUser("11111111-1111-4111-8111-111111111111")
	ic, _ := NewIngestClient("http://127.0.0.1:8080", "tok", nil)
	s.ingest = ic

	_, _, err := s.requestSync(context.Background(), nil, requestSyncInput{
		User: "22222222-2222-4222-8222-222222222222",
	})
	wantToolError(t, err, "pinned")
}

func TestRequestSync_PropagatesAPNSReceiptMetadata(t *testing.T) {
	now := time.Date(2026, 12, 28, 7, 0, 0, 0, time.UTC)
	f := newFakeAPI(t)
	hrVal := 72.0
	hrUnit := "count/min"
	f.respond("/v1/catalog/types", http.StatusOK, map[string]any{
		"types": []CatalogType{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Kind: "quantity", Unit: &hrUnit},
		},
	})
	f.respond("/v1/metrics/latest", http.StatusOK, map[string]any{
		"metrics": []LatestMetric{{
			Identifier: "HKQuantityTypeIdentifierHeartRate",
			Unit:       &hrUnit,
			Value:      &hrVal,
			Timestamp:  now.Add(-60 * time.Second).UnixMilli(),
		}},
	})
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-123","sync_status":"timeout","waited_ms":1000,"devices_pushed":1,"apns_status":200,"apns_id":"apple-id-999","apns_environment":"production"}`))
	}))
	defer ingestSrv.Close()

	s := f.service(t, "UTC")
	s.now = func() time.Time { return now }
	ic, _ := NewIngestClient(ingestSrv.URL, "ingest-tok", ingestSrv.Client())
	s.ingest = ic

	var out requestSyncOutput
	res, _, err := s.requestSync(context.Background(), nil, requestSyncInput{
		Types: []string{"HKQuantityTypeIdentifierHeartRate"},
	})
	resultJSON(t, res, err, &out)
	if out.RequestID != "req-123" || out.DevicesPushed != 1 || out.APNSStatus != 200 || out.APNSID != "apple-id-999" || out.APNSEnvironment != "production" {
		t.Fatalf("unexpected APNs metadata in MCP output: %+v", out)
	}
}

func TestRequestSync_DefaultTimeout25AndPassThroughMaxAgeForce(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	f := newFakeAPI(t)
	hrVal := 64.0
	hrUnit := "count/min"
	f.respond("/v1/catalog/types", http.StatusOK, map[string]any{
		"types": []CatalogType{
			{Identifier: "HKQuantityTypeIdentifierHeartRate", Kind: "quantity", Unit: &hrUnit},
		},
	})
	f.respond("/v1/metrics/latest", http.StatusOK, map[string]any{
		"metrics": []LatestMetric{{
			Identifier: "HKQuantityTypeIdentifierHeartRate",
			Unit:       &hrUnit,
			Value:      &hrVal,
			Timestamp:  now.Add(-20 * time.Second).UnixMilli(),
		}},
	})

	var got SyncRequest
	var nextResp string
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = SyncRequest{}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nextResp))
	}))
	defer ingestSrv.Close()

	s := f.service(t, "UTC")
	s.now = func() time.Time { return now }
	ic, _ := NewIngestClient(ingestSrv.URL, "ingest-tok", ingestSrv.Client())
	s.ingest = ic

	// 1. Default timeout is 25, max_age_seconds omitted, force false -> fresh_cached returned with metrics.
	nextResp = `{"request_id":"req-fc","sync_status":"fresh_cached","waited_ms":2,"devices_pushed":0,"detail":"recent batch ingested 20s ago"}`
	var out requestSyncOutput
	res, _, err := s.requestSync(context.Background(), nil, requestSyncInput{
		Types: []string{"HKQuantityTypeIdentifierHeartRate"},
	})
	resultJSON(t, res, err, &out)
	if got.TimeoutSeconds != 25 || got.MaxAgeSeconds != nil || got.Force {
		t.Fatalf("default SyncRequest = %+v, want timeout=25 max_age=nil force=false", got)
	}
	if out.SyncStatus != "fresh_cached" || out.DevicesPushed != 0 || len(out.Metrics) != 1 {
		t.Fatalf("fresh_cached output = %+v", out)
	}

	// 2. Explicit max_age_seconds and force: true are passed through.
	maxAge := 60
	nextResp = `{"request_id":"req-force","sync_status":"synced","waited_ms":800,"devices_pushed":1,"batches_received":1,"samples_received":5}`
	res, _, err = s.requestSync(context.Background(), nil, requestSyncInput{
		Types:         []string{"HKQuantityTypeIdentifierHeartRate"},
		MaxAgeSeconds: &maxAge,
		Force:         true,
	})
	resultJSON(t, res, err, &out)
	if got.MaxAgeSeconds == nil || *got.MaxAgeSeconds != 60 || !got.Force {
		t.Fatalf("explicit SyncRequest = %+v, want max_age=60 force=true", got)
	}
	if out.SyncStatus != "synced" || out.DevicesPushed != 1 {
		t.Fatalf("force output = %+v", out)
	}

	// 3. max_age_seconds=0 passes through and cooldown still returns metrics.
	zero := 0
	nextResp = `{"request_id":"req-cd","sync_status":"cooldown","waited_ms":1,"devices_pushed":0,"detail":"all 1 active device(s) in push cooldown; retry in 120s"}`
	res, _, err = s.requestSync(context.Background(), nil, requestSyncInput{
		Types:         []string{"HKQuantityTypeIdentifierHeartRate"},
		MaxAgeSeconds: &zero,
	})
	resultJSON(t, res, err, &out)
	if got.MaxAgeSeconds == nil || *got.MaxAgeSeconds != 0 {
		t.Fatalf("zero SyncRequest = %+v, want max_age=0", got)
	}
	if out.SyncStatus != "cooldown" || len(out.Metrics) != 1 {
		t.Fatalf("cooldown output = %+v", out)
	}

	// 4. Out-of-range max_age_seconds (<0 or >86400) returns an error.
	neg := -10
	_, _, err = s.requestSync(context.Background(), nil, requestSyncInput{
		Types:         []string{"HKQuantityTypeIdentifierHeartRate"},
		MaxAgeSeconds: &neg,
	})
	wantToolError(t, err, "max_age_seconds")

	tooLarge := 86401
	_, _, err = s.requestSync(context.Background(), nil, requestSyncInput{
		Types:         []string{"HKQuantityTypeIdentifierHeartRate"},
		MaxAgeSeconds: &tooLarge,
	})
	wantToolError(t, err, "max_age_seconds")
}

func TestGetPushDiagnostics_RegisteredScopedAndValidated(t *testing.T) {
	f := newFakeAPI(t)
	var gotPath, gotLimit, gotUser, gotAuth string
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotLimit = r.URL.Query().Get("limit")
		gotUser = r.Header.Get("X-User-ID")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id":"00000000-0000-0000-0000-000000000000","apns_configured":true,"default_timeout_seconds":25,"cooldown_seconds":180,"freshness_max_age_seconds":180,"active_devices":1,"recent_requests":[{"request_id":"req-1","started_at":"2026-12-28T10:00:00Z","sync_status":"timeout","devices_pushed":1,"apns_status":200,"apns_id":"apns-1","acks":[{"device_id":"iphone","status":"synced","received_at":"2026-12-28T10:00:46Z","latency_ms":46000,"late":true,"batches_sent":1,"samples_sent":2}]}]}`))
	}))
	defer ingestSrv.Close()

	s := f.service(t, "UTC")
	ic, _ := NewIngestClient(ingestSrv.URL, "ingest-tok", ingestSrv.Client())
	s.ingest = ic

	// Tool is listed when s.ingest is configured.
	tools, err := connectInMemory(t, s).ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if !slices.Contains(toolNames(tools), "get_push_diagnostics") {
		t.Fatalf("get_push_diagnostics missing from tools: %v", toolNames(tools))
	}

	limit := 10
	var out PushDiagnostics
	res, _, err := s.getPushDiagnostics(context.Background(), nil, getPushDiagnosticsInput{Limit: &limit})
	resultJSON(t, res, err, &out)
	if gotPath != "/v1/push/diagnostics" || gotLimit != "10" || gotAuth != "Bearer ingest-tok" {
		t.Fatalf("request = path:%q limit:%q auth:%q", gotPath, gotLimit, gotAuth)
	}
	if gotUser != "" || !out.APNSConfigured || out.DefaultTimeoutSeconds != 25 || len(out.RecentRequests) != 1 {
		t.Fatalf("diag = %+v", out)
	}
	if len(out.RecentRequests[0].Acks) != 1 || !out.RecentRequests[0].Acks[0].Late {
		t.Fatalf("late ack not preserved: %+v", out.RecentRequests[0].Acks)
	}

	// Out-of-range limit rejected.
	zero := 0
	_, _, err = s.getPushDiagnostics(context.Background(), nil, getPushDiagnosticsInput{Limit: &zero})
	wantToolError(t, err, "limit")
	big := 51
	_, _, err = s.getPushDiagnostics(context.Background(), nil, getPushDiagnosticsInput{Limit: &big})
	wantToolError(t, err, "limit")

	// Pinned user scope enforced.
	s.api = s.api.ForUser("11111111-1111-4111-8111-111111111111")
	_, _, err = s.getPushDiagnostics(context.Background(), nil, getPushDiagnosticsInput{
		User: "22222222-2222-4222-8222-222222222222",
	})
	wantToolError(t, err, "pinned")
}
