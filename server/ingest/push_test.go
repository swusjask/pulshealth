package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakePushStore struct {
	mu             sync.Mutex
	tokens         map[string]pushToken // key: userID + "|" + deviceID
	lastPushStatus map[string]string    // key: userID + "|" + deviceID
	invalid        map[string]bool
	attempts       []string
	lastIngest     map[string]time.Time
	lastIngestErr  error
	onLastIngest   func(userID string) (time.Time, error)
	now            func() time.Time
}

func newFakePushStore() *fakePushStore {
	return &fakePushStore{
		tokens:         make(map[string]pushToken),
		lastPushStatus: make(map[string]string),
		invalid:        make(map[string]bool),
		lastIngest:     make(map[string]time.Time),
	}
}

func (f *fakePushStore) UpsertPushToken(_ context.Context, t pushToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := t.UserID + "|" + t.DeviceID
	if prev, ok := f.tokens[k]; ok {
		if prev.APNSToken == t.APNSToken {
			if t.LastPushAt == nil {
				t.LastPushAt = prev.LastPushAt
			} else {
				f.lastPushStatus[k] = "200"
			}
		} else {
			t.LastPushAt = nil
			delete(f.lastPushStatus, k)
		}
	} else if t.LastPushAt != nil {
		f.lastPushStatus[k] = "200"
	}
	f.tokens[k] = t
	delete(f.invalid, k)
	return nil
}

func (f *fakePushStore) DeletePushToken(_ context.Context, userID, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := userID + "|" + deviceID
	delete(f.tokens, k)
	delete(f.lastPushStatus, k)
	delete(f.invalid, k)
	return nil
}

func (f *fakePushStore) ActivePushTokens(_ context.Context, userID string) ([]pushToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []pushToken
	for k, t := range f.tokens {
		if t.UserID == userID && !f.invalid[k] {
			cp := t
			if f.lastPushStatus[k] != "200" {
				cp.LastPushAt = nil
			}
			out = append(out, cp)
		}
	}
	return out, nil
}

func (f *fakePushStore) RecordPushAttempt(_ context.Context, userID, deviceID, apnsToken, status string, invalidate bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := userID + "|" + deviceID
	cur, ok := f.tokens[k]
	if !ok || cur.APNSToken != apnsToken {
		return nil
	}
	now := time.Now().UTC()
	if f.now != nil {
		now = f.now().UTC()
	}
	cur.LastPushAt = &now
	f.tokens[k] = cur
	f.lastPushStatus[k] = status
	f.attempts = append(f.attempts, k+":"+status)
	if invalidate {
		f.invalid[k] = true
	}
	return nil
}

func (f *fakePushStore) LastIngestAt(_ context.Context, userID string) (time.Time, error) {
	f.mu.Lock()
	hook := f.onLastIngest
	err := f.lastIngestErr
	ts := f.lastIngest[userID]
	f.mu.Unlock()
	if hook != nil {
		return hook(userID)
	}
	if err != nil {
		return time.Time{}, err
	}
	return ts, nil
}

type fakePushSender struct {
	fn    func(ctx context.Context, token, env, bundleID, reqID string) (PushResult, error)
	calls atomic.Int32
}

func (f *fakePushSender) SendSilentSync(ctx context.Context, token, env, bundleID, reqID string) (PushResult, error) {
	f.calls.Add(1)
	if f.fn != nil {
		return f.fn(ctx, token, env, bundleID, reqID)
	}
	return PushResult{StatusCode: http.StatusOK}, nil
}

func authJSONRequest(method, path, token, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestPushTokenRegisterDeleteAndAuthz(t *testing.T) {
	fs := &fakeStore{}
	ps := newFakePushStore()
	srv := newTestServer(fs)
	srv.pushTokens = ps
	const colKey = "pck_0123456789abcdef0123456789abcdef0123456789a"
	srv.collectionKeys = []string{colKey}

	invitedTok := "puls_invited_token_1234567890"
	deviceTok := "puls_device_token_1234567890"
	srv.tokens = &fakeTokenMap{
		byHash: map[string]deviceToken{
			string(hashToken(invitedTok)): {
				ID:      7,
				UserID:  defaultUserID,
				Status:  "active",
				Invited: true,
			},
			string(hashToken(deviceTok)): {
				ID:     8,
				UserID: defaultUserID,
				Status: "active",
			},
		},
	}
	h := srv.routes()

	// Valid registration.
	validBody := `{"device_id":"iphone-1","token":"AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899","environment":"production","bundle_id":"com.example.puls"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/token", "secret", validBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("register status = %d, body = %s", rec.Code, rec.Body.String())
	}
	active, _ := ps.ActivePushTokens(context.Background(), defaultUserID)
	if len(active) != 1 || active[0].APNSToken != "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899" {
		t.Fatalf("active tokens = %+v", active)
	}

	// Invalid payloads -> 400.
	for _, bad := range []string{
		`{"device_id":"","token":"aabbccddeeff00112233445566778899","environment":"production"}`,
		`{"device_id":"iphone-1","token":"not-hex-token","environment":"production"}`,
		`{"device_id":"iphone-1","token":"aabbcc","environment":"production"}`,
		`{"device_id":"iphone-1","token":"aabbccddeeff00112233445566778899","environment":"staging"}`,
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/token", "secret", bad))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad body %s -> status %d, want 400", bad, rec.Code)
		}
	}

	// Invited and collection tokens forbidden (403) on all push/sync routes.
	colTok := personToken(colKey, defaultUserID)
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/v1/push/token", validBody},
		{http.MethodDelete, "/v1/push/token?device_id=iphone-1", ""},
		{http.MethodPost, "/v1/push/ack", `{"request_id":"r1","status":"synced"}`},
		{http.MethodGet, "/v1/push/diagnostics", ""},
		{http.MethodPost, "/v1/sync/request", `{}`},
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(tc.method, tc.path, invitedTok, tc.body))
		if rec.Code != http.StatusForbidden {
			t.Errorf("invited %s %s -> %d, want 403", tc.method, tc.path, rec.Code)
		}

		req := authJSONRequest(tc.method, tc.path, colTok, tc.body)
		req.Header.Set("X-User-ID", defaultUserID)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("collection %s %s -> %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	// Delete via query param.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodDelete, "/v1/push/token?device_id=iphone-1", "secret", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d", rec.Code)
	}
	active, _ = ps.ActivePushTokens(context.Background(), defaultUserID)
	if len(active) != 0 {
		t.Fatalf("expected 0 tokens after delete, got %d", len(active))
	}

	// Capabilities advertises pushSync ONLY when APNs is configured AND caller is allowed.
	hasPushSync := func(tok string, withUserHeader bool) bool {
		req := authJSONRequest(http.MethodGet, "/v1/capabilities", tok, "")
		if withUserHeader {
			req.Header.Set("X-User-ID", defaultUserID)
		}
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("capabilities status = %d", r.Code)
		}
		var caps capabilities
		if err := json.Unmarshal(r.Body.Bytes(), &caps); err != nil {
			t.Fatalf("decode capabilities: %v", err)
		}
		return slices.Contains(caps.Features, featurePushSync)
	}

	if hasPushSync("secret", false) || hasPushSync(deviceTok, false) {
		t.Error("pushSync advertised when APNs is nil")
	}

	srv.apns = &fakePushSender{}
	if !hasPushSync("secret", false) {
		t.Error("pushSync missing for shared token when APNs is configured")
	}
	if !hasPushSync(deviceTok, false) {
		t.Error("pushSync missing for device token when APNs is configured")
	}
	if hasPushSync(invitedTok, false) {
		t.Error("pushSync advertised for invited token")
	}
	if hasPushSync(colTok, true) {
		t.Error("pushSync advertised for collection token")
	}
	if slices.Contains(capabilityFeatures, featurePushSync) {
		t.Error("static capabilityFeatures must not contain pushSync")
	}
}

func TestSyncRequestStatusesAndInvalidation(t *testing.T) {
	fs := &fakeStore{}
	ps := newFakePushStore()
	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	h := srv.routes()

	// 1. APNs not configured.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.SyncStatus != "apns_not_configured" {
		t.Fatalf("sync_status = %q, want apns_not_configured", resp.SyncStatus)
	}

	// 2. No device token.
	sender := &fakePushSender{}
	srv.apns = sender
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.SyncStatus != "no_device_token" {
		t.Fatalf("sync_status = %q, want no_device_token", resp.SyncStatus)
	}

	// 3. APNs returns 410 Unregistered -> apns_error + token invalidated.
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
	})
	sender.fn = func(context.Context, string, string, string, string) (PushResult, error) {
		return PushResult{StatusCode: http.StatusGone, Reason: "Unregistered", InvalidToken: true}, nil
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":2}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.SyncStatus != "apns_error" || resp.DevicesPushed != 0 {
		t.Fatalf("410 resp = %+v, want apns_error", resp)
	}
	active, _ := ps.ActivePushTokens(context.Background(), defaultUserID)
	if len(active) != 0 {
		t.Fatalf("expected token invalidated after 410, still have %d", len(active))
	}
}

func TestSyncRequestBatchAndAckAndCoalescing(t *testing.T) {
	fs := &fakeStore{
		insertRes: IngestResult{Accepted: 12},
	}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
	})

	reqIDCh := make(chan string, 2)
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			reqIDCh <- reqID
			return PushResult{StatusCode: http.StatusOK}, nil
		},
	}
	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	// Launch two concurrent sync requests for the same user.
	var wg sync.WaitGroup
	results := make([]syncResponse, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5}`))
			if rec.Code != http.StatusOK {
				t.Errorf("caller %d status = %d", idx, rec.Code)
				return
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &results[idx])
		}(i)
		if i == 0 {
			// Ensure first caller acquires the job before second caller joins.
			select {
			case <-reqIDCh:
				reqIDCh <- "pushed"
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for APNs push")
			}
		}
	}

	// Read back the active request_id from the broker.
	srv.syncBroker.mu.Lock()
	activeReqID := srv.syncBroker.active[defaultUserID].requestID
	srv.syncBroker.mu.Unlock()

	// Phone uploads a batch (must NOT complete sync early).
	batchRec := httptest.NewRecorder()
	h.ServeHTTP(batchRec, batchRequest(t, context.Background(), "secret"))
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch status = %d, body = %s", batchRec.Code, batchRec.Body.String())
	}

	// Phone sends ack.
	ackBody, _ := json.Marshal(pushAckRequest{
		RequestID:   activeReqID,
		DeviceID:    "dev-1",
		Status:      "synced",
		SamplesSent: 12,
		BatchesSent: 1,
	})
	ackRec := httptest.NewRecorder()
	h.ServeHTTP(ackRec, authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
	if ackRec.Code != http.StatusOK {
		t.Fatalf("ack status = %d", ackRec.Code)
	}

	wg.Wait()

	if got := sender.calls.Load(); got != 1 {
		t.Errorf("APNs push count = %d, want 1 (coalesced)", got)
	}
	for i, res := range results {
		if res.SyncStatus != "synced" || res.BatchesReceived != 1 || res.SamplesReceived != 12 || res.DevicesPushed != 1 {
			t.Errorf("caller %d result = %+v", i, res)
		}
		if res.RequestID != activeReqID {
			t.Errorf("caller %d request_id = %q, want %q", i, res.RequestID, activeReqID)
		}
	}
}

func TestSyncRequestTimeoutWithBatchesMarksSynced(t *testing.T) {
	fs := &fakeStore{insertRes: IngestResult{Accepted: 5}}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
	})
	pushed := make(chan struct{}, 1)
	sender := &fakePushSender{
		fn: func(context.Context, string, string, string, string) (PushResult, error) {
			pushed <- struct{}{}
			return PushResult{StatusCode: http.StatusOK}, nil
		},
	}
	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	done := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		done <- res
	}()

	<-pushed
	// Upload a batch without sending /v1/push/ack.
	batchRec := httptest.NewRecorder()
	h.ServeHTTP(batchRec, batchRequest(t, context.Background(), "secret"))
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch status = %d", batchRec.Code)
	}

	res := <-done
	if res.SyncStatus != "synced" {
		t.Fatalf("sync_status = %q, want synced", res.SyncStatus)
	}
	if !strings.Contains(res.Detail, "batches received before timeout") {
		t.Errorf("detail = %q", res.Detail)
	}
	if res.BatchesReceived != 1 || res.SamplesReceived != 5 {
		t.Errorf("counts = %d/%d, want 1/5", res.BatchesReceived, res.SamplesReceived)
	}
}

func TestSyncRequestFollowerIndependentTimeoutAndLeaderDisconnect(t *testing.T) {
	fs := &fakeStore{}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
	})
	pushed := make(chan string, 1)
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			pushed <- reqID
			return PushResult{StatusCode: http.StatusOK}, nil
		},
	}
	srv := newTestServer(fs)
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	t.Cleanup(cancelLifetime)
	srv.lifetime = lifetimeCtx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	// Leader with 20s timeout whose HTTP context will disconnect early.
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan syncResponse, 1)
	go func() {
		req := authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":20}`).WithContext(leaderCtx)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		leaderDone <- res
	}()

	reqID := <-pushed

	// Follower 1 with 1s timeout behind the 20s leader -> must return at ~1s with timeout.
	f1Start := time.Now()
	f1Done := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		f1Done <- res
	}()

	// Follower 2 with 20s timeout -> must keep waiting even after leader disconnects.
	f2Done := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":20}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		f2Done <- res
	}()

	// Give followers a moment to attach, then disconnect the leader early.
	time.Sleep(50 * time.Millisecond)
	cancelLeader()

	select {
	case lRes := <-leaderDone:
		if lRes.SyncStatus != "timeout" {
			t.Fatalf("leader status = %q, want timeout", lRes.SyncStatus)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("leader did not return promptly after disconnect")
	}

	// Follower 1 should time out around 1s (well before 20s).
	select {
	case f1Res := <-f1Done:
		elapsed := time.Since(f1Start)
		if f1Res.SyncStatus != "timeout" {
			t.Fatalf("follower1 status = %q, want timeout", f1Res.SyncStatus)
		}
		if elapsed < 800*time.Millisecond || elapsed > 3*time.Second {
			t.Fatalf("follower1 elapsed = %v, want ~1s", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("follower1 did not honor its own 1s timeout")
	}

	// Follower 2 must still be waiting (not aborted by leader disconnect).
	select {
	case res := <-f2Done:
		t.Fatalf("follower2 returned prematurely: %+v", res)
	default:
	}

	// Now phone acks -> Follower 2 resolves with synced.
	ackBody, _ := json.Marshal(pushAckRequest{
		RequestID:   reqID,
		DeviceID:    "dev-1",
		Status:      "synced",
		SamplesSent: 3,
		BatchesSent: 1,
	})
	ackRec := httptest.NewRecorder()
	h.ServeHTTP(ackRec, authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
	if ackRec.Code != http.StatusOK {
		t.Fatalf("ack status = %d", ackRec.Code)
	}

	select {
	case f2Res := <-f2Done:
		if f2Res.SyncStatus != "synced" || f2Res.SamplesReceived != 3 {
			t.Fatalf("follower2 = %+v, want synced/3", f2Res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower2 did not resolve after ack")
	}
}

func TestSyncRequestMultiDeviceWaitsPastPhoneLockedForSynced(t *testing.T) {
	fs := &fakeStore{}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
	})
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-2",
		APNSToken: "ffeeddccbbaa99887766554433221100", Environment: "production",
	})

	reqIDCh := make(chan string, 2)
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			reqIDCh <- reqID
			return PushResult{StatusCode: http.StatusOK}, nil
		},
	}
	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	done := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		done <- res
	}()

	reqID := <-reqIDCh
	<-reqIDCh

	// Device 1 acks phone_locked first -> waiter MUST keep waiting for device 2.
	ack1, _ := json.Marshal(pushAckRequest{
		RequestID: reqID,
		DeviceID:  "dev-1",
		Status:    "phone_locked",
		Detail:    "HealthKit locked",
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ack1)))
	if rec.Code != http.StatusOK {
		t.Fatalf("ack1 status = %d", rec.Code)
	}

	select {
	case res := <-done:
		t.Fatalf("sync resolved early on first device phone_locked: %+v", res)
	case <-time.After(100 * time.Millisecond):
	}

	// Device 2 acks synced -> resolves as synced with DevicesPushed == 2.
	ack2, _ := json.Marshal(pushAckRequest{
		RequestID:   reqID,
		DeviceID:    "dev-2",
		Status:      "synced",
		SamplesSent: 9,
		BatchesSent: 1,
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ack2)))
	if rec.Code != http.StatusOK {
		t.Fatalf("ack2 status = %d", rec.Code)
	}

	select {
	case res := <-done:
		if res.SyncStatus != "synced" || res.DevicesPushed != 2 || res.SamplesReceived != 9 {
			t.Fatalf("multi-device res = %+v, want synced, devices=2, samples=9", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for multi-device sync resolution")
	}
}

func TestLate410DoesNotInvalidateRotatedToken(t *testing.T) {
	fs := &fakeStore{}
	ps := newFakePushStore()
	const (
		oldToken = "11111111111111111111111111111111"
		newToken = "22222222222222222222222222222222"
	)
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: oldToken, Environment: "production",
	})

	inFlight := make(chan struct{})
	release := make(chan struct{})
	sender := &fakePushSender{
		fn: func(context.Context, string, string, string, string) (PushResult, error) {
			close(inFlight)
			<-release
			return PushResult{StatusCode: http.StatusGone, Reason: "Unregistered", InvalidToken: true}, nil
		},
	}
	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	done := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		done <- res
	}()

	<-inFlight
	// Device rotates its APNs token while the old push is still in flight.
	rotateBody := `{"device_id":"dev-1","token":"` + newToken + `","environment":"production"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/token", "secret", rotateBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate status = %d", rec.Code)
	}

	// Release the late 410 for oldToken.
	close(release)
	<-done

	active, _ := ps.ActivePushTokens(context.Background(), defaultUserID)
	if len(active) != 1 || active[0].APNSToken != newToken {
		t.Fatalf("active tokens after late 410 = %+v, want [%s]", active, newToken)
	}
}

func TestEmptyOrDuplicateBatchDoesNotTurnTimeoutIntoSynced(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  IngestResult
	}{
		{"empty_batch", IngestResult{}},
		{"duplicate_batch", IngestResult{Accepted: 10, DuplicateBatch: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &fakeStore{insertRes: tc.res}
			ps := newFakePushStore()
			_ = ps.UpsertPushToken(context.Background(), pushToken{
				UserID: defaultUserID, DeviceID: "dev-1",
				APNSToken: "00112233445566778899aabbccddeeff", Environment: "production",
			})
			pushed := make(chan struct{}, 1)
			sender := &fakePushSender{
				fn: func(context.Context, string, string, string, string) (PushResult, error) {
					pushed <- struct{}{}
					return PushResult{StatusCode: http.StatusOK}, nil
				},
			}
			srv := newTestServer(fs)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			srv.lifetime = ctx
			srv.pushTokens = ps
			srv.apns = sender
			h := srv.routes()

			done := make(chan syncResponse, 1)
			go func() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
				var res syncResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &res)
				done <- res
			}()

			<-pushed
			batchRec := httptest.NewRecorder()
			h.ServeHTTP(batchRec, batchRequest(t, context.Background(), "secret"))
			if batchRec.Code != http.StatusOK {
				t.Fatalf("batch status = %d", batchRec.Code)
			}

			res := <-done
			if res.SyncStatus != "timeout" {
				t.Fatalf("%s: sync_status = %q, want timeout", tc.name, res.SyncStatus)
			}
			if res.BatchesReceived != 0 {
				t.Errorf("%s: batches_received = %d, want 0", tc.name, res.BatchesReceived)
			}
		})
	}
}

type fakeTokenMap struct {
	byHash map[string]deviceToken
}

func TestSyncRequestReportsAPNSDeliveryMetadata(t *testing.T) {
	ps := newFakePushStore()
	ps.tokens[defaultUserID+"|iphone-1"] = pushToken{
		UserID:      defaultUserID,
		DeviceID:    "iphone-1",
		APNSToken:   strings.Repeat("ab", 32),
		Environment: "production",
		BundleID:    "io.example.health",
	}
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, _ string) (PushResult, error) {
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-uuid-200"}, nil
		},
	}
	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var res syncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.APNSStatus != http.StatusOK {
		t.Errorf("apns_status = %d, want 200", res.APNSStatus)
	}
	if res.APNSID != "apns-uuid-200" {
		t.Errorf("apns_id = %q, want apns-uuid-200", res.APNSID)
	}
	if res.APNSEnvironment != "production" {
		t.Errorf("apns_environment = %q, want production", res.APNSEnvironment)
	}
}

func (m *fakeTokenMap) ResolveDeviceToken(_ context.Context, hash []byte) (deviceToken, error) {
	if tok, ok := m.byHash[string(hash)]; ok {
		return tok, nil
	}
	return deviceToken{}, errTokenNotFound
}

func TestSyncRequestDefaultTimeoutAndEnvParsing(t *testing.T) {
	if got := clampSyncTimeout(nil); got != 25*time.Second {
		t.Fatalf("clampSyncTimeout(nil) = %v, want 25s", got)
	}
	if d, err := parseNonNegativeSecondsEnv("TEST_SEC", "", 180*time.Second); err != nil || d != 180*time.Second {
		t.Fatalf("empty env = (%v, %v), want (180s, nil)", d, err)
	}
	if d, err := parseNonNegativeSecondsEnv("TEST_SEC", "0", 180*time.Second); err != nil || d != 0 {
		t.Fatalf("zero env = (%v, %v), want (0, nil)", d, err)
	}
	if d, err := parseNonNegativeSecondsEnv("TEST_SEC", "45", 180*time.Second); err != nil || d != 45*time.Second {
		t.Fatalf("45 env = (%v, %v), want (45s, nil)", d, err)
	}
	if _, err := parseNonNegativeSecondsEnv("TEST_SEC", "-5", 180*time.Second); err == nil {
		t.Fatal("negative env accepted, want error")
	}
	if _, err := parseNonNegativeSecondsEnv("TEST_SEC", "abc", 180*time.Second); err == nil {
		t.Fatal("non-numeric env accepted, want error")
	}
}

func TestSyncRequestFreshnessShortCircuitAndForce(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	fs := &fakeStore{insertRes: IngestResult{Accepted: 4}}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: strings.Repeat("aa", 32), Environment: "production",
	})

	var h http.Handler
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			go func() {
				ackBody, _ := json.Marshal(pushAckRequest{
					RequestID: reqID,
					DeviceID:  "dev-1",
					Status:    "up_to_date",
				})
				h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
			}()
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-fresh-1"}, nil
		},
	}

	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = curNow
	h = srv.routes()

	// Upload a batch -> updates in-memory lastIngestAt.
	batchRec := httptest.NewRecorder()
	h.ServeHTTP(batchRec, batchRequest(t, context.Background(), "secret"))
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch status = %d", batchRec.Code)
	}

	// 30s later, within default 180s -> fresh_cached, zero APNs pushes.
	advance(30 * time.Second)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{}`))
	var res syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "fresh_cached" || res.DevicesPushed != 0 {
		t.Fatalf("fresh_cached resp = %+v", res)
	}
	if !strings.Contains(res.Detail, "30s") || !strings.Contains(res.Detail, "180s") {
		t.Errorf("detail = %q, want age 30s and threshold 180s", res.Detail)
	}
	if sender.calls.Load() != 0 {
		t.Fatalf("APNs calls = %d, want 0", sender.calls.Load())
	}

	// DB error on LastIngestAt falls back gracefully to in-memory timestamp.
	ps.mu.Lock()
	ps.lastIngestErr = errors.New("db timeout")
	ps.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "fresh_cached" {
		t.Fatalf("fallback resp = %+v, want fresh_cached", res)
	}
	ps.mu.Lock()
	ps.lastIngestErr = nil
	ps.mu.Unlock()

	// DB LastIngestAt newer than in-memory (5s ago) triggers fresh_cached even with max_age_seconds=20.
	ps.mu.Lock()
	ps.lastIngest[defaultUserID] = curNow().Add(-5 * time.Second)
	ps.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"max_age_seconds":20}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "fresh_cached" || !strings.Contains(res.Detail, "5s") || !strings.Contains(res.Detail, "20s") {
		t.Fatalf("db-newer resp = %+v, want fresh_cached with 5s/20s", res)
	}

	// Per-request max_age_seconds=0 disables freshness short-circuit and pushes.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1,"max_age_seconds":0}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus == "fresh_cached" || res.DevicesPushed != 1 {
		t.Fatalf("max_age_seconds=0 resp = %+v, want push", res)
	}
	if sender.calls.Load() != 1 {
		t.Fatalf("APNs calls = %d, want 1", sender.calls.Load())
	}

	// force: true bypasses BOTH freshness and cooldown and pushes again.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1,"force":true}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus == "fresh_cached" || res.SyncStatus == "cooldown" || res.DevicesPushed != 1 {
		t.Fatalf("force=true resp = %+v, want push", res)
	}
	if sender.calls.Load() != 2 {
		t.Fatalf("APNs calls = %d, want 2", sender.calls.Load())
	}

	// Verify diagnostics recorded skip_reason: fresh_cached.
	diagRec := httptest.NewRecorder()
	h.ServeHTTP(diagRec, authJSONRequest(http.MethodGet, "/v1/push/diagnostics", "secret", ""))
	if diagRec.Code != http.StatusOK {
		t.Fatalf("diagnostics status = %d", diagRec.Code)
	}
	var diag pushDiagnosticsResponse
	_ = json.Unmarshal(diagRec.Body.Bytes(), &diag)
	foundFresh := false
	for _, r := range diag.RecentRequests {
		if r.SyncStatus == "fresh_cached" && r.SkipReason == "fresh_cached" {
			foundFresh = true
			break
		}
	}
	if !foundFresh {
		t.Fatalf("expected fresh_cached skip record in diagnostics: %+v", diag.RecentRequests)
	}
}

func TestSyncRequestCooldownPartialAndForce(t *testing.T) {
	now := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	ps := newFakePushStore()
	const tok1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const tok2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: tok1, Environment: "production",
	})

	var (
		pushedMu     sync.Mutex
		pushedTokens []string
		h            http.Handler
	)
	sender := &fakePushSender{
		fn: func(_ context.Context, token, _, _, reqID string) (PushResult, error) {
			pushedMu.Lock()
			pushedTokens = append(pushedTokens, token)
			pushedMu.Unlock()
			devID := "dev-1"
			if token == tok2 {
				devID = "dev-2"
			}
			go func() {
				ackBody, _ := json.Marshal(pushAckRequest{
					RequestID: reqID,
					DeviceID:  devID,
					Status:    "up_to_date",
				})
				h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
			}()
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-cd"}, nil
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = curNow
	h = srv.routes()

	// 1. First push succeeds.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	var res syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.DevicesPushed != 1 {
		t.Fatalf("first push = %+v, want devices_pushed=1", res)
	}

	// 2. Second push 20s later -> all devices in cooldown (retry in 160s).
	advance(20 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "cooldown" || res.DevicesPushed != 0 {
		t.Fatalf("cooldown resp = %+v, want cooldown/0", res)
	}
	if !strings.Contains(res.Detail, "160s") {
		t.Errorf("cooldown detail = %q, want 160s", res.Detail)
	}
	if sender.calls.Load() != 1 {
		t.Fatalf("APNs calls = %d, want 1", sender.calls.Load())
	}

	// 3. Add a second device dev-2 -> partial cooldown pushes ONLY dev-2.
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-2",
		APNSToken: tok2, Environment: "production",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.DevicesPushed != 1 {
		t.Fatalf("partial cooldown resp = %+v, want devices_pushed=1", res)
	}
	pushedMu.Lock()
	lastTok := pushedTokens[len(pushedTokens)-1]
	pushedMu.Unlock()
	if lastTok != tok2 {
		t.Fatalf("pushed token = %q, want dev-2 token", lastTok)
	}

	// 4. Now both dev-1 and dev-2 are in cooldown -> force: true pushes BOTH.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1,"force":true}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.DevicesPushed != 2 {
		t.Fatalf("force bypass resp = %+v, want devices_pushed=2", res)
	}

	// 5. DB LastPushAt triggers cooldown on a fresh server with empty in-memory map.
	freshSrv := newTestServer(&fakeStore{})
	freshSrv.lifetime = ctx
	freshSrv.apns = &fakePushSender{}
	freshSrv.now = curNow
	dbPS := newFakePushStore()
	pushedAt := curNow().Add(-10 * time.Second)
	_ = dbPS.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-db",
		APNSToken: tok1, Environment: "production", LastPushAt: &pushedAt,
	})
	freshSrv.pushTokens = dbPS
	rec = httptest.NewRecorder()
	freshSrv.routes().ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "cooldown" || res.DevicesPushed != 0 {
		t.Fatalf("db last_push_at cooldown resp = %+v, want cooldown/0", res)
	}
}

func TestPushDiagnosticsLateAckRedactionScopingAndRace(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	const (
		userA      = "11111111-1111-4111-8111-111111111111"
		userB      = "22222222-2222-4222-8222-222222222222"
		secretAPNS = "deadbeef0123456789abcdef01234567deadbeef0123456789abcdef01234567"
		secretJWT  = "eyJhbGciOiJFUzI1NiJ9.payload.sig"
	)

	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: userA, DeviceID: "iphone-a",
		APNSToken: secretAPNS, Environment: "production",
	})
	sender := &fakePushSender{
		fn: func(context.Context, string, string, string, string) (PushResult, error) {
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-diag-1"}, nil
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = curNow
	h := srv.routes()

	// 1. Trigger a sync for userA that times out after 1s.
	req := authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`)
	req.Header.Set("X-User-ID", userA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var syncRes syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &syncRes)
	if syncRes.SyncStatus != "timeout" {
		t.Fatalf("sync_status = %q, want timeout", syncRes.SyncStatus)
	}

	// Finish the active job on the broker so the subsequent ack is treated as late.
	srv.syncBroker.mu.Lock()
	activeJob := srv.syncBroker.active[userA]
	srv.syncBroker.mu.Unlock()
	if activeJob != nil {
		srv.pushDiag.recordFinish(userA, activeJob.requestID, curNow().Add(25*time.Second), syncRes, "", nil)
		srv.syncBroker.finish(userA, activeJob, syncRes)
	}

	// 2. Late ack arrives 30s after start with sensitive strings in Detail.
	advance(30 * time.Second)
	lateAck, _ := json.Marshal(pushAckRequest{
		RequestID:   syncRes.RequestID,
		DeviceID:    "iphone-a",
		Status:      "synced",
		BatchesSent: 2,
		SamplesSent: 17,
		Detail:      fmt.Sprintf("uploaded via /3/device/%s with Bearer %s and token %s", secretAPNS, secretJWT, secretAPNS),
	})
	ackReq := authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(lateAck))
	ackReq.Header.Set("X-User-ID", userA)
	ackRec := httptest.NewRecorder()
	h.ServeHTTP(ackRec, ackReq)
	if ackRec.Code != http.StatusOK {
		t.Fatalf("late ack status = %d", ackRec.Code)
	}

	// 3. Standalone late ack for an unknown request_id.
	orphanAck := authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", `{"request_id":"unknown-req-99","device_id":"iphone-a","status":"up_to_date"}`)
	orphanAck.Header.Set("X-User-ID", userA)
	h.ServeHTTP(httptest.NewRecorder(), orphanAck)

	// 4. Query diagnostics as userA.
	diagReq := authJSONRequest(http.MethodGet, "/v1/push/diagnostics?limit=10", "secret", "")
	diagReq.Header.Set("X-User-ID", userA)
	diagRec := httptest.NewRecorder()
	h.ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("diagnostics status = %d, body = %s", diagRec.Code, diagRec.Body.String())
	}
	rawBody := diagRec.Body.String()
	if strings.Contains(rawBody, secretAPNS) || strings.Contains(rawBody, secretJWT) {
		t.Fatalf("diagnostics leaked secret token/jwt: %s", rawBody)
	}
	var diag pushDiagnosticsResponse
	if err := json.Unmarshal(diagRec.Body.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if diag.UserID != userA || !diag.APNSConfigured || diag.DefaultTimeoutSeconds != 25 || diag.CooldownSeconds != 180 || diag.FreshnessMaxAgeSeconds != 180 || diag.ActiveDevices != 1 {
		t.Fatalf("unexpected diagnostics header: %+v", diag)
	}
	if len(diag.RecentRequests) != 2 {
		t.Fatalf("recent_requests len = %d, want 2: %+v", len(diag.RecentRequests), diag.RecentRequests)
	}
	// Newest first: orphanAck first, original syncRes second.
	if diag.RecentRequests[0].SyncStatus != "late_ack" || len(diag.RecentRequests[0].Acks) != 1 || !diag.RecentRequests[0].Acks[0].Late {
		t.Errorf("orphan late ack record = %+v", diag.RecentRequests[0])
	}
	orig := diag.RecentRequests[1]
	if orig.RequestID != syncRes.RequestID || len(orig.Acks) != 1 || !orig.Acks[0].Late || orig.Acks[0].LatencyMS != 30000 {
		t.Errorf("matched late ack record = %+v", orig)
	}

	// 5. User scoping: userB sees zero requests and zero devices.
	diagReqB := authJSONRequest(http.MethodGet, "/v1/push/diagnostics", "secret", "")
	diagReqB.Header.Set("X-User-ID", userB)
	diagRecB := httptest.NewRecorder()
	h.ServeHTTP(diagRecB, diagReqB)
	var diagB pushDiagnosticsResponse
	_ = json.Unmarshal(diagRecB.Body.Bytes(), &diagB)
	if diagB.UserID != userB || diagB.ActiveDevices != 0 || len(diagB.RecentRequests) != 0 {
		t.Fatalf("userB diagnostics leaked data: %+v", diagB)
	}

	// 6. Invalid ?limit= returns 400.
	badLimit := authJSONRequest(http.MethodGet, "/v1/push/diagnostics?limit=0", "secret", "")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badLimit)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("limit=0 status = %d, want 400", badRec.Code)
	}

	// 7. Ring buffer bound + concurrent race check.
	ring := newPushDiagnostics(5)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("req-%d", idx)
			ring.recordStart(userA, id, now)
			ring.recordAck(userA, pushAckRequest{RequestID: id, DeviceID: "d1", Status: "synced"}, now.Add(time.Second), false)
			ring.recordFinish(userA, id, now.Add(2*time.Second), syncResponse{RequestID: id, SyncStatus: "synced"}, "", nil)
		}(i)
		go func() {
			defer wg.Done()
			_ = ring.snapshot(userA, 10)
		}()
	}
	wg.Wait()
	if snap := ring.snapshot(userA, 10); len(snap) != 5 {
		t.Fatalf("bounded ring len = %d, want 5", len(snap))
	}
}

func TestFailedAPNsDoesNotTriggerCooldownAndTokenRotationClearsCooldown(t *testing.T) {
	now := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	const (
		tokOld = "1111111111111111111111111111111111111111111111111111111111111111"
		tokNew = "2222222222222222222222222222222222222222222222222222222222222222"
	)

	ps := newFakePushStore()
	ps.now = curNow
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: tokOld, Environment: "production",
	})

	var (
		step atomic.Int32
		h    http.Handler
	)
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			switch step.Add(1) {
			case 1:
				return PushResult{StatusCode: http.StatusInternalServerError, Reason: "InternalServerError"}, nil
			case 2:
				return PushResult{StatusCode: http.StatusForbidden, Reason: "InvalidProviderToken"}, nil
			case 3:
				return PushResult{}, errors.New("dial tcp timeout")
			default:
				go func() {
					ackBody, _ := json.Marshal(pushAckRequest{
						RequestID: reqID, DeviceID: "dev-1", Status: "up_to_date",
					})
					h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
				}()
				return PushResult{StatusCode: http.StatusOK, APNSID: "apns-ok"}, nil
			}
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = curNow
	h = srv.routes()

	// 1-3: Failed APNs (500, 403, transport error) must NOT trigger cooldown on the next request.
	for i := range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		if res.SyncStatus != "apns_error" {
			t.Fatalf("attempt %d status = %q, want apns_error (must not be cooldown)", i+1, res.SyncStatus)
		}
	}

	// 4: Immediately following request succeeds (200) and activates cooldown.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	var res syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "up_to_date" || res.DevicesPushed != 1 {
		t.Fatalf("attempt 4 = %+v, want up_to_date with devices_pushed=1", res)
	}

	// 5: Re-registering the SAME token must preserve active cooldown.
	sameBody := `{"device_id":"dev-1","token":"` + tokOld + `","environment":"production"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/token", "secret", sameBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("same-token register status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "cooldown" {
		t.Fatalf("after same-token re-register status = %q, want cooldown", res.SyncStatus)
	}

	// 6: Rotating to a NEW token must clear cooldown immediately.
	rotBody := `{"device_id":"dev-1","token":"` + tokNew + `","environment":"production"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/push/token", "secret", rotBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate register status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus != "up_to_date" || res.DevicesPushed != 1 {
		t.Fatalf("after token rotation = %+v, want up_to_date with devices_pushed=1", res)
	}
}

func TestPushDiagnosticsCrossUserIsolation(t *testing.T) {
	const (
		userA = "11111111-1111-4111-8111-111111111111"
		userB = "22222222-2222-4222-8222-222222222222"
	)
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: userA, DeviceID: "iphone-a",
		APNSToken: strings.Repeat("aa", 32), Environment: "production",
	})

	reqIDCh := make(chan string, 1)
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			reqIDCh <- reqID
			return PushResult{StatusCode: http.StatusOK, APNSID: "user-a-secret-apns-id"}, nil
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	h := srv.routes()

	done := make(chan syncResponse, 1)
	go func() {
		req := authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5}`)
		req.Header.Set("X-User-ID", userA)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		done <- res
	}()

	reqID := <-reqIDCh

	// User B posts /v1/push/ack with User A's request_id.
	ackB, _ := json.Marshal(pushAckRequest{
		RequestID:   reqID,
		DeviceID:    "iphone-b",
		Status:      "synced",
		BatchesSent: 99,
		SamplesSent: 999,
	})
	reqB := authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackB))
	reqB.Header.Set("X-User-ID", userB)
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("userB ack status = %d", recB.Code)
	}

	// User A posts their own ack to finish cleanly.
	ackA, _ := json.Marshal(pushAckRequest{
		RequestID:   reqID,
		DeviceID:    "iphone-a",
		Status:      "synced",
		BatchesSent: 1,
		SamplesSent: 7,
	})
	reqA := authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackA))
	reqA.Header.Set("X-User-ID", userA)
	h.ServeHTTP(httptest.NewRecorder(), reqA)

	resA := <-done
	if resA.SyncStatus != "synced" || resA.SamplesReceived != 7 || resA.APNSID != "user-a-secret-apns-id" {
		t.Fatalf("userA sync res = %+v", resA)
	}

	// Check User A's diagnostics: clean, only User A's ack and metadata.
	diagReqA := authJSONRequest(http.MethodGet, "/v1/push/diagnostics", "secret", "")
	diagReqA.Header.Set("X-User-ID", userA)
	diagRecA := httptest.NewRecorder()
	h.ServeHTTP(diagRecA, diagReqA)
	var diagA pushDiagnosticsResponse
	_ = json.Unmarshal(diagRecA.Body.Bytes(), &diagA)
	if len(diagA.RecentRequests) != 1 || diagA.RecentRequests[0].APNSID != "user-a-secret-apns-id" || len(diagA.RecentRequests[0].Acks) != 1 || diagA.RecentRequests[0].Acks[0].DeviceID != "iphone-a" {
		t.Fatalf("userA diagnostics corrupted: %+v", diagA.RecentRequests)
	}

	// Check User B's diagnostics: never sees User A's apns_id or counts.
	diagReqB := authJSONRequest(http.MethodGet, "/v1/push/diagnostics", "secret", "")
	diagReqB.Header.Set("X-User-ID", userB)
	diagRecB := httptest.NewRecorder()
	h.ServeHTTP(diagRecB, diagReqB)
	if strings.Contains(diagRecB.Body.String(), "user-a-secret-apns-id") {
		t.Fatalf("userB diagnostics leaked userA apns_id: %s", diagRecB.Body.String())
	}
	var diagB pushDiagnosticsResponse
	_ = json.Unmarshal(diagRecB.Body.Bytes(), &diagB)
	if len(diagB.RecentRequests) != 1 || diagB.RecentRequests[0].SyncStatus != "late_ack" || diagB.RecentRequests[0].DevicesPushed != 0 || diagB.RecentRequests[0].SamplesReceived != 0 {
		t.Fatalf("userB diagnostics unexpected: %+v", diagB.RecentRequests)
	}
}

func TestPushDiagnosticsTimelyAckNotMarkedLateAfterFinishRace(t *testing.T) {
	now := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	diag := newPushDiagnostics(10)
	diag.recordStart(defaultUserID, "req-race", now)
	diag.recordFinish(defaultUserID, "req-race", now.Add(time.Second), syncResponse{
		RequestID:     "req-race",
		SyncStatus:    "synced",
		DevicesPushed: 1,
	}, "", nil)
	// Simulates scheduling race where handlePushAck matched the broker job (late=false),
	// but runSyncJob called recordFinish before handlePushAck reached recordAck.
	diag.recordAck(defaultUserID, pushAckRequest{
		RequestID: "req-race",
		DeviceID:  "dev-1",
		Status:    "synced",
	}, now.Add(time.Second), false)

	snap := diag.snapshot(defaultUserID, 10)
	if len(snap) != 1 || len(snap[0].Acks) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap[0].Acks[0].Late {
		t.Fatalf("timely ack (late=false) was incorrectly marked late=true: %+v", snap[0].Acks[0])
	}
}

func TestBackfillAndProbeBatchesDoNotTriggerFreshCached(t *testing.T) {
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
	fs := &fakeStore{insertRes: IngestResult{Accepted: 5}}
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: strings.Repeat("cc", 32), Environment: "production",
	})

	var h http.Handler
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			go func() {
				ackBody, _ := json.Marshal(pushAckRequest{
					RequestID: reqID, DeviceID: "dev-1", Status: "up_to_date",
				})
				h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
			}()
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-after-backfill"}, nil
		},
	}

	srv := newTestServer(fs)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = func() time.Time { return now }
	h = srv.routes()

	// 1. Upload a backfill batch with accepted samples.
	backfillNDJSON := `{"batchID":"11111111-1111-4111-8111-111111111111","deviceID":"dev-1","type":"HKQuantityTypeIdentifierHeartRate","reason":"backfill","sampleCount":1,"deletionCount":0,"sentAt":1700000000000}` + "\n" + hrSample + "\n"
	bfReq := httptest.NewRequest(http.MethodPost, "/v1/batches", gzipBody(t, backfillNDJSON))
	bfReq.Header.Set("Authorization", "Bearer secret")
	bfReq.Header.Set("Content-Encoding", "gzip")
	bfRec := httptest.NewRecorder()
	h.ServeHTTP(bfRec, bfReq)
	if bfRec.Code != http.StatusOK {
		t.Fatalf("backfill batch status = %d, body = %s", bfRec.Code, bfRec.Body.String())
	}

	// 2. Upload a probe batch.
	probeNDJSON := `{"batchID":"22222222-2222-4222-8222-222222222222","deviceID":"dev-1","type":"probe","reason":"manual","sampleCount":0,"deletionCount":0,"sentAt":1700000001000}` + "\n"
	probeReq := httptest.NewRequest(http.MethodPost, "/v1/batches", gzipBody(t, probeNDJSON))
	probeReq.Header.Set("Authorization", "Bearer secret")
	probeReq.Header.Set("Content-Encoding", "gzip")
	probeRec := httptest.NewRecorder()
	h.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK {
		t.Fatalf("probe batch status = %d, body = %s", probeRec.Code, probeRec.Body.String())
	}

	// Neither backfill nor probe should trigger fresh_cached.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":1}`))
	var res syncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.SyncStatus == "fresh_cached" || res.DevicesPushed != 1 {
		t.Fatalf("after backfill+probe sync resp = %+v, want real push (not fresh_cached)", res)
	}
}

func TestPushDiagnosticsSeparateSkipBufferDeviceResultsAndAckValidation(t *testing.T) {
	now := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)

	// 1. 150 fresh_cached skips must NOT evict an earlier real push record.
	diag := newPushDiagnostics(defaultPushDiagnosticsCap)
	diag.recordStart(defaultUserID, "real-push-1", now)
	diag.recordFinish(defaultUserID, "real-push-1", now.Add(time.Second), syncResponse{
		RequestID:     "real-push-1",
		SyncStatus:    "synced",
		DevicesPushed: 1,
		APNSStatus:    200,
	}, "", nil)
	for i := range 150 {
		id := fmt.Sprintf("skip-%d", i)
		ts := now.Add(time.Duration(i+2) * time.Second)
		diag.recordStart(defaultUserID, id, ts)
		diag.recordFinish(defaultUserID, id, ts, syncResponse{
			RequestID:  id,
			SyncStatus: "fresh_cached",
		}, "fresh_cached", nil)
	}
	snap := diag.snapshot(defaultUserID, 200)
	foundRealPush := false
	for _, r := range snap {
		if r.RequestID == "real-push-1" {
			foundRealPush = true
			break
		}
	}
	if !foundRealPush {
		t.Fatalf("real push record was evicted by 150 fresh_cached skips")
	}

	// 2. Multi-device mixed status (200 + 410) and partial cooldown recorded in device_results.
	ps := newFakePushStore()
	ps.now = func() time.Time { return now }
	pushedAt := now.Add(-10 * time.Second)
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1-cooldown",
		APNSToken: strings.Repeat("11", 32), Environment: "production", LastPushAt: &pushedAt,
	})
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-2-ok",
		APNSToken: strings.Repeat("22", 32), Environment: "production",
	})
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-3-gone",
		APNSToken: strings.Repeat("33", 32), Environment: "sandbox",
	})

	var h http.Handler
	sender := &fakePushSender{
		fn: func(_ context.Context, token, _, _, reqID string) (PushResult, error) {
			if token == strings.Repeat("22", 32) {
				go func() {
					ackBody, _ := json.Marshal(pushAckRequest{
						RequestID: reqID, DeviceID: "dev-2-ok", Status: "up_to_date",
					})
					h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
				}()
				return PushResult{StatusCode: http.StatusOK, APNSID: "apns-dev2"}, nil
			}
			return PushResult{StatusCode: http.StatusGone, Reason: "Unregistered", InvalidToken: true}, nil
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = func() time.Time { return now }
	h = srv.routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":2}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("sync status = %d", rec.Code)
	}

	diagRec := httptest.NewRecorder()
	h.ServeHTTP(diagRec, authJSONRequest(http.MethodGet, "/v1/push/diagnostics", "secret", ""))
	if strings.Contains(diagRec.Body.String(), strings.Repeat("11", 32)) || strings.Contains(diagRec.Body.String(), strings.Repeat("22", 32)) || strings.Contains(diagRec.Body.String(), strings.Repeat("33", 32)) {
		t.Fatalf("diagnostics leaked APNs token: %s", diagRec.Body.String())
	}
	var diagResp pushDiagnosticsResponse
	_ = json.Unmarshal(diagRec.Body.Bytes(), &diagResp)
	if len(diagResp.RecentRequests) != 1 {
		t.Fatalf("recent_requests len = %d, want 1", len(diagResp.RecentRequests))
	}
	dr := diagResp.RecentRequests[0].DeviceResults
	if len(dr) != 3 {
		t.Fatalf("device_results len = %d, want 3: %+v", len(dr), dr)
	}
	if dr[0].DeviceID != "dev-1-cooldown" || !dr[0].SkippedCooldown {
		t.Errorf("dr[0] = %+v, want dev-1-cooldown skipped_cooldown=true", dr[0])
	}
	if dr[1].DeviceID != "dev-2-ok" || dr[1].StatusCode != 200 || dr[1].APNSID != "apns-dev2" {
		t.Errorf("dr[1] = %+v, want dev-2-ok 200 apns-dev2", dr[1])
	}
	if dr[2].DeviceID != "dev-3-gone" || dr[2].StatusCode != 410 || !strings.Contains(dr[2].Err, "410") {
		t.Errorf("dr[2] = %+v, want dev-3-gone 410", dr[2])
	}

	// 3. /v1/push/ack rejects oversized request_id or device_id (>256) with 400.
	longID := strings.Repeat("a", 257)
	for _, body := range []string{
		fmt.Sprintf(`{"request_id":"%s","status":"synced"}`, longID),
		fmt.Sprintf(`{"request_id":"r1","device_id":"%s","status":"synced"}`, longID),
	} {
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", body))
		if badRec.Code != http.StatusBadRequest {
			t.Errorf("oversized ack %s -> %d, want 400", body[:40], badRec.Code)
		}
	}
}

func TestSyncRequestMaxAgeValidationAndCoalescedForceFollower(t *testing.T) {
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	ps := newFakePushStore()
	_ = ps.UpsertPushToken(context.Background(), pushToken{
		UserID: defaultUserID, DeviceID: "dev-1",
		APNSToken: strings.Repeat("dd", 32), Environment: "production",
	})

	leaderInLastIngest := make(chan struct{})
	releaseLastIngest := make(chan struct{})
	ps.onLastIngest = func(_ string) (time.Time, error) {
		close(leaderInLastIngest)
		<-releaseLastIngest
		return now.Add(-10 * time.Second), nil
	}

	var h http.Handler
	sender := &fakePushSender{
		fn: func(_ context.Context, _, _, _, reqID string) (PushResult, error) {
			go func() {
				ackBody, _ := json.Marshal(pushAckRequest{
					RequestID: reqID, DeviceID: "dev-1", Status: "up_to_date",
				})
				h.ServeHTTP(httptest.NewRecorder(), authJSONRequest(http.MethodPost, "/v1/push/ack", "secret", string(ackBody)))
			}()
			return PushResult{StatusCode: http.StatusOK, APNSID: "apns-forced"}, nil
		},
	}

	srv := newTestServer(&fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.lifetime = ctx
	srv.pushTokens = ps
	srv.apns = sender
	srv.now = func() time.Time { return now }
	h = srv.routes()

	// 1. Out-of-range max_age_seconds returns 400 Bad Request.
	for _, body := range []string{`{"max_age_seconds":-1}`, `{"max_age_seconds":86401}`} {
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", body))
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("%s -> status %d, want 400", body, badRec.Code)
		}
	}

	// 2. Coalesced force: true follower joins a non-force leader returning fresh_cached,
	// then loops once and executes a real forced push.
	leaderDone := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		leaderDone <- res
	}()

	<-leaderInLastIngest

	followerDone := make(chan syncResponse, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authJSONRequest(http.MethodPost, "/v1/sync/request", "secret", `{"timeout_seconds":5,"force":true}`))
		var res syncResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		followerDone <- res
	}()

	// Give the follower a moment to attach to the leader's in-flight job.
	time.Sleep(50 * time.Millisecond)
	close(releaseLastIngest)

	leaderRes := <-leaderDone
	if leaderRes.SyncStatus != "fresh_cached" || leaderRes.DevicesPushed != 0 {
		t.Fatalf("leader resp = %+v, want fresh_cached/0", leaderRes)
	}

	followerRes := <-followerDone
	if followerRes.SyncStatus != "up_to_date" || followerRes.DevicesPushed != 1 || followerRes.APNSID != "apns-forced" {
		t.Fatalf("force follower resp = %+v, want real forced push up_to_date/1", followerRes)
	}
	if sender.calls.Load() != 1 {
		t.Fatalf("APNs calls = %d, want 1", sender.calls.Load())
	}
}
