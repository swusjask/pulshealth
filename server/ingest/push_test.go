package main

import (
	"context"
	"encoding/json"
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
	mu       sync.Mutex
	tokens   map[string]pushToken // key: userID + "|" + deviceID
	invalid  map[string]bool
	attempts []string
}

func newFakePushStore() *fakePushStore {
	return &fakePushStore{
		tokens:  make(map[string]pushToken),
		invalid: make(map[string]bool),
	}
}

func (f *fakePushStore) UpsertPushToken(_ context.Context, t pushToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := t.UserID + "|" + t.DeviceID
	f.tokens[k] = t
	delete(f.invalid, k)
	return nil
}

func (f *fakePushStore) DeletePushToken(_ context.Context, userID, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := userID + "|" + deviceID
	delete(f.tokens, k)
	delete(f.invalid, k)
	return nil
}

func (f *fakePushStore) ActivePushTokens(_ context.Context, userID string) ([]pushToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []pushToken
	for k, t := range f.tokens {
		if t.UserID == userID && !f.invalid[k] {
			out = append(out, t)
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
	f.attempts = append(f.attempts, k+":"+status)
	if invalidate {
		f.invalid[k] = true
	}
	return nil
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
