package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	defaultSyncTimeoutSeconds = 15
	minSyncTimeoutSeconds     = 1
	maxSyncTimeoutSeconds     = 25
	apnsSendTimeout           = 8 * time.Second
	maxPushBodyBytes          = 16 << 10
	featurePushSync           = "pushSync"
)

var (
	hexPushTokenPattern   = regexp.MustCompile(`^[0-9a-fA-F]{32,256}$`)
	apnsDevicePathPattern = regexp.MustCompile(`/3/device/[0-9a-fA-F]+`)
)

type pushToken struct {
	UserID        string
	DeviceID      string
	APNSToken     string
	Environment   string
	BundleID      string
	DeviceTokenID *int64
}

type pushStore interface {
	UpsertPushToken(ctx context.Context, t pushToken) error
	DeletePushToken(ctx context.Context, userID, deviceID string) error
	ActivePushTokens(ctx context.Context, userID string) ([]pushToken, error)
	RecordPushAttempt(ctx context.Context, userID, deviceID, apnsToken, status string, invalidate bool) error
}

type pushSender interface {
	SendSilentSync(ctx context.Context, token, environment, bundleID, requestID string) (PushResult, error)
}

func (s *Server) mayPushSync(p principal) bool {
	return s.apns != nil && !p.invited && !p.collection
}

// sanitizePushText strips APNs device tokens and /3/device/<token> paths so
// raw push tokens never appear in database diagnostics or HTTP responses.
func sanitizePushText(text string, tokens ...string) string {
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		text = strings.ReplaceAll(text, tok, "[redacted]")
		text = strings.ReplaceAll(text, strings.ToLower(tok), "[redacted]")
		text = strings.ReplaceAll(text, strings.ToUpper(tok), "[redacted]")
	}
	return apnsDevicePathPattern.ReplaceAllString(text, "/3/device/[redacted]")
}

// forbidInvitedOrCollection rejects invited and collection tokens on push-sync
// routes so third-party/collection participants cannot register or trigger syncs.
func (s *Server) forbidInvitedOrCollection(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := principalFrom(r.Context()); ok && (p.invited || p.collection) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "this token cannot use push sync"})
			return
		}
		next(w, r)
	})
}

type registerPushTokenRequest struct {
	DeviceID    string `json:"device_id"`
	Token       string `json:"token"`
	Environment string `json:"environment"`
	BundleID    string `json:"bundle_id"`
}

func (s *Server) handleRegisterPushToken(w http.ResponseWriter, r *http.Request) {
	userID, ok := readUserID(w, r)
	if !ok {
		return
	}
	if s.pushTokens == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "push token store unavailable"})
		return
	}
	var req registerPushTokenRequest
	if err := decodeSmallJSON(w, r, &req, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.Token = strings.ToLower(strings.TrimSpace(req.Token))
	req.Environment = strings.TrimSpace(req.Environment)
	req.BundleID = strings.TrimSpace(req.BundleID)

	if req.DeviceID == "" || len(req.DeviceID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id is required (max 256 chars)"})
		return
	}
	if !hexPushTokenPattern.MatchString(req.Token) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token must be a hex string of 32 to 256 characters"})
		return
	}
	if req.Environment != "production" && req.Environment != "sandbox" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "environment must be production or sandbox"})
		return
	}
	if len(req.BundleID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bundle_id exceeds 256 chars"})
		return
	}

	tok := pushToken{
		UserID:      userID,
		DeviceID:    req.DeviceID,
		APNSToken:   req.Token,
		Environment: req.Environment,
		BundleID:    req.BundleID,
	}
	if p, ok := principalFrom(r.Context()); ok && p.tokenID != 0 {
		id := p.tokenID
		tok.DeviceTokenID = &id
	}
	if err := s.pushTokens.UpsertPushToken(r.Context(), tok); err != nil {
		s.log.Error("upsert push token failed", "user_id", userID, "device_id", req.DeviceID, "err", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store push token"})
		return
	}
	s.log.Info("push token registered",
		"user_id", userID,
		"device_id", req.DeviceID,
		"environment", req.Environment,
		"bundle_id", req.BundleID,
	)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeletePushToken(w http.ResponseWriter, r *http.Request) {
	userID, ok := readUserID(w, r)
	if !ok {
		return
	}
	if s.pushTokens == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "push token store unavailable"})
		return
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID == "" {
		var body struct {
			DeviceID string `json:"device_id"`
		}
		if err := decodeSmallJSON(w, r, &body, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		deviceID = strings.TrimSpace(body.DeviceID)
	}
	if deviceID == "" || len(deviceID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id is required"})
		return
	}
	if err := s.pushTokens.DeletePushToken(r.Context(), userID, deviceID); err != nil {
		s.log.Error("delete push token failed", "user_id", userID, "device_id", deviceID, "err", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete push token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type pushAckRequest struct {
	RequestID   string `json:"request_id"`
	DeviceID    string `json:"device_id"`
	Status      string `json:"status"`
	SamplesSent int64  `json:"samples_sent"`
	BatchesSent int64  `json:"batches_sent"`
	Detail      string `json:"detail"`
}

func validAckStatus(status string) bool {
	switch status {
	case "synced", "up_to_date", "phone_locked", "paused", "error":
		return true
	default:
		return false
	}
}

func ackStatusPriority(status string) int {
	switch status {
	case "synced":
		return 5
	case "up_to_date":
		return 4
	case "phone_locked":
		return 3
	case "paused":
		return 2
	case "error":
		return 1
	default:
		return 0
	}
}

func (s *Server) handlePushAck(w http.ResponseWriter, r *http.Request) {
	userID, ok := readUserID(w, r)
	if !ok {
		return
	}
	var req pushAckRequest
	if err := decodeSmallJSON(w, r, &req, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.RequestID = strings.TrimSpace(req.RequestID)
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.Status = strings.TrimSpace(req.Status)
	if req.RequestID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request_id is required"})
		return
	}
	if !validAckStatus(req.Status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
		return
	}
	s.log.Info("push ack received",
		"request_id", req.RequestID,
		"user_id", userID,
		"device_id", req.DeviceID,
		"status", req.Status,
		"batches_sent", req.BatchesSent,
		"samples_sent", req.SamplesSent,
		"detail", sanitizePushText(req.Detail),
	)
	if s.syncBroker != nil {
		s.syncBroker.notifyAck(userID, req)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type syncRequestBody struct {
	TimeoutSeconds *int `json:"timeout_seconds"`
}

type syncResponse struct {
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

func clampSyncTimeout(v *int) time.Duration {
	sec := defaultSyncTimeoutSeconds
	if v != nil {
		sec = *v
	}
	if sec < minSyncTimeoutSeconds {
		sec = minSyncTimeoutSeconds
	}
	if sec > maxSyncTimeoutSeconds {
		sec = maxSyncTimeoutSeconds
	}
	return time.Duration(sec) * time.Second
}

func (s *Server) handleSyncRequest(w http.ResponseWriter, r *http.Request) {
	userID, ok := readUserID(w, r)
	if !ok {
		return
	}
	var body syncRequestBody
	if err := decodeSmallJSON(w, r, &body, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	timeout := clampSyncTimeout(body.TimeoutSeconds)
	start := time.Now()

	if s.apns == nil {
		writeJSON(w, http.StatusOK, syncResponse{
			RequestID:  newRandomUUID(),
			SyncStatus: "apns_not_configured",
			WaitedMS:   time.Since(start).Milliseconds(),
			Detail:     "APNs credentials are not configured on the ingest server",
		})
		return
	}
	if s.pushTokens == nil {
		writeJSON(w, http.StatusOK, syncResponse{
			RequestID:  newRandomUUID(),
			SyncStatus: "no_device_token",
			WaitedMS:   time.Since(start).Milliseconds(),
			Detail:     "push token store unavailable",
		})
		return
	}

	job, leader := s.syncBroker.acquire(userID)
	if leader {
		go s.runSyncJob(userID, job)
	}
	res := job.wait(r.Context(), start, timeout)
	s.log.Info("sync request completed",
		"request_id", res.RequestID,
		"user_id", userID,
		"sync_status", res.SyncStatus,
		"waited_ms", res.WaitedMS,
		"devices_pushed", res.DevicesPushed,
		"apns_status", res.APNSStatus,
		"apns_id", res.APNSID,
		"apns_environment", res.APNSEnvironment,
		"batches_received", res.BatchesReceived,
		"samples_received", res.SamplesReceived,
	)
	writeJSON(w, http.StatusOK, res)
}

// runSyncJob owns the push fan-out and server-side wait lifecycle for one
// coalesced sync job, decoupled from any single caller's HTTP request context.
func (s *Server) runSyncJob(userID string, job *syncJob) {
	parentCtx := s.lifetime
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	jobCtx, cancelJob := context.WithTimeout(parentCtx, maxSyncTimeoutSeconds*time.Second)
	defer cancelJob()

	tokens, err := s.pushTokens.ActivePushTokens(jobCtx, userID)
	if err != nil {
		s.log.Error("active push tokens lookup failed", "user_id", userID, "err", err.Error())
		s.syncBroker.finish(userID, job, syncResponse{
			RequestID:  job.requestID,
			SyncStatus: "apns_error",
			WaitedMS:   time.Since(job.startedAt).Milliseconds(),
			Detail:     "failed to load push tokens",
		})
		return
	}
	if len(tokens) == 0 {
		s.syncBroker.finish(userID, job, syncResponse{
			RequestID:  job.requestID,
			SyncStatus: "no_device_token",
			WaitedMS:   time.Since(job.startedAt).Milliseconds(),
			Detail:     "no active push token registered for this user",
		})
		return
	}

	sendCtx, cancelSend := context.WithTimeout(jobCtx, apnsSendTimeout)
	var (
		wg              sync.WaitGroup
		resMu           sync.Mutex
		devicesPushed   int
		apnsStatus      int
		apnsID          string
		apnsEnvironment string
		lastErr         string
	)
	for _, tok := range tokens {
		wg.Add(1)
		go func(tok pushToken) {
			defer wg.Done()
			pushRes, err := s.apns.SendSilentSync(sendCtx, tok.APNSToken, tok.Environment, tok.BundleID, job.requestID)
			var (
				statusStr  string
				invalidate bool
				errDetail  string
			)
			switch {
			case err != nil:
				errDetail = sanitizePushText(err.Error(), tok.APNSToken)
				statusStr = "error:" + errDetail
			case pushRes.StatusCode == http.StatusOK:
				statusStr = "200"
			default:
				statusStr = fmt.Sprintf("%d:%s", pushRes.StatusCode, sanitizePushText(pushRes.Reason, tok.APNSToken))
				invalidate = pushRes.InvalidToken
				errDetail = statusStr
			}
			s.log.Info("apns silent push sent",
				"request_id", job.requestID,
				"user_id", userID,
				"device_id", tok.DeviceID,
				"environment", tok.Environment,
				"bundle_id", tok.BundleID,
				"status_code", pushRes.StatusCode,
				"apns_id", pushRes.APNSID,
				"reason", sanitizePushText(pushRes.Reason, tok.APNSToken),
				"invalid_token", invalidate,
				"err", errDetail,
			)
			if recErr := s.pushTokens.RecordPushAttempt(jobCtx, userID, tok.DeviceID, tok.APNSToken, statusStr, invalidate); recErr != nil {
				s.log.Warn("record push attempt failed", "user_id", userID, "device_id", tok.DeviceID, "err", recErr.Error())
			}
			resMu.Lock()
			if err == nil && pushRes.StatusCode == http.StatusOK {
				devicesPushed++
				if apnsStatus != http.StatusOK {
					apnsStatus = pushRes.StatusCode
					apnsID = pushRes.APNSID
					apnsEnvironment = tok.Environment
				}
			} else {
				if apnsStatus == 0 && (pushRes.StatusCode != 0 || errDetail != "") {
					apnsStatus = pushRes.StatusCode
					apnsID = pushRes.APNSID
					apnsEnvironment = tok.Environment
					lastErr = errDetail
				} else if lastErr == "" && errDetail != "" {
					lastErr = errDetail
				}
			}
			resMu.Unlock()
		}(tok)
	}
	wg.Wait()
	cancelSend()

	if devicesPushed == 0 {
		s.syncBroker.finish(userID, job, syncResponse{
			RequestID:       job.requestID,
			SyncStatus:      "apns_error",
			WaitedMS:        time.Since(job.startedAt).Milliseconds(),
			APNSStatus:      apnsStatus,
			APNSID:          apnsID,
			APNSEnvironment: apnsEnvironment,
			Detail:          sanitizePushText(lastErr),
		})
		return
	}

	job.setPushDelivery(devicesPushed, apnsStatus, apnsID, apnsEnvironment)

	var final syncResponse
	select {
	case <-job.resolved:
		final = job.buildResolvedResponse(job.startedAt)
	case <-jobCtx.Done():
		final = job.buildTimeoutResponse(job.startedAt)
	}
	s.syncBroker.finish(userID, job, final)
}

// syncBroker coordinates in-flight on-demand sync jobs per user_id so
// concurrent callers coalesce onto one APNs push instead of spamming the device.
type syncBroker struct {
	mu     sync.Mutex
	active map[string]*syncJob
}

func newSyncBroker() *syncBroker {
	return &syncBroker{active: make(map[string]*syncJob)}
}

type syncJob struct {
	requestID    string
	startedAt    time.Time
	resolved     chan struct{}
	done         chan struct{}
	resolvedOnce sync.Once
	doneOnce     sync.Once

	mu              sync.Mutex
	devicesPushed   int
	apnsStatus      int
	apnsID          string
	apnsEnvironment string
	pushesComplete  bool
	batchesReceived int64
	samplesReceived int64
	acks            map[string]pushAckRequest
	result          syncResponse
}

func (b *syncBroker) acquire(userID string) (*syncJob, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing, ok := b.active[userID]; ok {
		return existing, false
	}
	j := &syncJob{
		requestID: newRandomUUID(),
		startedAt: time.Now(),
		resolved:  make(chan struct{}),
		done:      make(chan struct{}),
		acks:      make(map[string]pushAckRequest),
	}
	b.active[userID] = j
	return j, true
}

func (b *syncBroker) finish(userID string, j *syncJob, res syncResponse) {
	b.mu.Lock()
	if b.active[userID] == j {
		delete(b.active, userID)
	}
	b.mu.Unlock()

	j.mu.Lock()
	j.result = res
	j.mu.Unlock()
	j.doneOnce.Do(func() { close(j.done) })
}

func (b *syncBroker) notifyBatch(userID string, samples int64) {
	b.mu.Lock()
	j := b.active[userID]
	b.mu.Unlock()
	if j == nil {
		return
	}
	j.mu.Lock()
	j.batchesReceived++
	j.samplesReceived += samples
	j.mu.Unlock()
}

func (b *syncBroker) notifyAck(userID string, ack pushAckRequest) {
	b.mu.Lock()
	j := b.active[userID]
	b.mu.Unlock()
	if j == nil {
		return
	}
	if !strings.EqualFold(j.requestID, ack.RequestID) {
		return
	}
	j.mu.Lock()
	j.acks[ack.DeviceID] = ack
	if ack.Status == "synced" || j.batchesReceived > 0 {
		j.markResolvedLocked()
	} else if j.pushesComplete && j.devicesPushed > 0 && len(j.acks) >= j.devicesPushed {
		j.markResolvedLocked()
	}
	j.mu.Unlock()
}

func (j *syncJob) setPushDelivery(n, apnsStatus int, apnsID, apnsEnvironment string) {
	j.mu.Lock()
	j.devicesPushed = n
	j.apnsStatus = apnsStatus
	j.apnsID = apnsID
	j.apnsEnvironment = apnsEnvironment
	j.pushesComplete = true
	if n > 0 {
		for _, ack := range j.acks {
			if ack.Status == "synced" || j.batchesReceived > 0 {
				j.markResolvedLocked()
				j.mu.Unlock()
				return
			}
		}
		if len(j.acks) >= n {
			j.markResolvedLocked()
		}
	}
	j.mu.Unlock()
}

func (j *syncJob) markResolvedLocked() {
	j.resolvedOnce.Do(func() { close(j.resolved) })
}

func (j *syncJob) buildResolvedResponse(start time.Time) syncResponse {
	j.mu.Lock()
	defer j.mu.Unlock()

	var (
		bestStatus    string
		bestPriority  int
		bestDetail    string
		sumAckBatches int64
		sumAckSamples int64
	)
	for _, ack := range j.acks {
		sumAckBatches += ack.BatchesSent
		sumAckSamples += ack.SamplesSent
		if p := ackStatusPriority(ack.Status); p > bestPriority {
			bestPriority = p
			bestStatus = ack.Status
			bestDetail = ack.Detail
		}
	}

	batches := max(j.batchesReceived, sumAckBatches)
	samples := max(j.samplesReceived, sumAckSamples)
	status := bestStatus
	if status == "" {
		status = "timeout"
	}
	if batches > 0 && status != "synced" {
		status = "synced"
	}
	return syncResponse{
		RequestID:       j.requestID,
		SyncStatus:      status,
		WaitedMS:        time.Since(start).Milliseconds(),
		BatchesReceived: batches,
		SamplesReceived: samples,
		DevicesPushed:   j.devicesPushed,
		APNSStatus:      j.apnsStatus,
		APNSID:          j.apnsID,
		APNSEnvironment: j.apnsEnvironment,
		Detail:          sanitizePushText(bestDetail),
	}
}

func (j *syncJob) buildTimeoutResponse(start time.Time) syncResponse {
	j.mu.Lock()
	defer j.mu.Unlock()
	status := "timeout"
	detail := ""
	if j.batchesReceived >= 1 {
		status = "synced"
		detail = "batches received before timeout; sync may still be finishing"
	}
	return syncResponse{
		RequestID:       j.requestID,
		SyncStatus:      status,
		WaitedMS:        time.Since(start).Milliseconds(),
		BatchesReceived: j.batchesReceived,
		SamplesReceived: j.samplesReceived,
		DevicesPushed:   j.devicesPushed,
		APNSStatus:      j.apnsStatus,
		APNSID:          j.apnsID,
		APNSEnvironment: j.apnsEnvironment,
		Detail:          detail,
	}
}

func (j *syncJob) completedResponse(start time.Time) syncResponse {
	j.mu.Lock()
	res := j.result
	j.mu.Unlock()
	res.WaitedMS = time.Since(start).Milliseconds()
	return res
}

func (j *syncJob) wait(ctx context.Context, start time.Time, timeout time.Duration) syncResponse {
	remaining := timeout - time.Since(start)
	if remaining <= 0 {
		select {
		case <-j.done:
			return j.completedResponse(start)
		default:
			return j.buildTimeoutResponse(start)
		}
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()

	select {
	case <-j.done:
		return j.completedResponse(start)
	case <-timer.C:
		return j.buildTimeoutResponse(start)
	case <-ctx.Done():
		return j.buildTimeoutResponse(start)
	}
}

func decodeSmallJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPushBodyBytes))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

func newRandomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ---- Store ----

func (st *Store) UpsertPushToken(ctx context.Context, t pushToken) error {
	tx, err := st.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin push token tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if t.DeviceTokenID != nil {
		// Mirror Store.InsertBatch: lock the user row and revalidate the
		// device token so an in-flight request never resurrects a deleted user
		// or registers under a revoked token.
		var exists int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE`, t.UserID).Scan(&exists); err != nil {
			return fmt.Errorf("lock authenticated user: %w", err)
		}
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM device_tokens WHERE id = $1 AND user_id = $2 FOR SHARE`, *t.DeviceTokenID, t.UserID).Scan(&status); err != nil {
			return fmt.Errorf("revalidate device token: %w", err)
		}
		if status != "active" {
			return fmt.Errorf("device token is %s", status)
		}
	} else if err := ensureUser(ctx, tx, t.UserID); err != nil {
		return fmt.Errorf("ensure user: %w", err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO push_tokens
			(user_id, device_id, apns_token, environment, bundle_id, device_token_id, updated_at, invalidated_at)
		VALUES ($1, $2, $3, $4, $5, $6, now(), NULL)
		ON CONFLICT (user_id, device_id) DO UPDATE SET
			apns_token      = EXCLUDED.apns_token,
			environment     = EXCLUDED.environment,
			bundle_id       = EXCLUDED.bundle_id,
			device_token_id = EXCLUDED.device_token_id,
			updated_at      = now(),
			invalidated_at  = NULL`,
		t.UserID, t.DeviceID, t.APNSToken, t.Environment, t.BundleID, t.DeviceTokenID)
	if err != nil {
		return fmt.Errorf("upsert push token: %w", err)
	}
	return tx.Commit(ctx)
}

func (st *Store) DeletePushToken(ctx context.Context, userID, deviceID string) error {
	_, err := st.pool.Exec(ctx, `
		DELETE FROM push_tokens WHERE user_id = $1 AND device_id = $2`,
		userID, deviceID)
	if err != nil {
		return fmt.Errorf("delete push token: %w", err)
	}
	return nil
}

func (st *Store) ActivePushTokens(ctx context.Context, userID string) ([]pushToken, error) {
	rows, err := st.pool.Query(ctx, `
		SELECT pt.user_id::text, pt.device_id, pt.apns_token, pt.environment, pt.bundle_id, pt.device_token_id
		FROM push_tokens pt
		LEFT JOIN device_tokens dt ON dt.id = pt.device_token_id
		WHERE pt.user_id = $1
		  AND pt.invalidated_at IS NULL
		  AND (pt.device_token_id IS NULL OR dt.status = 'active')
		ORDER BY pt.updated_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("query push tokens: %w", err)
	}
	defer rows.Close()

	var tokens []pushToken
	for rows.Next() {
		var t pushToken
		if err := rows.Scan(&t.UserID, &t.DeviceID, &t.APNSToken, &t.Environment, &t.BundleID, &t.DeviceTokenID); err != nil {
			return nil, fmt.Errorf("scan push token: %w", err)
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (st *Store) RecordPushAttempt(ctx context.Context, userID, deviceID, apnsToken, status string, invalidate bool) error {
	status = sanitizePushText(status, apnsToken)
	if len(status) > 500 {
		status = status[:500]
	}
	_, err := st.pool.Exec(ctx, `
		UPDATE push_tokens
		SET last_push_at = now(),
		    last_push_status = $4,
		    invalidated_at = CASE WHEN $5 THEN now() ELSE invalidated_at END
		WHERE user_id = $1 AND device_id = $2 AND apns_token = $3`,
		userID, deviceID, apnsToken, status, invalidate)
	if err != nil {
		return fmt.Errorf("record push attempt: %w", err)
	}
	return nil
}
