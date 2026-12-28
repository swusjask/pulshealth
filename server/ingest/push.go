package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultSyncTimeoutSeconds = 25
	minSyncTimeoutSeconds     = 1
	maxSyncTimeoutSeconds     = 25
	maxFreshnessMaxAgeSeconds = 86400
	defaultFreshnessMaxAge    = 180 * time.Second
	defaultPushCooldown       = 180 * time.Second
	defaultPushDiagnosticsCap = 100
	defaultDiagnosticsLimit   = 20
	maxDiagnosticsLimit       = 50
	maxAcksPerDiagnostic      = 20
	apnsSendTimeout           = 8 * time.Second
	maxPushBodyBytes          = 16 << 10
	featurePushSync           = "pushSync"
)

var (
	hexPushTokenPattern   = regexp.MustCompile(`^[0-9a-fA-F]{32,256}$`)
	apnsDevicePathPattern = regexp.MustCompile(`/3/device/[0-9a-fA-F]+`)
	bearerTokenPattern    = regexp.MustCompile(`(?i)\bbearer\s+\S+`)
	longHexTokenPattern   = regexp.MustCompile(`\b[0-9a-fA-F]{64,256}\b`)
)

func parseNonNegativeSecondsEnv(name, raw string, def time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer (seconds)", name)
	}
	return time.Duration(n) * time.Second, nil
}

type pushToken struct {
	UserID        string
	DeviceID      string
	APNSToken     string
	Environment   string
	BundleID      string
	DeviceTokenID *int64
	LastPushAt    *time.Time
}

type pushStore interface {
	UpsertPushToken(ctx context.Context, t pushToken) error
	DeletePushToken(ctx context.Context, userID, deviceID string) error
	ActivePushTokens(ctx context.Context, userID string) ([]pushToken, error)
	RecordPushAttempt(ctx context.Context, userID, deviceID, apnsToken, status string, invalidate bool) error
	LastIngestAt(ctx context.Context, userID string) (time.Time, error)
}

type pushSender interface {
	SendSilentSync(ctx context.Context, token, environment, bundleID, requestID string) (PushResult, error)
}

func (s *Server) mayPushSync(p principal) bool {
	return s.apns != nil && !p.invited && !p.collection
}

// sanitizePushText strips APNs device tokens, /3/device/<token> paths, and
// bearer credentials so secrets never appear in diagnostics or HTTP responses.
func sanitizePushText(text string, tokens ...string) string {
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		text = strings.ReplaceAll(text, tok, "[redacted]")
		text = strings.ReplaceAll(text, strings.ToLower(tok), "[redacted]")
		text = strings.ReplaceAll(text, strings.ToUpper(tok), "[redacted]")
	}
	text = apnsDevicePathPattern.ReplaceAllString(text, "/3/device/[redacted]")
	text = bearerTokenPattern.ReplaceAllString(text, "bearer [redacted]")
	return longHexTokenPattern.ReplaceAllString(text, "[redacted]")
}

func (s *Server) nowTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) effectiveFreshnessMaxAge(override *int) time.Duration {
	if override != nil {
		if *override <= 0 {
			return 0
		}
		return time.Duration(*override) * time.Second
	}
	if s.freshnessMaxAge <= 0 {
		return 0
	}
	return s.freshnessMaxAge
}

func (s *Server) lastIngestAt(ctx context.Context, userID string) time.Time {
	var best time.Time
	if s.syncBroker != nil {
		best = s.syncBroker.lastIngestAt(userID)
	}
	if s.pushTokens != nil {
		dbTime, err := s.pushTokens.LastIngestAt(ctx, userID)
		if err != nil {
			s.log.Warn("last ingest lookup failed; falling back to in-memory", "user_id", userID, "err", err.Error())
		} else if dbTime.After(best) {
			best = dbTime
		}
	}
	return best
}

func (s *Server) effectiveLastPushAt(userID string, tok pushToken) time.Time {
	var best time.Time
	if s.syncBroker != nil {
		best = s.syncBroker.lastPushSentAt(userID, tok.DeviceID, tok.APNSToken)
	}
	if tok.LastPushAt != nil && tok.LastPushAt.After(best) {
		best = *tok.LastPushAt
	}
	return best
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
	if s.syncBroker != nil {
		s.syncBroker.clearPushSentIfTokenChanged(userID, req.DeviceID, req.Token)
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
	if s.syncBroker != nil {
		s.syncBroker.clearPushSent(userID, deviceID)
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
	if req.RequestID == "" || len(req.RequestID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request_id is required (max 256 chars)"})
		return
	}
	if len(req.DeviceID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id exceeds 256 chars"})
		return
	}
	if !validAckStatus(req.Status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
		return
	}
	diagAck := req
	diagAck.RequestID = sanitizePushText(req.RequestID)
	diagAck.DeviceID = sanitizePushText(req.DeviceID)
	diagAck.Detail = sanitizePushText(req.Detail)
	s.log.Info("push ack received",
		"request_id", diagAck.RequestID,
		"user_id", userID,
		"device_id", diagAck.DeviceID,
		"status", req.Status,
		"batches_sent", req.BatchesSent,
		"samples_sent", req.SamplesSent,
		"detail", diagAck.Detail,
	)
	now := s.nowTime()
	matched := false
	if s.syncBroker != nil {
		matched = s.syncBroker.notifyAck(userID, req)
	}
	if s.pushDiag != nil {
		s.pushDiag.recordAck(userID, diagAck, now, !matched)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type syncRequestBody struct {
	TimeoutSeconds *int `json:"timeout_seconds"`
	MaxAgeSeconds  *int `json:"max_age_seconds,omitempty"`
	Force          bool `json:"force,omitempty"`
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
	if body.MaxAgeSeconds != nil && (*body.MaxAgeSeconds < 0 || *body.MaxAgeSeconds > maxFreshnessMaxAgeSeconds) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("max_age_seconds must be between 0 and %d", maxFreshnessMaxAgeSeconds)})
		return
	}
	timeout := clampSyncTimeout(body.TimeoutSeconds)
	monoStart := time.Now()
	wallStart := s.nowTime()

	if s.apns == nil {
		res := syncResponse{
			RequestID:  newRandomUUID(),
			SyncStatus: "apns_not_configured",
			WaitedMS:   time.Since(monoStart).Milliseconds(),
			Detail:     "APNs credentials are not configured on the ingest server",
		}
		if s.pushDiag != nil {
			s.pushDiag.recordCompleted(userID, wallStart, s.nowTime(), res, "apns_not_configured")
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	if s.pushTokens == nil {
		res := syncResponse{
			RequestID:  newRandomUUID(),
			SyncStatus: "no_device_token",
			WaitedMS:   time.Since(monoStart).Milliseconds(),
			Detail:     "push token store unavailable",
		}
		if s.pushDiag != nil {
			s.pushDiag.recordCompleted(userID, wallStart, s.nowTime(), res, "no_device_token")
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	var res syncResponse
	for attempt := 0; attempt < 2; attempt++ {
		job, leader := s.syncBroker.acquire(userID, monoStart)
		if leader {
			if s.pushDiag != nil {
				s.pushDiag.recordStart(userID, job.requestID, wallStart)
			}
			go s.runSyncJob(userID, job, s.effectiveFreshnessMaxAge(body.MaxAgeSeconds), body.Force)
		}
		res = job.wait(r.Context(), monoStart, timeout)
		if !body.Force || leader || (res.SyncStatus != "fresh_cached" && res.SyncStatus != "cooldown") {
			break
		}
		if r.Context().Err() != nil || time.Since(monoStart) >= timeout {
			break
		}
		wallStart = s.nowTime()
	}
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
func (s *Server) runSyncJob(userID string, job *syncJob, maxAge time.Duration, force bool) {
	parentCtx := s.lifetime
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	jobCtx, cancelJob := context.WithTimeout(parentCtx, maxSyncTimeoutSeconds*time.Second)
	defer cancelJob()

	finishJob := func(res syncResponse, skipReason string, deviceResults []pushDeviceResult) {
		if len(deviceResults) > 1 {
			slices.SortFunc(deviceResults, func(a, b pushDeviceResult) int {
				return strings.Compare(a.DeviceID, b.DeviceID)
			})
		}
		if s.pushDiag != nil {
			s.pushDiag.recordFinish(userID, job.requestID, s.nowTime(), res, skipReason, deviceResults)
		}
		s.syncBroker.finish(userID, job, res)
	}

	if !force && maxAge > 0 {
		lastIngest := s.lastIngestAt(jobCtx, userID)
		now := s.nowTime()
		if !lastIngest.IsZero() && now.Sub(lastIngest) < maxAge {
			ageSec := max(int64(now.Sub(lastIngest).Seconds()), 0)
			thresholdSec := int64(maxAge.Seconds())
			detail := fmt.Sprintf("recent batch ingested %ds ago (within max_age_seconds=%ds); APNs push skipped", ageSec, thresholdSec)
			s.log.Info("sync request skipped: fresh cached",
				"request_id", job.requestID,
				"user_id", userID,
				"age_seconds", ageSec,
				"max_age_seconds", thresholdSec,
			)
			finishJob(syncResponse{
				RequestID:     job.requestID,
				SyncStatus:    "fresh_cached",
				WaitedMS:      time.Since(job.startedAt).Milliseconds(),
				DevicesPushed: 0,
				Detail:        detail,
			}, "fresh_cached", nil)
			return
		}
	}

	tokens, err := s.pushTokens.ActivePushTokens(jobCtx, userID)
	if err != nil {
		s.log.Error("active push tokens lookup failed", "user_id", userID, "err", err.Error())
		finishJob(syncResponse{
			RequestID:  job.requestID,
			SyncStatus: "apns_error",
			WaitedMS:   time.Since(job.startedAt).Milliseconds(),
			Detail:     "failed to load push tokens",
		}, "", nil)
		return
	}
	if len(tokens) == 0 {
		finishJob(syncResponse{
			RequestID:  job.requestID,
			SyncStatus: "no_device_token",
			WaitedMS:   time.Since(job.startedAt).Milliseconds(),
			Detail:     "no active push token registered for this user",
		}, "no_device_token", nil)
		return
	}

	eligible := tokens
	var deviceResults []pushDeviceResult
	if !force && s.pushCooldown > 0 {
		now := s.nowTime()
		eligible = make([]pushToken, 0, len(tokens))
		var minRetryIn time.Duration
		for _, tok := range tokens {
			lastPush := s.effectiveLastPushAt(userID, tok)
			if !lastPush.IsZero() {
				if elapsed := now.Sub(lastPush); elapsed < s.pushCooldown {
					retryIn := s.pushCooldown - elapsed
					if minRetryIn == 0 || retryIn < minRetryIn {
						minRetryIn = retryIn
					}
					deviceResults = append(deviceResults, pushDeviceResult{
						DeviceID:        sanitizePushText(tok.DeviceID),
						Environment:     tok.Environment,
						SkippedCooldown: true,
					})
					continue
				}
			}
			eligible = append(eligible, tok)
		}
		if len(eligible) == 0 {
			retrySec := max(int64(math.Ceil(minRetryIn.Seconds())), 1)
			detail := fmt.Sprintf("all %d active device(s) in push cooldown; retry in %ds", len(tokens), retrySec)
			s.log.Info("sync request skipped: cooldown",
				"request_id", job.requestID,
				"user_id", userID,
				"active_devices", len(tokens),
				"retry_in_seconds", retrySec,
				"cooldown_seconds", int64(s.pushCooldown.Seconds()),
			)
			finishJob(syncResponse{
				RequestID:     job.requestID,
				SyncStatus:    "cooldown",
				WaitedMS:      time.Since(job.startedAt).Milliseconds(),
				DevicesPushed: 0,
				Detail:        detail,
			}, "cooldown", deviceResults)
			return
		}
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
	for _, tok := range eligible {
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
				s.syncBroker.recordPushSent(userID, tok.DeviceID, tok.APNSToken, s.nowTime())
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
			deviceResults = append(deviceResults, pushDeviceResult{
				DeviceID:    sanitizePushText(tok.DeviceID),
				StatusCode:  pushRes.StatusCode,
				APNSID:      pushRes.APNSID,
				Environment: tok.Environment,
				Err:         sanitizePushText(errDetail, tok.APNSToken),
			})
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
		finishJob(syncResponse{
			RequestID:       job.requestID,
			SyncStatus:      "apns_error",
			WaitedMS:        time.Since(job.startedAt).Milliseconds(),
			APNSStatus:      apnsStatus,
			APNSID:          apnsID,
			APNSEnvironment: apnsEnvironment,
			Detail:          sanitizePushText(lastErr),
		}, "", deviceResults)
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
	finishJob(final, "", deviceResults)
}

type lastPushEntry struct {
	token string
	at    time.Time
}

// syncBroker coordinates in-flight on-demand sync jobs per user_id so
// concurrent callers coalesce onto one APNs push instead of spamming the device.
type syncBroker struct {
	mu           sync.Mutex
	active       map[string]*syncJob
	lastIngest   map[string]time.Time
	lastPushSent map[string]lastPushEntry
}

func newSyncBroker() *syncBroker {
	return &syncBroker{
		active:       make(map[string]*syncJob),
		lastIngest:   make(map[string]time.Time),
		lastPushSent: make(map[string]lastPushEntry),
	}
}

func pushDeviceKey(userID, deviceID string) string {
	return userID + "|" + deviceID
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

func (b *syncBroker) acquire(userID string, startedAt time.Time) (*syncJob, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing, ok := b.active[userID]; ok {
		return existing, false
	}
	j := &syncJob{
		requestID: newRandomUUID(),
		startedAt: startedAt,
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

func (b *syncBroker) notifyBatch(userID string, samples int64, at time.Time, isFreshRaw bool) {
	b.mu.Lock()
	if isFreshRaw && at.After(b.lastIngest[userID]) {
		b.lastIngest[userID] = at.UTC()
	}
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

func (b *syncBroker) lastIngestAt(userID string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lastIngest[userID]
}

func (b *syncBroker) recordPushSent(userID, deviceID, apnsToken string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := pushDeviceKey(userID, deviceID)
	prev := b.lastPushSent[k]
	if prev.token != apnsToken || at.After(prev.at) {
		b.lastPushSent[k] = lastPushEntry{token: apnsToken, at: at.UTC()}
	}
}

func (b *syncBroker) lastPushSentAt(userID, deviceID, apnsToken string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry, ok := b.lastPushSent[pushDeviceKey(userID, deviceID)]
	if !ok || entry.token != apnsToken {
		return time.Time{}
	}
	return entry.at
}

func (b *syncBroker) clearPushSentIfTokenChanged(userID, deviceID, newToken string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := pushDeviceKey(userID, deviceID)
	if entry, ok := b.lastPushSent[k]; ok && entry.token != newToken {
		delete(b.lastPushSent, k)
	}
}

func (b *syncBroker) clearPushSent(userID, deviceID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.lastPushSent, pushDeviceKey(userID, deviceID))
}

func (b *syncBroker) notifyAck(userID string, ack pushAckRequest) bool {
	b.mu.Lock()
	j := b.active[userID]
	b.mu.Unlock()
	if j == nil {
		return false
	}
	if !strings.EqualFold(j.requestID, ack.RequestID) {
		return false
	}
	j.mu.Lock()
	j.acks[ack.DeviceID] = ack
	if ack.Status == "synced" || j.batchesReceived > 0 {
		j.markResolvedLocked()
	} else if j.pushesComplete && j.devicesPushed > 0 && len(j.acks) >= j.devicesPushed {
		j.markResolvedLocked()
	}
	j.mu.Unlock()
	return true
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

// ---- Push Diagnostics (GET /v1/push/diagnostics) ----

type pushAckDiagnostic struct {
	DeviceID    string `json:"device_id,omitempty"`
	Status      string `json:"status"`
	ReceivedAt  string `json:"received_at"`
	LatencyMS   int64  `json:"latency_ms,omitempty"`
	Late        bool   `json:"late"`
	BatchesSent int64  `json:"batches_sent"`
	SamplesSent int64  `json:"samples_sent"`
	Detail      string `json:"detail,omitempty"`
}

type pushDeviceResult struct {
	DeviceID        string `json:"device_id"`
	StatusCode      int    `json:"status_code,omitempty"`
	APNSID          string `json:"apns_id,omitempty"`
	Environment     string `json:"environment,omitempty"`
	SkippedCooldown bool   `json:"skipped_cooldown,omitempty"`
	Err             string `json:"err,omitempty"`
}

type pushDiagnosticRecord struct {
	userID        string
	startedAtTime time.Time
	seq           uint64
	finished      bool

	RequestID       string              `json:"request_id"`
	StartedAt       string              `json:"started_at"`
	FinishedAt      string              `json:"finished_at,omitempty"`
	SyncStatus      string              `json:"sync_status"`
	SkipReason      string              `json:"skip_reason,omitempty"`
	DevicesPushed   int                 `json:"devices_pushed"`
	APNSStatus      int                 `json:"apns_status,omitempty"`
	APNSID          string              `json:"apns_id,omitempty"`
	APNSEnvironment string              `json:"apns_environment,omitempty"`
	BatchesReceived int64               `json:"batches_received"`
	SamplesReceived int64               `json:"samples_received"`
	WaitedMS        int64               `json:"waited_ms"`
	Detail          string              `json:"detail,omitempty"`
	DeviceResults   []pushDeviceResult  `json:"device_results,omitempty"`
	Acks            []pushAckDiagnostic `json:"acks"`
}

type pushDiagnosticsResponse struct {
	UserID                 string                 `json:"user_id"`
	APNSConfigured         bool                   `json:"apns_configured"`
	DefaultTimeoutSeconds  int                    `json:"default_timeout_seconds"`
	CooldownSeconds        int                    `json:"cooldown_seconds"`
	FreshnessMaxAgeSeconds int                    `json:"freshness_max_age_seconds"`
	LastIngestAt           string                 `json:"last_ingest_at,omitempty"`
	ActiveDevices          int                    `json:"active_devices"`
	RecentRequests         []pushDiagnosticRecord `json:"recent_requests"`
}

type diagReqKey struct {
	userID string
	reqID  string
}

type diagRing struct {
	entries []*pushDiagnosticRecord
	next    int
	count   int
}

func newDiagRing(capacity int) diagRing {
	return diagRing{entries: make([]*pushDiagnosticRecord, capacity)}
}

func (r *diagRing) push(rec *pushDiagnosticRecord) *pushDiagnosticRecord {
	evicted := r.entries[r.next]
	r.entries[r.next] = rec
	r.next = (r.next + 1) % len(r.entries)
	if r.count < len(r.entries) {
		r.count++
	}
	return evicted
}

type pushDiagnostics struct {
	mu       sync.Mutex
	pushes   diagRing
	skips    diagRing
	inFlight map[diagReqKey]*pushDiagnosticRecord
	byReqID  map[diagReqKey]*pushDiagnosticRecord
	nextSeq  uint64
}

func newPushDiagnostics(capacity int) *pushDiagnostics {
	if capacity < 1 {
		capacity = defaultPushDiagnosticsCap
	}
	return &pushDiagnostics{
		pushes:   newDiagRing(capacity),
		skips:    newDiagRing(capacity),
		inFlight: make(map[diagReqKey]*pushDiagnosticRecord),
		byReqID:  make(map[diagReqKey]*pushDiagnosticRecord, capacity*2),
	}
}

func isSkipDiagReason(skipReason string) bool {
	return skipReason == "fresh_cached" || skipReason == "cooldown"
}

func makeDiagReqKey(userID, requestID string) diagReqKey {
	return diagReqKey{userID: userID, reqID: strings.ToLower(requestID)}
}

func (d *pushDiagnostics) pushToRingLocked(ring *diagRing, rec *pushDiagnosticRecord) {
	if evicted := ring.push(rec); evicted != nil {
		evKey := makeDiagReqKey(evicted.userID, evicted.RequestID)
		if d.byReqID[evKey] == evicted {
			delete(d.byReqID, evKey)
		}
	}
	d.byReqID[makeDiagReqKey(rec.userID, rec.RequestID)] = rec
}

func (d *pushDiagnostics) recordStart(userID, requestID string, wallStartedAt time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextSeq++
	rec := &pushDiagnosticRecord{
		userID:        userID,
		startedAtTime: wallStartedAt.UTC(),
		seq:           d.nextSeq,
		RequestID:     requestID,
		StartedAt:     wallStartedAt.UTC().Format(time.RFC3339),
		SyncStatus:    "in_flight",
		Acks:          []pushAckDiagnostic{},
	}
	key := makeDiagReqKey(userID, requestID)
	d.inFlight[key] = rec
	d.byReqID[key] = rec
}

func (d *pushDiagnostics) recordFinish(userID, requestID string, wallFinishedAt time.Time, res syncResponse, skipReason string, deviceResults []pushDeviceResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := makeDiagReqKey(userID, requestID)
	rec, ok := d.byReqID[key]
	if !ok {
		return
	}
	rec.finished = true
	rec.FinishedAt = wallFinishedAt.UTC().Format(time.RFC3339)
	rec.SyncStatus = res.SyncStatus
	rec.SkipReason = skipReason
	rec.DevicesPushed = res.DevicesPushed
	rec.APNSStatus = res.APNSStatus
	rec.APNSID = res.APNSID
	rec.APNSEnvironment = res.APNSEnvironment
	rec.BatchesReceived = res.BatchesReceived
	rec.SamplesReceived = res.SamplesReceived
	rec.WaitedMS = res.WaitedMS
	rec.Detail = sanitizePushText(res.Detail)
	if len(deviceResults) > 0 {
		rec.DeviceResults = slices.Clone(deviceResults)
	}
	if _, wasInFlight := d.inFlight[key]; wasInFlight {
		delete(d.inFlight, key)
		if isSkipDiagReason(skipReason) {
			d.pushToRingLocked(&d.skips, rec)
		} else {
			d.pushToRingLocked(&d.pushes, rec)
		}
	}
}

func (d *pushDiagnostics) recordCompleted(userID string, wallStartedAt, wallFinishedAt time.Time, res syncResponse, skipReason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextSeq++
	rec := &pushDiagnosticRecord{
		userID:          userID,
		startedAtTime:   wallStartedAt.UTC(),
		seq:             d.nextSeq,
		finished:        true,
		RequestID:       res.RequestID,
		StartedAt:       wallStartedAt.UTC().Format(time.RFC3339),
		FinishedAt:      wallFinishedAt.UTC().Format(time.RFC3339),
		SyncStatus:      res.SyncStatus,
		SkipReason:      skipReason,
		DevicesPushed:   res.DevicesPushed,
		APNSStatus:      res.APNSStatus,
		APNSID:          res.APNSID,
		APNSEnvironment: res.APNSEnvironment,
		BatchesReceived: res.BatchesReceived,
		SamplesReceived: res.SamplesReceived,
		WaitedMS:        res.WaitedMS,
		Detail:          sanitizePushText(res.Detail),
		Acks:            []pushAckDiagnostic{},
	}
	if isSkipDiagReason(skipReason) {
		d.pushToRingLocked(&d.skips, rec)
	} else {
		d.pushToRingLocked(&d.pushes, rec)
	}
}

func (d *pushDiagnostics) recordAck(userID string, ack pushAckRequest, wallReceivedAt time.Time, late bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	received := wallReceivedAt.UTC()
	key := makeDiagReqKey(userID, ack.RequestID)
	if rec, ok := d.byReqID[key]; ok {
		latencyMS := max(received.Sub(rec.startedAtTime).Milliseconds(), 0)
		if len(rec.Acks) < maxAcksPerDiagnostic {
			rec.Acks = append(rec.Acks, pushAckDiagnostic{
				DeviceID:    sanitizePushText(ack.DeviceID),
				Status:      ack.Status,
				ReceivedAt:  received.Format(time.RFC3339),
				LatencyMS:   latencyMS,
				Late:        late,
				BatchesSent: ack.BatchesSent,
				SamplesSent: ack.SamplesSent,
				Detail:      sanitizePushText(ack.Detail),
			})
		}
		return
	}
	// Standalone late-ack record when the original request is not in the buffer.
	d.nextSeq++
	d.pushToRingLocked(&d.pushes, &pushDiagnosticRecord{
		userID:        userID,
		startedAtTime: received,
		seq:           d.nextSeq,
		finished:      true,
		RequestID:     sanitizePushText(ack.RequestID),
		StartedAt:     received.Format(time.RFC3339),
		FinishedAt:    received.Format(time.RFC3339),
		SyncStatus:    "late_ack",
		Detail:        "ack received for request not in active buffer",
		Acks: []pushAckDiagnostic{
			{
				DeviceID:    sanitizePushText(ack.DeviceID),
				Status:      ack.Status,
				ReceivedAt:  received.Format(time.RFC3339),
				Late:        true,
				BatchesSent: ack.BatchesSent,
				SamplesSent: ack.SamplesSent,
				Detail:      sanitizePushText(ack.Detail),
			},
		},
	})
}

func (d *pushDiagnostics) snapshot(userID string, limit int) []pushDiagnosticRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	var matched []*pushDiagnosticRecord
	for _, rec := range d.inFlight {
		if rec != nil && rec.userID == userID {
			matched = append(matched, rec)
		}
	}
	collectRing := func(r *diagRing) {
		for i := 0; i < r.count; i++ {
			idx := (r.next - 1 - i + len(r.entries)) % len(r.entries)
			rec := r.entries[idx]
			if rec != nil && rec.userID == userID {
				matched = append(matched, rec)
			}
		}
	}
	collectRing(&d.pushes)
	collectRing(&d.skips)

	slices.SortFunc(matched, func(a, b *pushDiagnosticRecord) int {
		if b.startedAtTime.After(a.startedAtTime) {
			return 1
		}
		if a.startedAtTime.After(b.startedAtTime) {
			return -1
		}
		if b.seq > a.seq {
			return 1
		}
		if a.seq > b.seq {
			return -1
		}
		return 0
	})

	n := min(limit, len(matched))
	out := make([]pushDiagnosticRecord, 0, n)
	for _, rec := range matched[:n] {
		cp := *rec
		cp.Acks = slices.Clone(rec.Acks)
		if cp.Acks == nil {
			cp.Acks = []pushAckDiagnostic{}
		}
		if len(rec.DeviceResults) > 0 {
			cp.DeviceResults = slices.Clone(rec.DeviceResults)
		}
		out = append(out, cp)
	}
	return out
}

func (s *Server) handlePushDiagnostics(w http.ResponseWriter, r *http.Request) {
	userID, ok := readUserID(w, r)
	if !ok {
		return
	}
	limit := defaultDiagnosticsLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit: must be a positive integer"})
			return
		}
		if n > maxDiagnosticsLimit {
			n = maxDiagnosticsLimit
		}
		limit = n
	}

	activeDevices := 0
	if s.pushTokens != nil {
		tokens, err := s.pushTokens.ActivePushTokens(r.Context(), userID)
		if err != nil {
			s.log.Warn("active push tokens count failed for diagnostics", "user_id", userID, "err", err.Error())
		} else {
			activeDevices = len(tokens)
		}
	}

	lastIngestStr := ""
	if lastIngest := s.lastIngestAt(r.Context(), userID); !lastIngest.IsZero() {
		lastIngestStr = lastIngest.UTC().Format(time.RFC3339)
	}

	recent := []pushDiagnosticRecord{}
	if s.pushDiag != nil {
		recent = s.pushDiag.snapshot(userID, limit)
	}

	cooldownSec := int(max(s.pushCooldown, 0).Seconds())
	freshnessSec := int(max(s.freshnessMaxAge, 0).Seconds())
	writeJSON(w, http.StatusOK, pushDiagnosticsResponse{
		UserID:                 userID,
		APNSConfigured:         s.apns != nil,
		DefaultTimeoutSeconds:  defaultSyncTimeoutSeconds,
		CooldownSeconds:        cooldownSec,
		FreshnessMaxAgeSeconds: freshnessSec,
		LastIngestAt:           lastIngestStr,
		ActiveDevices:          activeDevices,
		RecentRequests:         recent,
	})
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
			apns_token       = EXCLUDED.apns_token,
			environment      = EXCLUDED.environment,
			bundle_id        = EXCLUDED.bundle_id,
			device_token_id  = EXCLUDED.device_token_id,
			updated_at       = now(),
			invalidated_at   = NULL,
			last_push_at     = CASE WHEN push_tokens.apns_token <> EXCLUDED.apns_token THEN NULL ELSE push_tokens.last_push_at END,
			last_push_status = CASE WHEN push_tokens.apns_token <> EXCLUDED.apns_token THEN NULL ELSE push_tokens.last_push_status END`,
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
		SELECT pt.user_id::text, pt.device_id, pt.apns_token, pt.environment, pt.bundle_id, pt.device_token_id,
		       CASE WHEN pt.last_push_status = '200' THEN pt.last_push_at ELSE NULL END AS last_push_at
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
		if err := rows.Scan(&t.UserID, &t.DeviceID, &t.APNSToken, &t.Environment, &t.BundleID, &t.DeviceTokenID, &t.LastPushAt); err != nil {
			return nil, fmt.Errorf("scan push token: %w", err)
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (st *Store) LastIngestAt(ctx context.Context, userID string) (time.Time, error) {
	var t *time.Time
	err := st.pool.QueryRow(ctx, `
		SELECT max(received_at)
		FROM batches
		WHERE user_id = $1
		  AND coalesce(type_identifier, '') <> 'probe'
		  AND coalesce(reason, '') <> 'backfill'
		  AND (coalesce(sample_count, 0) + coalesce(deletion_count, 0)) > 0`, userID).Scan(&t)
	if err != nil {
		return time.Time{}, fmt.Errorf("query last ingest at: %w", err)
	}
	if t == nil {
		return time.Time{}, nil
	}
	return t.UTC(), nil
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
