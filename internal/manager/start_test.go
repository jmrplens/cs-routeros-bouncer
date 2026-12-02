// Tests for the Manager Start/Shutdown lifecycle and uncovered branches.
// These tests use a mock CrowdSecStream implementation (alongside mockROS)
// to verify the full initialization sequence, error handling, and graceful
// shutdown without needing a real CrowdSec LAPI or MikroTik router.
//
// Test groups:
//   - Start happy path: full lifecycle from Connect to live decision processing
//   - Start error paths: every early-return error in Start()
//   - Shutdown: verifies cleanup of rules, pool, and connection
//   - handleBan branches: duplicate detection via cache, AddAddress errors
//   - createFirewallRules branches: IPv6-only, placement retry, interface combos
//   - reconcileAddresses branches: BulkAdd errors, parallel remove, sequential fallback
package manager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/rs/zerolog"

	"github.com/jmrplens/cs-routeros-bouncer/internal/config"
	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	"github.com/jmrplens/cs-routeros-bouncer/internal/metrics"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// ===========================================================================
// Mock CrowdSec stream
// ===========================================================================

// mockStream is a test double for CrowdSecStream that records calls and
// lets tests control the decision flow by writing to banCh/deleteCh
// within a custom RunFunc.
type mockStream struct {
	mu sync.Mutex

	initErr error
	runErr  error

	initCalled int
	runCalled  int

	// RunFunc is called by Run() if set. It receives the same arguments as
	// the real Run and should send decisions to banCh/deleteCh, then return
	// when ctx is done. If nil, Run returns runErr immediately.
	RunFunc func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error
	// ActiveDecisionsFunc lets tests override the snapshot returned to periodic
	// reconciliation.
	ActiveDecisionsFunc func(ctx context.Context) ([]*crowdsec.Decision, error)
	activeDecisions     []*crowdsec.Decision
	activeErr           error
	activeCalled        int
	// synced, when set, is returned by Synced; when nil the mock behaves as a
	// LAPI that has already answered.
	synced chan struct{}
}

// Synced implements CrowdSecStream.Synced.
func (s *mockStream) Synced() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.synced == nil {
		answered := make(chan struct{})
		close(answered)
		return answered
	}
	return s.synced
}

// Init implements StreamIface.Init, counting calls and returning the configured
// initErr for test verification.
func (s *mockStream) Init() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initCalled++
	return s.initErr
}

// Run implements StreamIface.Run, delegating to RunFunc if set or returning
// runErr immediately.
func (s *mockStream) Run(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
	s.mu.Lock()
	s.runCalled++
	fn := s.RunFunc
	runErr := s.runErr
	s.mu.Unlock()

	if fn != nil {
		return fn(ctx, banCh, deleteCh)
	}
	return runErr
}

// ActiveDecisions implements CrowdSecStream.ActiveDecisions for startup tests.
func (s *mockStream) ActiveDecisions(ctx context.Context) ([]*crowdsec.Decision, error) {
	s.mu.Lock()
	s.activeCalled++
	fn := s.ActiveDecisionsFunc
	decisions := s.activeDecisions
	err := s.activeErr
	s.mu.Unlock()

	if fn != nil {
		return fn(ctx)
	}
	return decisions, err
}

// APIClient implements StreamIface.APIClient and returns nil (not needed in
// start tests).
func (s *mockStream) APIClient() *apiclient.ApiClient {
	return nil
}

// newTestManagerWithStream creates a Manager wired to both mockROS and
// mockStream, bypassing NewManager's real client/stream creation.
func newTestManagerWithStream(mock *mockROS, stream *mockStream, cfg config.Config) *Manager {
	return &Manager{
		cfg:          cfg,
		ros:          mock,
		stream:       stream,
		logger:       zerolog.Nop(),
		version:      "test",
		ruleIDs:      make(map[string]string),
		addressCache: make(map[string]string),
	}
}

// TestReconcileActiveDecisions_AddsMissingAddress verifies that periodic
// reconciliation re-adds CrowdSec-active addresses missing from RouterOS.
func TestReconcileActiveDecisions_AddsMissingAddress(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	stream := &mockStream{
		activeDecisions: []*crowdsec.Decision{
			{Proto: "ip", Value: "1.2.3.4", Duration: time.Hour, Origin: "crowdsec", Type: "ban"},
		},
	}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	mgr.reconcileActiveDecisions(context.Background())

	stream.mu.Lock()
	activeCalled := stream.activeCalled
	stream.mu.Unlock()
	if activeCalled != 1 {
		t.Fatalf("expected ActiveDecisions to be called once, got %d", activeCalled)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.bulkAddCalls) != 1 {
		t.Fatalf("expected one bulk add call, got %d", len(mock.bulkAddCalls))
	}
	if len(mock.bulkAddCalls[0].Entries) != 1 {
		t.Fatalf("expected one bulk add entry, got %d: %+v", len(mock.bulkAddCalls[0].Entries), mock.bulkAddCalls)
	}
	if got := mock.bulkAddCalls[0].Entries[0].Address; got != "1.2.3.4" {
		t.Errorf("expected 1.2.3.4 to be reconciled, got %s", got)
	}
}

// setTestInitialWaitLogInterval shortens the interval at which the startup
// logs that it is still waiting for the LAPI.
func setTestInitialWaitLogInterval(t *testing.T, d time.Duration) {
	t.Helper()
	orig := initialDecisionWaitLogInterval
	initialDecisionWaitLogInterval = d
	t.Cleanup(func() { initialDecisionWaitLogInterval = orig })
}

// readListState returns how often the address lists were read and how many
// entries were removed, under the mock's lock.
func readListState(mock *mockROS) (lists, removed int) {
	mock.mu.RLock()
	defer mock.mu.RUnlock()
	return mock.listAddressesCalls, len(mock.removeAddressCalls)
}

// TestStart_WaitsForLAPIBeforeFirstReconciliation verifies that while the LAPI
// has not answered, the first reconciliation does not run: with no answer the
// startup set is empty, and reconciling on it would remove every entry the
// bouncer owns. The lists must be left as they are until the LAPI answers.
func TestStart_WaitsForLAPIBeforeFirstReconciliation(t *testing.T) {
	setTestInitialCollectionTimings(t, 5*time.Millisecond, 5*time.Millisecond)
	setTestInitialWaitLogInterval(t, 5*time.Millisecond)
	mock := &mockROS{
		addRuleID: "*1",
		listAddresses: []ros.AddressEntry{
			{ID: "*9", Address: "198.51.100.7", Comment: "crowdsec-bouncer|crowdsec|ssh-bf"},
		},
	}
	stream := &mockStream{
		synced: make(chan struct{}), // the LAPI never answers
		RunFunc: func(ctx context.Context, _, _ chan<- *crowdsec.Decision) error {
			<-ctx.Done()
			return nil
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManagerWithStream(mock, stream, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	// Many collection and wait cycles pass with no answer.
	time.Sleep(100 * time.Millisecond)
	if lists, removed := readListState(mock); lists != 0 || removed != 0 {
		t.Fatalf("reconciled without an answer from the LAPI: %d list reads, %d removals", lists, removed)
	}

	cancel()
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}
	if _, removed := readListState(mock); removed != 0 {
		t.Fatalf("removed %d entries without an answer from the LAPI", removed)
	}
}

// TestStart_ReconcilesWhenLAPIAnswersLate verifies that once a late LAPI
// answers, its decisions are collected and reconciled normally: the entry it
// still bans stays, and the new one is added.
func TestStart_ReconcilesWhenLAPIAnswersLate(t *testing.T) {
	setTestInitialCollectionTimings(t, 5*time.Millisecond, 5*time.Millisecond)
	setTestInitialWaitLogInterval(t, 5*time.Millisecond)
	mock := &mockROS{
		addRuleID:    "*1",
		bulkAddCount: 1,
		listAddresses: []ros.AddressEntry{
			{ID: "*9", Address: "198.51.100.7", Comment: "crowdsec-bouncer|crowdsec|ssh-bf"},
		},
	}
	synced := make(chan struct{})
	stream := &mockStream{
		synced: synced,
		RunFunc: func(ctx context.Context, banCh, _ chan<- *crowdsec.Decision) error {
			time.Sleep(50 * time.Millisecond) // the LAPI comes back after several waits
			banCh <- &crowdsec.Decision{Proto: "ip", Value: "198.51.100.7", Duration: time.Hour, Origin: "crowdsec", Type: "ban"}
			banCh <- &crowdsec.Decision{Proto: "ip", Value: "203.0.113.9", Duration: time.Hour, Origin: "crowdsec", Type: "ban"}
			close(synced)
			<-ctx.Done()
			return nil
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManagerWithStream(mock, stream, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	waitForManagerCondition(t, "the first reconciliation", func() bool {
		mock.mu.RLock()
		defer mock.mu.RUnlock()
		return len(mock.bulkAddCalls) > 0
	})
	cancel()
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}

	mock.mu.RLock()
	defer mock.mu.RUnlock()
	if len(mock.removeAddressCalls) != 0 {
		t.Errorf("removed %d entries the LAPI still bans", len(mock.removeAddressCalls))
	}
	entries := mock.bulkAddCalls[0].Entries
	if len(entries) != 1 || entries[0].Address != "203.0.113.9" {
		t.Errorf("expected only 203.0.113.9 to be added, got %+v", entries)
	}
}

// ===========================================================================
// Start — happy path
// ===========================================================================

// TestStart_HappyPath verifies the full Start lifecycle:
// Connect → pool (skipped, no real pool) → identity → createFirewallRules →
// stream.Init → collect initial decisions → reconcile → live processing → cancel.
func TestStart_HappyPath(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	mock := &mockROS{
		identityName: "TestRouter",
		maxSessions:  20,
		addRuleID:    "*1",
	}
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			// Send one initial ban, then wait for cancel
			banCh <- &crowdsec.Decision{
				Proto:  "ip",
				Value:  "10.0.0.1",
				Origin: "test",
				Type:   "ban",
			}
			<-ctx.Done()
			return nil
		},
	}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.CrowdSec.ReconciliationInterval = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	stream.ActiveDecisionsFunc = func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Start(ctx)
	}()

	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}

	// Verify stream was initialized and run
	if stream.initCalled != 1 {
		t.Errorf("expected Init called 1 time, got %d", stream.initCalled)
	}
	if stream.runCalled != 1 {
		t.Errorf("expected Run called 1 time, got %d", stream.runCalled)
	}

	// Verify RouterOS connect was called
	if mock.connectCalls != 1 {
		t.Errorf("expected Connect called 1 time, got %d", mock.connectCalls)
	}

	// Verify identity was retrieved
	if mock.identityCalls != 1 {
		t.Errorf("expected GetIdentity called 1 time, got %d", mock.identityCalls)
	}
}

// ===========================================================================
// Start — error paths
// ===========================================================================

// setTestRetryTimings overrides the retry interval and timeout for testing
// and registers a t.Cleanup to restore the original values.
func setTestRetryTimings(t *testing.T, interval, timeout time.Duration) {
	t.Helper()
	origInterval := connectRetryInterval
	origTimeout := connectRetryTimeout
	connectRetryInterval = interval
	connectRetryTimeout = timeout
	t.Cleanup(func() {
		connectRetryInterval = origInterval
		connectRetryTimeout = origTimeout
	})
}

// setTestInitialCollectionTimings temporarily shortens startup drain timers.
func setTestInitialCollectionTimings(t *testing.T, firstIdle, nextIdle time.Duration) {
	t.Helper()
	origFirstIdle := initialDecisionCollectionTimeout
	origNextIdle := initialDecisionIdleTimeout
	initialDecisionCollectionTimeout = firstIdle
	initialDecisionIdleTimeout = nextIdle
	t.Cleanup(func() {
		initialDecisionCollectionTimeout = origFirstIdle
		initialDecisionIdleTimeout = origNextIdle
	})
}

// waitForManagerResult waits for a manager goroutine to finish during tests.
func waitForManagerResult(t *testing.T, errCh <-chan error) error {
	t.Helper()
	select {
	case err := <-errCh:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for manager")
		return nil
	}
}

// waitForManagerCondition polls a manager-related condition until true or timed out.
func waitForManagerCondition(t *testing.T, name string, condition func() bool) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for %s", name)
		case <-ticker.C:
		}
	}
}

// TestStart_ConnectError verifies that Start returns an error when
// the initial RouterOS connection fails after exhausting all retries.
func TestStart_ConnectError(t *testing.T) {
	setTestRetryTimings(t, 10*time.Millisecond, 30*time.Millisecond)

	mock := &mockROS{
		connectErr: errors.New("connection refused"),
	}
	stream := &mockStream{}
	mgr := newTestManagerWithStream(mock, stream, baseConfig())

	err := mgr.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "connecting to MikroTik") {
		t.Fatalf("expected MikroTik connection error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("expected exhausted retries message, got: %v", err)
	}

	// Should have retried multiple times
	mock.mu.Lock()
	calls := mock.connectCalls
	mock.mu.Unlock()
	if calls < 2 {
		t.Errorf("expected multiple connect attempts, got %d", calls)
	}

	// Stream should NOT have been initialized
	if stream.initCalled != 0 {
		t.Error("stream.Init should not be called when connect fails")
	}
}

// TestStart_ConnectRetrySuccess verifies that Start succeeds when
// connection fails initially but succeeds on a subsequent retry.
func TestStart_ConnectRetrySuccess(t *testing.T) {
	setTestRetryTimings(t, time.Millisecond, time.Second)
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)

	var callCount atomic.Int32
	mock := &mockROS{
		connectFunc: func() error {
			n := callCount.Add(1)
			if n < 3 {
				return errors.New("connection refused")
			}
			return nil
		},
		maxSessions: 20,
		addRuleID:   "*1",
	}
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			<-ctx.Done()
			return nil
		},
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	waitForManagerCondition(t, "successful retry", func() bool {
		return callCount.Load() >= 3
	})
	cancel()

	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start should succeed after retry, got: %v", err)
	}
	count := callCount.Load()
	if count < 3 {
		t.Errorf("expected at least 3 connect calls, got %d", count)
	}
}

// TestStart_ConnectRetryContextCancel verifies that Start returns
// promptly when context is canceled during the connection retry loop.
func TestStart_ConnectRetryContextCancel(t *testing.T) {
	setTestRetryTimings(t, 1*time.Second, 30*time.Second)

	mock := &mockROS{
		connectErr: errors.New("connection refused"),
	}
	stream := &mockStream{}
	mgr := newTestManagerWithStream(mock, stream, baseConfig())

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	waitForManagerCondition(t, "first failed connect attempt", func() bool {
		mock.mu.Lock()
		defer mock.mu.Unlock()
		return mock.connectCalls > 0
	})
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected error on context cancel during retry")
		}
		if !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("expected context canceled error, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return promptly after context cancel")
	}
}

// TestStart_IdentityError verifies that Start continues (with a warning)
// when GetIdentity fails — it's not fatal.
func TestStart_IdentityError(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	mock := &mockROS{
		identityErr: errors.New("identity error"),
		maxSessions: 20,
		addRuleID:   "*1",
	}
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			<-ctx.Done()
			return nil
		},
	}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	ctx, cancel := context.WithCancel(context.Background())
	cfg.CrowdSec.ReconciliationInterval = time.Millisecond
	stream.ActiveDecisionsFunc = func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start should continue despite identity error, got: %v", err)
	}
}

// TestStart_CreateFirewallRulesError verifies that Start returns an error
// when firewall rule creation fails.
func TestStart_CreateFirewallRulesError(t *testing.T) {
	mock := &mockROS{
		maxSessions: 20,
		addRuleErr:  errors.New("firewall error"),
	}
	stream := &mockStream{}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	err := mgr.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "creating firewall rules") {
		t.Fatalf("expected firewall creation error, got: %v", err)
	}

	// Stream should NOT have been initialized
	if stream.initCalled != 0 {
		t.Error("stream.Init should not be called when firewall rules fail")
	}
}

// TestStart_StreamInitError verifies that Start returns an error when
// CrowdSec stream initialization fails.
func TestStart_StreamInitError(t *testing.T) {
	mock := &mockROS{
		maxSessions: 20,
		addRuleID:   "*1",
	}
	stream := &mockStream{
		initErr: errors.New("LAPI unreachable"),
	}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	err := mgr.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "initializing CrowdSec stream") {
		t.Fatalf("expected stream init error, got: %v", err)
	}
}

// TestStart_StreamRunError verifies that an error from stream.Run is
// propagated through the errCh and returned by Start.
func TestStart_StreamRunError(t *testing.T) {
	mock := &mockROS{
		maxSessions: 20,
		addRuleID:   "*1",
	}
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			return errors.New("stream channel closed")
		},
	}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := mgr.Start(ctx)
	if err == nil || !strings.Contains(err.Error(), "CrowdSec stream error") {
		t.Fatalf("expected stream run error, got: %v", err)
	}
}

// TestStart_ContextCancelDuringCollect verifies that canceling the context
// during the initial decision collection phase causes Start to return nil.
func TestStart_ContextCancelDuringCollect(t *testing.T) {
	decisionSent := make(chan struct{})
	mock := &mockROS{
		maxSessions: 20,
		addRuleID:   "*1",
	}
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			select {
			case <-ctx.Done():
				return nil
			case banCh <- &crowdsec.Decision{Proto: "ip", Value: "1.2.3.4", Origin: "test", Type: "ban"}:
				close(decisionSent)
			}
			<-ctx.Done()
			return nil
		},
	}

	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()

	select {
	case <-decisionSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial decision")
	}
	cancel()

	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("expected nil on context cancel, got: %v", err)
	}
}

// ===========================================================================
// Start — live decision processing
// ===========================================================================

// TestProcessLiveDecisionsProcessesLiveBan verifies that the live loop routes
// ban decisions to handleBan without waiting for startup collection timers.
func TestProcessLiveDecisionsProcessesLiveBan(t *testing.T) {
	mock := &mockROS{
		addAddressID: "*100",
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	banCh := make(chan *crowdsec.Decision, 1)
	deleteCh := make(chan *crowdsec.Decision)
	errCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	resultCh := make(chan error, 1)
	go func() { resultCh <- mgr.processLiveDecisions(ctx, banCh, deleteCh, errCh, nil, nil, nil) }()

	banCh <- &crowdsec.Decision{
		Proto:    "ip",
		Value:    "192.168.1.100",
		Origin:   "test",
		Type:     "ban",
		Duration: time.Hour,
	}

	waitForManagerCondition(t, "live ban processing", func() bool {
		mock.mu.Lock()
		defer mock.mu.Unlock()
		return len(mock.addAddressCalls) > 0
	})
	cancel()
	if err := waitForManagerResult(t, resultCh); err != nil {
		t.Fatalf("expected nil after context cancellation, got %v", err)
	}

	mock.mu.Lock()
	addCount := len(mock.addAddressCalls)
	mock.mu.Unlock()

	// Should have at least one AddAddress call for the live ban
	if addCount < 1 {
		t.Errorf("expected at least 1 AddAddress call for live ban, got %d", addCount)
	}
}

// TestStart_DeleteChDrainFiltersDuringCollect verifies that decisions
// collected in deleteCh during the initial batch are used to filter
// out immediately-expired bans.
func TestStart_DeleteChDrainFiltersDuringCollect(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	mock := &mockROS{
		bulkAddCount: 1,
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	// One channel, as startCrowdSecStream gives: the deletion is marked.
	banCh := make(chan *crowdsec.Decision, 3)
	var deleteCh chan *crowdsec.Decision
	errCh := make(chan error, 1)
	banCh <- &crowdsec.Decision{Proto: "ip", Value: "10.0.0.99", Origin: "cscli", Type: "ban"}
	banCh <- &crowdsec.Decision{Proto: "ip", Value: "10.0.0.99", Origin: "cscli", Type: "ban", Deleted: true}
	banCh <- &crowdsec.Decision{Proto: "ip", Value: "10.0.0.100", Origin: "cscli", Type: "ban"}

	initialBans, initialDeletes, err := mgr.collectInitialDecisions(context.Background(), banCh, deleteCh, errCh, (&mockStream{}).Synced())
	if err != nil {
		t.Fatalf("collectInitialDecisions: %v", err)
	}
	mgr.reconcileAddresses(context.Background(), mgr.filterInitialBans(initialBans, initialDeletes))

	// The bulk add should have been called with only the surviving ban (10.0.0.100)
	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.bulkAddCalls) == 0 {
		t.Fatal("expected at least one BulkAddAddresses call")
	}

	// The filtered ban (10.0.0.99) should not be in the bulk add entries
	for _, call := range mock.bulkAddCalls {
		for _, entry := range call.Entries {
			if entry.Address == "10.0.0.99" {
				t.Error("10.0.0.99 should have been filtered out by deleteCh drain")
			}
		}
	}
}

// ===========================================================================
// Shutdown tests
// ===========================================================================

// TestShutdown verifies that Shutdown removes firewall rules, closes pool (nil),
// and closes the RouterOS connection.
func TestShutdown(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManagerWithStream(mock, &mockStream{}, baseConfig())

	// Simulate some rules created during Start
	mgr.ruleIDs["crowdsec-bouncer:filter-forward-input-v4"] = "*1"
	mgr.ruleIDs["crowdsec-bouncer:filter-forward-input-v6"] = "*2"

	mgr.Shutdown()

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.removeRuleCalls) != 2 {
		t.Errorf("expected 2 RemoveFirewallRule calls, got %d", len(mock.removeRuleCalls))
	}
	if mock.closeCalls != 1 {
		t.Errorf("expected Close called 1 time, got %d", mock.closeCalls)
	}
}

// TestShutdown_RemoveRuleError verifies that Shutdown continues cleanup
// even when individual rule removals fail (best-effort).
func TestShutdown_RemoveRuleError(t *testing.T) {
	mock := &mockROS{
		removeRuleErr: errors.New("rule not found"),
	}
	mgr := newTestManagerWithStream(mock, &mockStream{}, baseConfig())
	mgr.ruleIDs["crowdsec-bouncer:filter-forward-input-v4"] = "*1"

	// Should not panic despite error
	mgr.Shutdown()

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if mock.closeCalls != 1 {
		t.Errorf("expected Close called even after rule removal error, got %d", mock.closeCalls)
	}
}

// ===========================================================================
// handleBan — additional uncovered branches
// ===========================================================================

// TestHandleBan_DuplicateInCache verifies that when an address is already in
// the local cache (duplicate decision), RouterOS is not touched again.
func TestHandleBan_DuplicateInCache(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	// Pre-populate cache to simulate a duplicate
	mgr.cacheMu.Lock()
	mgr.addressCache["1.2.3.4"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleBan(&crowdsec.Decision{
		Proto:    "ip",
		Value:    "1.2.3.4",
		Duration: 2 * time.Hour,
		Origin:   "test",
		Type:     "ban",
	})

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// AddAddress should not be called for cached duplicate decisions.
	if len(mock.addAddressCalls) != 0 {
		t.Errorf("expected 0 AddAddress calls, got %d", len(mock.addAddressCalls))
	}

	// Address should remain in cache
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["1.2.3.4"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("address should remain in cache after duplicate ban")
	}
}

// TestHandleBan_AddAddressError verifies that when AddAddress fails with a
// real error, it's treated as a failure and the address is not cached.
func TestHandleBan_AddAddressError(t *testing.T) {
	mock := &mockROS{
		addAddressErr: errors.New("connection reset"),
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.handleBan(&crowdsec.Decision{
		Proto:  "ip",
		Value:  "1.2.3.4",
		Origin: "test",
		Type:   "ban",
	})

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// Address should NOT be in cache
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["1.2.3.4"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("address should not be in cache when AddAddress fails")
	}

	// No FindAddress should be called — manager no longer handles duplicates
	if len(mock.findAddressCalls) != 0 {
		t.Error("should not call FindAddress — duplicate handling is in AddAddress")
	}
}

// TestHandleBan_NewAddress verifies that a genuinely new address is added
// to the cache and ban metrics are recorded.
func TestHandleBan_NewAddress(t *testing.T) {
	mock := &mockROS{
		addAddressID: "*2",
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.handleBan(&crowdsec.Decision{
		Proto:    "ip",
		Value:    "5.6.7.8",
		Duration: 1 * time.Hour,
		Origin:   "test",
		Type:     "ban",
	})

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.addAddressCalls) != 1 {
		t.Errorf("expected 1 AddAddress call, got %d", len(mock.addAddressCalls))
	}

	// Address should be in cache
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["5.6.7.8"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("address should be in cache after successful ban")
	}
}

// ===========================================================================
// createFirewallRules — additional uncovered branches
// ===========================================================================

// TestCreateFirewallRules_IPv6Only verifies that when only IPv6 is enabled,
// only IPv6 rules are created (no IPv4 rules).
func TestCreateFirewallRules_IPv6Only(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv4.Enabled = false
	cfg.Firewall.IPv6.Enabled = true
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// All rule calls should be IPv6
	for _, call := range mock.addRuleCalls {
		if call.Proto != "ipv6" {
			t.Errorf("expected only ipv6 rules, got proto=%s", call.Proto)
		}
	}

	// Should have exactly 2 calls: 1 input rule + 1 counting rule for forward chain
	if len(mock.addRuleCalls) != 2 {
		t.Errorf("expected 2 firewall rule calls (IPv6 input + counting), got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_WithInputInterface verifies that block_input
// interface and interface_list are set on input rules.
func TestCreateFirewallRules_WithInputInterface(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.Firewall.BlockInput = config.BlockInputConfig{
		Interface:     "ether1",
		InterfaceList: "WAN",
	}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.addRuleCalls) != 2 {
		t.Fatalf("expected 2 rule calls (input + counting), got %d", len(mock.addRuleCalls))
	}

	rule := mock.addRuleCalls[0].Rule
	if rule.InInterface != "ether1" {
		t.Errorf("expected InInterface=ether1, got %s", rule.InInterface)
	}
	if rule.InInterfaceList != "WAN" {
		t.Errorf("expected InInterfaceList=WAN, got %s", rule.InInterfaceList)
	}
}

// TestCreateFirewallRules_WithOutputInterface verifies that block_output
// interface and interface_list are set on output rules.
func TestCreateFirewallRules_WithOutputInterface(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.Firewall.BlockOutput = config.BlockOutputConfig{
		Enabled:       true,
		Interface:     "ether2",
		InterfaceList: "LAN",
	}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// Should have 3 rules: input + counting + output
	if len(mock.addRuleCalls) != 3 {
		t.Fatalf("expected 3 rule calls (input + counting + output), got %d", len(mock.addRuleCalls))
	}

	outRule := mock.addRuleCalls[2].Rule
	if outRule.OutInterface != "ether2" {
		t.Errorf("expected OutInterface=ether2, got %s", outRule.OutInterface)
	}
	if outRule.OutInterfaceList != "LAN" {
		t.Errorf("expected OutInterfaceList=LAN, got %s", outRule.OutInterfaceList)
	}
}

// TestCreateFirewallRules_RawChains verifies that raw firewall rules are
// created when raw mode is enabled.
func TestCreateFirewallRules_RawChains(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = false
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.addRuleCalls) != 2 {
		t.Fatalf("expected 2 raw rule calls (drop + counting), got %d", len(mock.addRuleCalls))
	}
	if mock.addRuleCalls[0].Rule.Chain != "prerouting" {
		t.Errorf("expected chain prerouting, got %s", mock.addRuleCalls[0].Rule.Chain)
	}
}

// TestCreateFirewallRules_PlacementTop verifies that when rule_placement is
// "top", the created block is moved before the first existing rule.
func TestCreateFirewallRules_PlacementTop(t *testing.T) {
	mock := &mockROS{
		addRuleID:               "*1",
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user rule"}},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementTop}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.moveRuleCalls) == 0 {
		t.Fatal("expected top placement to move the created block")
	}
	for i, call := range mock.moveRuleCalls {
		if call.BeforeID != "*U1" {
			t.Errorf("move call %d: expected block moved before *U1, got %s", i, call.BeforeID)
		}
	}
}

// TestCreateFirewallRules_FilterAndRawCombined verifies that both filter
// and raw rules are created when both are enabled.
func TestCreateFirewallRules_FilterAndRawCombined(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// 1 filter input + 1 counting + 1 raw input + 1 counting = 4
	if len(mock.addRuleCalls) != 4 {
		t.Errorf("expected 4 rule calls (filter+raw with counting), got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_TrackProcessedDisabled verifies that passthrough
// counting rules are NOT created when metrics.track_processed is false.
func TestCreateFirewallRules_TrackProcessedDisabled(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	cfg.Metrics.TrackProcessed = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// Only drop rules, no counting: 1 filter input + 1 raw = 2
	if len(mock.addRuleCalls) != 2 {
		t.Errorf("expected 2 rule calls (no counting rules), got %d", len(mock.addRuleCalls))
	}
	for _, call := range mock.addRuleCalls {
		if call.Rule.Action == "passthrough" {
			t.Error("passthrough counting rule should not be created when track_processed is false")
		}
	}
}

// TestCreateFirewallRules_FindRuleError verifies that an error checking
// for existing rules is propagated.
func TestCreateFirewallRules_FindRuleError(t *testing.T) {
	mock := &mockROS{
		findRuleErr: errors.New("API timeout"),
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManager(mock, cfg)

	err := mgr.createFirewallRules()
	if err == nil || !strings.Contains(err.Error(), "checking existing rule") {
		t.Fatalf("expected find rule error, got: %v", err)
	}
}

// TestCreateFirewallRules_ExistingRuleSkipsAdd verifies that when a rule
// already exists (FindFirewallRuleByComment returns non-nil), AddFirewallRule
// is not called and the existing ID is stored.
func TestCreateFirewallRules_ExistingRuleSkipsAdd(t *testing.T) {
	mock := &mockROS{
		findRuleEntry: &ros.RuleEntry{ID: "*99"},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"forward"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.addRuleCalls) != 0 {
		t.Error("should not call AddFirewallRule when rule already exists")
	}

	// Verify the existing IDs were stored (input + counting = 2)
	if len(mgr.ruleIDs) != 2 {
		t.Errorf("expected 2 rule IDs stored, got %d", len(mgr.ruleIDs))
	}
}

// ===========================================================================
// reconcileAddresses — additional uncovered branches
// ===========================================================================

// TestReconcileAddresses_PassesContextToAdds verifies that the reconcile
// context reaches the add, so a shutdown stops a long first load.
func TestReconcileAddresses_PassesContextToAdds(t *testing.T) {
	type key struct{}
	mock := &mockROS{bulkAddCount: 1}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	ctx := context.WithValue(context.Background(), key{}, "reconcile")

	mgr.reconcileAddresses(ctx, []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Origin: "test"}})

	if mock.bulkAddCtx == nil || mock.bulkAddCtx.Value(key{}) != "reconcile" {
		t.Fatalf("expected the reconcile context at the add, got %v", mock.bulkAddCtx)
	}
}

// TestReconcileAddresses_PassesContextToList verifies that the listing at the
// start of a pass gets the reconcile context: on a router holding tens of
// thousands of entries it is the longest command of the pass, and a shutdown
// must be able to end it.
func TestReconcileAddresses_PassesContextToList(t *testing.T) {
	type key struct{}
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	ctx := context.WithValue(context.Background(), key{}, "reconcile")

	mgr.reconcileAddresses(ctx, nil)

	if mock.listAddressesCtx == nil || mock.listAddressesCtx.Value(key{}) != "reconcile" {
		t.Fatalf("expected the reconcile context at the listing, got %v", mock.listAddressesCtx)
	}
}

// TestReconcileAddresses_ShutdownSkipsRemovals verifies that a shutdown during
// a pass stops its removals too, sequential and pooled: thousands of them would
// hold Start past the container runtime's grace period, and Shutdown would
// never remove the firewall rules.
func TestReconcileAddresses_ShutdownSkipsRemovals(t *testing.T) {
	stale := []ros.AddressEntry{
		{ID: "*1", Address: "9.9.9.1", Comment: "crowdsec-bouncer|stale"},
		{ID: "*2", Address: "9.9.9.2", Comment: "crowdsec-bouncer|stale"},
	}
	for _, pooled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		mock := &mockROS{listAddresses: stale}
		mock.listAddressesFunc = func() error {
			cancel()
			return nil
		}
		cfg := baseConfig()
		cfg.Firewall.IPv6.Enabled = false
		mgr := newTestManager(mock, cfg)
		pool := &fakeRouterOSPool{}
		if pooled {
			mgr.pool = pool
		}

		if err := mgr.reconcileProtocolAddresses(ctx, "ip", nil, time.Now()); err != nil {
			t.Fatalf("pooled=%v: unexpected error %v", pooled, err)
		}
		if len(mock.removeAddressCalls) != 0 || pool.removeCtx != nil {
			t.Fatalf("pooled=%v: removals ran after the shutdown", pooled)
		}
	}

	// A shutdown in the middle of sequential removals stops the rest.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mock := &mockROS{listAddresses: stale, removeAddressFunc: cancel}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	if err := mgr.reconcileProtocolAddresses(ctx, "ip", nil, time.Now()); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected the removals to stop after the shutdown, got %d", len(mock.removeAddressCalls))
	}
}

// TestAddMissingAddresses_ShutdownIsNoWarning verifies that adds a shutdown
// stopped are not logged as failures but as one line with the counts.
func TestAddMissingAddresses_ShutdownIsNoWarning(t *testing.T) {
	var logs bytes.Buffer
	mock := &mockROS{bulkAddCount: 1, bulkAddFailN: 1, bulkAddErr: context.Canceled}
	mgr := newTestManager(mock, baseConfig())
	mgr.logger = zerolog.New(&logs)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	mgr.addMissingAddresses(ctx, "ip", "list", "ipv4", []ros.BulkEntry{{Address: "1.1.1.1"}, {Address: "2.2.2.2"}}, passAdds{})

	if strings.Contains(logs.String(), "failed to add") || !strings.Contains(logs.String(), "shutdown stopped the adds") {
		t.Fatalf("expected one shutdown line and no add failure, got %s", logs.String())
	}
}

// TestReconcileProtocolAddresses_ShutdownListingIsNoError verifies that a
// listing a shutdown ended is not logged or counted as a failure.
func TestReconcileProtocolAddresses_ShutdownListingIsNoError(t *testing.T) {
	var logs bytes.Buffer
	mock := &mockROS{listAddressesErr: fmt.Errorf("list addresses: %w", context.Canceled)}
	mgr := newTestManager(mock, baseConfig())
	mgr.logger = zerolog.New(&logs)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := mgr.reconcileProtocolAddresses(ctx, "ip", nil, time.Now()); err == nil {
		t.Fatal("expected the listing error back")
	}
	if strings.Contains(logs.String(), "error listing") || !strings.Contains(logs.String(), "shutdown stopped the address-list read") {
		t.Fatalf("expected one shutdown line and no listing error, got %s", logs.String())
	}
}

// TestRemoveAddressesParallel_ShutdownIsNoError verifies that removals a
// shutdown stopped are not logged as failures, one per entry left.
func TestRemoveAddressesParallel_ShutdownIsNoError(t *testing.T) {
	var logs bytes.Buffer
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.logger = zerolog.New(&logs)
	mgr.pool = &fakeRouterOSPool{errs: []error{context.Canceled, context.Canceled}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	mgr.removeAddresses(ctx, "ip", []ros.AddressEntry{{ID: "*1"}, {ID: "*2"}})

	if strings.Contains(logs.String(), "error removing address") {
		t.Fatalf("expected no removal errors logged after a shutdown, got %s", logs.String())
	}
}

// TestRemoveAddressesParallel_PassesContext verifies that pooled removals get
// the pass's context, so a shutdown stops them.
func TestRemoveAddressesParallel_PassesContext(t *testing.T) {
	type key struct{}
	mgr := newTestManager(&mockROS{}, baseConfig())
	pool := &fakeRouterOSPool{}
	mgr.pool = pool
	ctx := context.WithValue(context.Background(), key{}, "reconcile")

	mgr.removeAddresses(ctx, "ip", []ros.AddressEntry{{ID: "*1", Address: "9.9.9.1"}})

	if pool.removeCtx == nil || pool.removeCtx.Value(key{}) != "reconcile" {
		t.Fatalf("expected the pass's context at the pool, got %v", pool.removeCtx)
	}
}

// TestHandleBan_TransportErrorStaysUnbannable verifies that a live ban whose
// add failed without the router refusing it, as when the reply was lost after
// the router applied the add, is still unbanned: the unban looks it up.
func TestHandleBan_TransportErrorStaysUnbannable(t *testing.T) {
	mock := &mockROS{addAddressErr: errors.New("command failed after reconnect: i/o timeout")}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})
	mock.findAddressEntry = &ros.AddressEntry{ID: "*9", Address: "10.0.0.1", Comment: "crowdsec-bouncer|test"}
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 1 || len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected the unban to look the address up and remove it, got %d lookups, %d removals",
			len(mock.findAddressCalls), len(mock.removeAddressCalls))
	}
}

// TestUncertain_IPv6 verifies the uncertain set for IPv6: the key is the
// normalized address, so the unban finds it, and only an IPv6 listing settles
// it, not an IPv4 one.
func TestUncertain_IPv6(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("reply timed out")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = true
	mgr := newTestManager(mock, cfg)
	decisions := []*crowdsec.Decision{{Proto: "ipv6", Value: "2001:db8::1", Origin: "test"}}

	mgr.reconcileProtocolAddresses(context.Background(), "ipv6", decisions, time.Now())
	mgr.reconcileProtocolAddresses(context.Background(), "ip", nil, time.Now())
	if _, ok := mgr.uncertain["2001:db8::1/128"]; !ok {
		t.Fatal("expected the IPv6 address still uncertain after the IPv4 listing")
	}
	mock.findAddressEntry = &ros.AddressEntry{ID: "*9", Address: "2001:db8::1/128", Comment: "crowdsec-bouncer|test"}
	mgr.handleUnban(&crowdsec.Decision{Proto: "ipv6", Value: "2001:db8::1"})

	if len(mock.findAddressCalls) != 1 {
		t.Fatalf("expected the unban to look the IPv6 address up, got %d lookups", len(mock.findAddressCalls))
	}
}

// TestUncertain_IPv4MappedSettledByIPListing verifies that an uncertain
// IPv4-mapped IPv6 address, which CrowdSec gives proto ip, is keyed as the
// plain IPv4 address the IPv4 list holds, and settled by that listing.
func TestUncertain_IPv4MappedSettledByIPListing(t *testing.T) {
	mock := &mockROS{addAddressErr: errors.New("i/o timeout")}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "::ffff:10.0.0.1", Duration: time.Hour})
	if _, ok := mgr.uncertain["10.0.0.1"]; !ok {
		t.Fatal("expected the failed ban uncertain before the listing")
	}
	if err := mgr.reconcileProtocolAddresses(context.Background(), "ip", nil, time.Now()); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "::ffff:10.0.0.1"})

	if len(mock.findAddressCalls) != 0 {
		t.Fatalf("expected the IPv4 listing to settle the address, got %d lookups", len(mock.findAddressCalls))
	}
}

// TestUncertain_SettledOnEveryUnbanPath verifies that each unban outcome
// settles an uncertain address, so a repeated unban makes no second lookup.
func TestUncertain_SettledOnEveryUnbanPath(t *testing.T) {
	cases := map[string]func(*mockROS){
		"removed": func(m *mockROS) {
			m.findAddressEntry = &ros.AddressEntry{ID: "*9", Address: "10.0.0.1", Comment: "crowdsec-bouncer|test"}
		},
		"not found": func(m *mockROS) { m.findAddressErr = ros.ErrNotFound },
		"nil entry": func(*mockROS) {},
		"foreign": func(m *mockROS) {
			m.findAddressEntry = &ros.AddressEntry{ID: "*9", Address: "10.0.0.1", Comment: "manual"}
		},
	}
	for name, setup := range cases {
		mock := &mockROS{}
		setup(mock)
		mgr := newTestManager(mock, baseConfig())
		mgr.markUncertain("ip", []ros.BulkEntry{{Address: "10.0.0.1"}})

		mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})
		mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

		if len(mock.findAddressCalls) != 1 {
			t.Errorf("%s: expected one lookup, got %d", name, len(mock.findAddressCalls))
		}
	}
}

// TestReconcileAddresses_FailedAddStaysUnbannable verifies that an entry whose
// add failed, and so may or may not be on the router, is not cached but still
// unbanned: the unban looks it up instead of skipping it. Without this an add
// that reached the router despite the error would stay until its timeout, or
// forever without one, when no later pass runs.
func TestReconcileAddresses_FailedAddStaysUnbannable(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("reply timed out")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Origin: "test"}})

	mock.findAddressEntry = &ros.AddressEntry{ID: "*9", Address: "10.0.0.1", Comment: "crowdsec-bouncer|test"}
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 1 || len(mock.removeAddressCalls) != 1 || mock.removeAddressCalls[0].ID != "*9" {
		t.Fatalf("expected a lookup and the removal of *9, got finds %v, removals %+v", mock.findAddressCalls, mock.removeAddressCalls)
	}
}

// TestReconcileAddresses_ListingSettlesUncertainEntries verifies that the next
// pass's listing settles an uncertain entry: absent from the router, its unban
// is skipped again without a lookup.
func TestReconcileAddresses_ListingSettlesUncertainEntries(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("reply timed out")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Origin: "test"}})
	if _, ok := mgr.uncertain["10.0.0.1"]; !ok {
		t.Fatal("expected the failed add uncertain before the next listing")
	}
	mgr.reconcileAddresses(context.Background(), nil)
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 0 {
		t.Fatalf("expected no lookup after the listing settled it, got %v", mock.findAddressCalls)
	}
}

// TestHandleBan_RefusedKeepsUncertainty verifies that a live ban the router
// refuses leaves an uncertain address uncertain: the refusal is about this
// add, and an earlier add that failed in transit may still be on the router,
// so the unban still looks the address up.
func TestHandleBan_RefusedKeepsUncertainty(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("reply timed out")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Origin: "test"}})
	mock.addAddressErr = fmt.Errorf("add address 10.0.0.1: %w", ros.ErrAddRefused)
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 1 {
		t.Fatalf("expected the unban to look the address up, got %v", mock.findAddressCalls)
	}
}

// TestHandleBan_SettlesUncertainEntry verifies that a successful live ban of
// an uncertain address caches it with its id and settles it.
func TestHandleBan_SettlesUncertainEntry(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("reply timed out"), addAddressID: "*5"}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Origin: "test"}})
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})
	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 0 || len(mock.removeAddressCalls) != 1 || mock.removeAddressCalls[0].ID != "*5" {
		t.Fatalf("expected the unban by the cached id *5, got finds %v, removals %+v", mock.findAddressCalls, mock.removeAddressCalls)
	}
}

// TestReconcileAddresses_BulkAddPartialError verifies that when BulkAdd
// returns an error along with a partial count, the partial additions are
// still reflected in the cache and metrics.
func TestReconcileAddresses_BulkAddPartialError(t *testing.T) {
	mock := &mockROS{
		bulkAddCount: 5, // 5 of 10 succeeded
		bulkAddFailN: 5,
		bulkAddErr:   errors.New("partial failure: 5 of 10"),
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := make([]*crowdsec.Decision, 10)
	for i := range decisions {
		decisions[i] = &crowdsec.Decision{
			Proto:  "ip",
			Value:  fmt.Sprintf("10.0.0.%d", i+1),
			Origin: "test",
			Type:   "ban",
		}
	}

	// This should not panic despite the error
	mgr.reconcileAddresses(context.Background(), decisions)

	// The five confirmed entries are cached, so a live unban finds them even
	// without a later pass (crowdsec.reconciliation_interval 0); the five
	// failed ones are not, so a live ban for them is applied.
	failed := mock.bulkAddCalls[0].Entries[:5]
	mgr.cacheMu.RLock()
	cacheSize := len(mgr.addressCache)
	_, hasFailed := mgr.addressCache[failed[0].Address]
	mgr.cacheMu.RUnlock()

	if cacheSize != 5 || hasFailed {
		t.Errorf("expected the 5 confirmed entries cached and no failed one, got %d cached, failed cached %v", cacheSize, hasFailed)
	}
}

// TestReconcileAddresses_APICachesOnlyConfirmed verifies that with
// bulk_add_method api an entry whose add failed stays out of the address
// cache, while the confirmed ones are cached.
func TestReconcileAddresses_APICachesOnlyConfirmed(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.MikroTik.BulkAddMethod = config.BulkAddAPI
	mgr := newTestManager(mock, cfg)
	pool := &fakeRouterOSPool{addErrs: []error{errors.New("add timeout")}}
	mgr.pool = pool

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Origin: "test", Type: "ban"},
		{Proto: "ip", Value: "10.0.0.2", Origin: "test", Type: "ban"},
	})

	if len(pool.addEntries) != 2 {
		t.Fatalf("expected the pool to add both entries, got %+v", pool.addEntries)
	}
	failedAddr := pool.addEntries[0].Address
	mgr.cacheMu.RLock()
	_, hasFailed := mgr.addressCache[failedAddr]
	cacheSize := len(mgr.addressCache)
	mgr.cacheMu.RUnlock()
	if hasFailed || cacheSize != 1 {
		t.Fatalf("expected only the confirmed entry cached, failed %s cached=%v, cache size %d", failedAddr, hasFailed, cacheSize)
	}
}

// TestReconcileAddresses_SequentialRemoveFallback verifies that when pool
// is nil, the sequential remove fallback path is used.
func TestReconcileAddresses_SequentialRemoveFallback(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|old"},
			{ID: "*2", Address: "10.0.0.2", Comment: "crowdsec-bouncer|old"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil // Force sequential fallback

	// No decisions = all existing addresses should be removed
	mgr.reconcileAddresses(context.Background(), nil)

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.removeAddressCalls) != 2 {
		t.Errorf("expected 2 sequential RemoveAddress calls, got %d", len(mock.removeAddressCalls))
	}
}

type fakeRouterOSPool struct {
	proto     string
	entries   []ros.AddressEntry
	errs      []error
	closed    bool
	removeCtx context.Context

	addList    string
	addEntries []ros.BulkEntry
	addErrs    []error
}

func (p *fakeRouterOSPool) AddAddresses(_ context.Context, proto, list string, entries []ros.BulkEntry) (added int, failed []ros.BulkEntry, errs []error) {
	p.proto = proto
	p.addList = list
	p.addEntries = append([]ros.BulkEntry(nil), entries...)
	// the first len(addErrs) entries fail
	return len(entries) - len(p.addErrs), entries[:len(p.addErrs)], p.addErrs
}

func (p *fakeRouterOSPool) Connect() error { return nil }

func (p *fakeRouterOSPool) Close() { p.closed = true }

func (p *fakeRouterOSPool) RemoveAddresses(ctx context.Context, proto string, entries []ros.AddressEntry) []error {
	p.removeCtx = ctx
	p.proto = proto
	p.entries = append([]ros.AddressEntry(nil), entries...)
	return p.errs
}

// TestRemoveAddressesParallelMixedErrors verifies pooled removal counts ErrNotFound as success.
func TestRemoveAddressesParallelMixedErrors(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	pool := &fakeRouterOSPool{errs: []error{
		fmt.Errorf("already gone: %w", ros.ErrNotFound),
		errors.New("remove timeout"),
	}}
	mgr.pool = pool
	entries := []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1"},
		{ID: "*2", Address: "10.0.0.2"},
		{ID: "*3", Address: "10.0.0.3"},
	}

	removed := mgr.removeAddresses(context.Background(), "ip", entries)

	if removed != 2 {
		t.Fatalf("expected 2 removals counted, got %d", removed)
	}
	if pool.proto != "ip" || len(pool.entries) != len(entries) {
		t.Fatalf("pool called with proto=%q entries=%v", pool.proto, pool.entries)
	}
}

// TestReconcileAddresses_SequentialRemoveNoSuchItem verifies that ErrNotFound
// errors during sequential remove are treated as success (expired items).
func TestReconcileAddresses_SequentialRemoveNoSuchItem(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|old"},
		},
	}
	// Override RemoveAddress to return ErrNotFound.
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil

	mock.removeAddressErr = fmt.Errorf("router remove failed: %w", ros.ErrNotFound)

	mgr.reconcileAddresses(context.Background(), nil)

	// Should complete without error (ErrNotFound is treated as success).
	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.removeAddressCalls) != 1 {
		t.Errorf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_SequentialRemoveRealError verifies that real errors
// (not "no such item") during sequential remove are logged.
func TestReconcileAddresses_SequentialRemoveRealError(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|old"},
		},
		removeAddressErr: errors.New("connection timeout"),
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil

	// Should not panic — errors are logged, not returned
	mgr.reconcileAddresses(context.Background(), nil)

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.removeAddressCalls) != 1 {
		t.Errorf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_ListAddressesError verifies that when ListAddresses
// fails, reconciliation skips that protocol and continues.
func TestReconcileAddresses_ListAddressesError(t *testing.T) {
	mock := &mockROS{
		listAddressesErr: errors.New("connection lost"),
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	// Should not panic — error is logged, then continue
	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "1.2.3.4", Origin: "test"},
	})

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// No bulk add should have been attempted
	if len(mock.bulkAddCalls) != 0 {
		t.Error("should not attempt bulk add when ListAddresses fails")
	}
}

// TestReconcileAddresses_RouterOSFormsDoNotChurn verifies that decisions in a
// form RouterOS rewrites match the entries it lists: a range with host bits, an
// IPv4 /32 and an IPv4-mapped address. Before, each never matched its entry,
// so every pass added it again (a duplicate, skipped) and then removed the
// entry RouterOS held, which left the range unblocked until the next pass.
func TestReconcileAddresses_RouterOSFormsDoNotChurn(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "198.51.100.0/24", Comment: "crowdsec-bouncer|range"},
			{ID: "*2", Address: "198.51.100.1", Comment: "crowdsec-bouncer|host"},
			{ID: "*3", Address: "203.0.113.9", Comment: "crowdsec-bouncer|mapped"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "198.51.100.7/24", Origin: "cscli", Duration: time.Hour},
		{Proto: "ip", Value: "198.51.100.1/32", Origin: "cscli", Duration: time.Hour},
		{Proto: "ip", Value: "::ffff:203.0.113.9", Origin: "crowdsec", Duration: time.Hour},
	})

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.bulkAddCalls) != 0 || len(mock.addEachCalls) != 0 || len(mock.removeAddressCalls) != 0 {
		t.Fatalf("expected no adds or removals, got %d bulk adds, %d per-entry adds, %d removals",
			len(mock.bulkAddCalls), len(mock.addEachCalls), len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_EmptyDecisions verifies that reconciliation with
// zero decisions removes all existing addresses.
func TestReconcileAddresses_EmptyDecisions(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|old"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil

	mgr.reconcileAddresses(context.Background(), nil)

	mock.mu.Lock()
	defer mock.mu.Unlock()

	if len(mock.removeAddressCalls) != 1 {
		t.Errorf("expected 1 remove for orphan address, got %d", len(mock.removeAddressCalls))
	}
}

// ===========================================================================
// removeFirewallRules — additional coverage
// ===========================================================================

// TestRemoveFirewallRules_InvalidComment verifies that rules with unparseable
// comments are skipped during cleanup without errors.
func TestRemoveFirewallRules_InvalidComment(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.ruleIDs["invalid-comment-format"] = "*1"

	mgr.removeFirewallRules()

	mock.mu.Lock()
	defer mock.mu.Unlock()

	// No RemoveFirewallRule calls — comment couldn't be parsed
	if len(mock.removeRuleCalls) != 0 {
		t.Errorf("expected 0 RemoveFirewallRule calls for invalid comment, got %d", len(mock.removeRuleCalls))
	}

	// ruleIDs should be reset to empty (always cleared after removeFirewallRules)
	if len(mgr.ruleIDs) != 0 {
		t.Error("ruleIDs should be cleared after removeFirewallRules")
	}
}

// ===========================================================================
// cleanupStaleRules tests
// ===========================================================================

// TestCleanupStaleRules_NoRulesFound verifies that when no rules with the
// bouncer signature exist, cleanupStaleRules completes without errors.
func TestCleanupStaleRules_NoRulesFound(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	mgr.cleanupStaleRules()

	// No remove calls should be made.
	if len(mock.removeRuleCalls) != 0 {
		t.Errorf("expected 0 RemoveFirewallRule calls, got %d", len(mock.removeRuleCalls))
	}
}

// TestCleanupStaleRules_RulesFoundAndRemoved verifies that stale rules with
// the ruleSignature are found and removed.
func TestCleanupStaleRules_RulesFoundAndRemoved(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*1", Comment: "cs-bouncer:filter-input-v4 @cs-routeros-bouncer"},
			{ID: "*2", Comment: "cs-bouncer:raw-prerouting-v4 @cs-routeros-bouncer"},
			{ID: "*3", Comment: "user-rule-no-signature"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	mgr.cleanupStaleRules()

	// Should have called RemoveFirewallRule for *1 and *2 across filter+raw
	// for both ip and ipv6.  The mock filters by signature, so only items with
	// "@cs-routeros-bouncer" are returned by ListFirewallRulesBySignature.
	// With 2 protos × 2 modes = 4 calls to List, each returning *1 and *2,
	// that's 8 Remove calls total.
	expectedRemoves := 8
	if len(mock.removeRuleCalls) != expectedRemoves {
		t.Errorf("expected %d RemoveFirewallRule calls, got %d", expectedRemoves, len(mock.removeRuleCalls))
	}
}

// TestCleanupStaleRules_ListError verifies that an error listing rules for
// one mode doesn't prevent cleanup of other modes.
func TestCleanupStaleRules_ListError(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesErr: errors.New("api timeout"),
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	// Should not panic; errors are logged and skipped.
	mgr.cleanupStaleRules()

	// No removes attempted since listing failed.
	if len(mock.removeRuleCalls) != 0 {
		t.Errorf("expected 0 RemoveFirewallRule calls on list error, got %d", len(mock.removeRuleCalls))
	}
}

// TestCleanupStaleRules_RemoveError verifies that an error removing one rule
// doesn't prevent removal of other rules.
func TestCleanupStaleRules_RemoveError(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*A", Comment: "old-prefix:filter-input-v4 @cs-routeros-bouncer"},
			{ID: "*B", Comment: "old-prefix:filter-input-v6 @cs-routeros-bouncer"},
		},
		removeRuleErrFunc: func(proto, mode, id string) error {
			if id == "*A" {
				return errors.New("rule locked")
			}
			return nil
		},
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	mgr.cleanupStaleRules()

	// Both rules should be attempted for removal even though *A fails.
	// With 2 protos × 2 modes = 4 list calls, each returning 2 rules = 8 remove calls.
	if len(mock.removeRuleCalls) < 4 {
		t.Errorf("expected at least 4 RemoveFirewallRule attempts, got %d", len(mock.removeRuleCalls))
	}
}

// TestCleanupStaleRules_IPv4Only verifies cleanup only targets IPv4 when
// IPv6 is disabled.
func TestCleanupStaleRules_IPv4Only(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*1", Comment: "prefix:filter-input-v4 @cs-routeros-bouncer"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	mgr.cleanupStaleRules()

	// Only 1 proto × 2 modes = 2 list calls, each returning 1 rule = 2 removes.
	if len(mock.removeRuleCalls) != 2 {
		t.Errorf("expected 2 RemoveFirewallRule calls for IPv4-only, got %d", len(mock.removeRuleCalls))
	}
	for _, c := range mock.removeRuleCalls {
		if c.Proto != "ip" {
			t.Errorf("expected proto 'ip', got %q", c.Proto)
		}
	}
}

// ===========================================================================
// Shutdown additional coverage
// ===========================================================================

// TestShutdown_NilPool verifies Shutdown works when pool was never created
// (e.g. pool Connect failed during Start).
func TestShutdown_NilPool(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)
	mgr.pool = nil

	// Should not panic.
	mgr.Shutdown()

	if len(mock.removeRuleCalls) != 0 {
		t.Errorf("expected 0 remove calls with no ruleIDs, got %d", len(mock.removeRuleCalls))
	}
}

// ===========================================================================
// createFirewallRules additional coverage
// ===========================================================================

// TestCreateFirewallRules_RejectWithAction verifies that reject-with is only
// set when deny_action is "reject".
func TestCreateFirewallRules_RejectWithAction(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-port-unreachable"
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify at least one rule was created with RejectWith set.
	found := false
	for _, c := range mock.addRuleCalls {
		if c.Rule.RejectWith == "icmp-port-unreachable" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected at least one rule with RejectWith='icmp-port-unreachable'")
	}
}

// TestCreateFirewallRules_DropActionNoRejectWith verifies reject-with is not
// set when deny_action is "drop".
func TestCreateFirewallRules_DropActionNoRejectWith(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.DenyAction = "drop"
	cfg.Firewall.RejectWith = "icmp-port-unreachable" // Should be ignored for "drop"
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.RejectWith != "" {
			t.Errorf("expected no RejectWith for drop action, got %q", c.Rule.RejectWith)
		}
	}
}

// TestCreateFirewallRules_WhitelistWithConnectionState verifies the whitelist
// accept rule inherits connection_state filter.
func TestCreateFirewallRules_WhitelistWithConnectionState(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Filter.ConnectionState = "new,established"
	cfg.Firewall.BlockInput.Whitelist = "trusted-hosts"
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// First rule should be the whitelist accept rule with connection_state.
	if len(mock.addRuleCalls) < 1 {
		t.Fatal("expected at least 1 AddFirewallRule call")
	}
	wl := mock.addRuleCalls[0]
	if wl.Rule.Action != "accept" {
		t.Errorf("expected whitelist action 'accept', got %q", wl.Rule.Action)
	}
	if wl.Rule.ConnectionState != "new,established" {
		t.Errorf("expected ConnectionState 'new,established', got %q", wl.Rule.ConnectionState)
	}
	if wl.Rule.SrcAddressList != "trusted-hosts" {
		t.Errorf("expected SrcAddressList 'trusted-hosts', got %q", wl.Rule.SrcAddressList)
	}
}

// TestCreateFirewallRules_OutputPassthroughV4ListPrecedence verifies that
// passthrough_v4_list takes precedence over passthrough_v4.
func TestCreateFirewallRules_OutputPassthroughV4ListPrecedence(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV4List = "my-servers"
	cfg.Firewall.BlockOutput.PassthroughV4 = "1.2.3.4" // Should be ignored when list is set.
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Find the output rule.
	var outRule *addRuleCall
	for i, c := range mock.addRuleCalls {
		if c.Rule.Chain == "output" {
			outRule = &mock.addRuleCalls[i]
			break
		}
	}
	if outRule == nil {
		t.Fatal("expected an output rule")
	}
	if outRule.Rule.SrcAddressList != "!my-servers" {
		t.Errorf("expected SrcAddressList '!my-servers', got %q", outRule.Rule.SrcAddressList)
	}
	// SrcAddress should be empty since list takes precedence.
	if outRule.Rule.SrcAddress != "" {
		t.Errorf("expected empty SrcAddress when list is set, got %q", outRule.Rule.SrcAddress)
	}
}

// TestCreateFirewallRules_OutputPassthroughV6Address verifies IPv6
// output passthrough uses the correct fields.
func TestCreateFirewallRules_OutputPassthroughV6Address(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV6 = "2001:db8::1"
	cfg.Firewall.IPv4.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var outRule *addRuleCall
	for i, c := range mock.addRuleCalls {
		if c.Rule.Chain == "output" {
			outRule = &mock.addRuleCalls[i]
			break
		}
	}
	if outRule == nil {
		t.Fatal("expected an output rule")
	}
	if outRule.Rule.SrcAddress != "!2001:db8::1" {
		t.Errorf("expected SrcAddress '!2001:db8::1', got %q", outRule.Rule.SrcAddress)
	}
}

// TestCreateFirewallRules_OutputPassthroughV6List verifies IPv6 output uses
// list negation when passthrough_v6_list is set.
func TestCreateFirewallRules_OutputPassthroughV6List(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV6List = "v6-servers"
	cfg.Firewall.BlockOutput.PassthroughV6 = "2001:db8::1" // Ignored when list is set.
	cfg.Firewall.IPv4.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var outRule *addRuleCall
	for i, c := range mock.addRuleCalls {
		if c.Rule.Chain == "output" {
			outRule = &mock.addRuleCalls[i]
			break
		}
	}
	if outRule == nil {
		t.Fatal("expected an output rule")
	}
	if outRule.Rule.SrcAddressList != "!v6-servers" {
		t.Errorf("expected SrcAddressList '!v6-servers', got %q", outRule.Rule.SrcAddressList)
	}
}

// TestCreateFirewallRules_OutputInterfaceOptions verifies output rules use
// interface and interface_list settings.
func TestCreateFirewallRules_OutputInterfaceOptions(t *testing.T) {
	mock := &mockROS{addRuleID: "*1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.Interface = "ether1"
	cfg.Firewall.BlockOutput.InterfaceList = "WAN"
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var outRule *addRuleCall
	for i, c := range mock.addRuleCalls {
		if c.Rule.Chain == "output" {
			outRule = &mock.addRuleCalls[i]
			break
		}
	}
	if outRule == nil {
		t.Fatal("expected an output rule")
	}
	if outRule.Rule.OutInterface != "ether1" {
		t.Errorf("expected OutInterface 'ether1', got %q", outRule.Rule.OutInterface)
	}
	if outRule.Rule.OutInterfaceList != "WAN" {
		t.Errorf("expected OutInterfaceList 'WAN', got %q", outRule.Rule.OutInterfaceList)
	}
}

// ===========================================================================
// reconcileAddresses additional coverage
// ===========================================================================

// TestReconcileAddresses_OriginTracking verifies that per-origin decision
// counts are tracked during reconciliation.
func TestReconcileAddresses_OriginTracking(t *testing.T) {
	mock := &mockROS{
		bulkAddCount: 2,
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "crowdsec", Scenario: "ssh-bf"},
		{Value: "2.2.2.2", Proto: "ip", Duration: time.Hour, Origin: "CAPI", Scenario: "http-scan"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	// Verify that bulk add was called with both entries.
	if len(mock.bulkAddCalls) != 1 {
		t.Fatalf("expected 1 BulkAddAddresses call, got %d", len(mock.bulkAddCalls))
	}
	if len(mock.bulkAddCalls[0].Entries) != 2 {
		t.Errorf("expected 2 entries in bulk add, got %d", len(mock.bulkAddCalls[0].Entries))
	}
}

// TestReconcileAddresses_RetiresVanishedOrigin verifies that an origin whose
// entries a pass removes drops to 0: CAPI's count once stayed on the gauge
// after its decisions were deleted.
func TestReconcileAddresses_RetiresVanishedOrigin(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1, addAddressID: "*2", listAddresses: []ros.AddressEntry{
		{ID: "*2", Address: "2.2.2.2", Timeout: "59m", Comment: "crowdsec-bouncer|capi"},
	}}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.ban(&crowdsec.Decision{Value: "2.2.2.2", Proto: "ip", Duration: time.Hour, Origin: "retire-CAPI"}, true)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "retire-crowdsec", Scenario: "ssh-bf"},
	})

	got := metrics.GetActiveDecisionsByOrigin()
	if got["retire-CAPI"] != 0 || got["retire-crowdsec"] != 1 {
		t.Fatalf("want retire-CAPI gone and retire-crowdsec=1 after the pass, got %v", got)
	}
}

// TestReconcileAddresses_FailedPassKeepsOrigins verifies that a pass that could
// not read a list leaves the origins of the addresses on it as they were.
func TestReconcileAddresses_FailedPassKeepsOrigins(t *testing.T) {
	mock := &mockROS{addAddressID: "*1"}
	mgr := newTestManager(mock, baseConfig())
	mgr.ban(&crowdsec.Decision{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "failed-CAPI"}, true)
	mock.listAddressesErr = errors.New("connection reset")

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "failed-crowdsec"},
	})

	if got := metrics.GetActiveDecisionsByOrigin(); got["failed-CAPI"] != 1 || got["failed-crowdsec"] != 0 {
		t.Fatalf("a failed pass must leave failed-CAPI at 1, got %v", got)
	}
}

// TestReconcileAddresses_ExistingAddressesUnchanged verifies that addresses
// already on the router are not re-added.
func TestReconcileAddresses_ExistingAddressesUnchanged(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "1.1.1.1", List: "crowdsec-banned", Comment: "cs|crowdsec|ssh-bf @cs-routeros-bouncer"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "crowdsec", Scenario: "ssh-bf"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	// No bulk add should occur — address already exists.
	if len(mock.bulkAddCalls) != 0 {
		t.Errorf("expected 0 BulkAddAddresses calls for existing address, got %d", len(mock.bulkAddCalls))
	}
}

// TestReconcileAddresses_RemoveStaleAddress verifies that addresses on the
// router not in the decisions list are removed.
func TestReconcileAddresses_RemoveStaleAddress(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "1.1.1.1", List: "crowdsec-banned", Comment: "crowdsec-bouncer|x|y @cs-routeros-bouncer"},
			{ID: "*2", Address: "2.2.2.2", List: "crowdsec-banned", Comment: "crowdsec-bouncer|x|y @cs-routeros-bouncer"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	// Only 1.1.1.1 should remain.
	decisions := []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "crowdsec", Scenario: "ssh-bf"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	// 2.2.2.2 should be removed.
	if len(mock.removeAddressCalls) != 1 {
		t.Errorf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
	if len(mock.removeAddressCalls) > 0 && mock.removeAddressCalls[0].ID != "*2" {
		t.Errorf("expected removal of *2, got %q", mock.removeAddressCalls[0].ID)
	}
}

// TestReconcileAddresses_ZeroDurationNoTimeout verifies decisions with zero
// duration produce entries with no timeout.
func TestReconcileAddresses_ZeroDurationNoTimeout(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: 0, Origin: "manual", Scenario: "manual"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	if len(mock.bulkAddCalls) != 1 {
		t.Fatalf("expected 1 BulkAddAddresses call, got %d", len(mock.bulkAddCalls))
	}
	if mock.bulkAddCalls[0].Entries[0].Timeout != "" {
		t.Errorf("expected empty timeout for zero duration, got %q", mock.bulkAddCalls[0].Entries[0].Timeout)
	}
}

// ===========================================================================
// handleUnban additional coverage
// ===========================================================================

// TestHandleUnban_ForeignEntryNotRemoved verifies that an unban that has to
// look the address up does not remove an entry with a foreign comment.
func TestHandleUnban_ForeignEntryNotRemoved(t *testing.T) {
	mock := &mockROS{findAddressEntry: &ros.AddressEntry{ID: "*F1", Address: "5.5.5.5", Comment: "blocked by hand"}}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["5.5.5.5"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Value: "5.5.5.5", Proto: "ip"})

	if len(mock.removeAddressCalls) != 0 {
		t.Fatalf("expected the foreign entry to stay, got removals %+v", mock.removeAddressCalls)
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["5.5.5.5"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("expected the address out of the cache")
	}
}

// TestHandleUnban_UsesCachedIDAndSkipsLookup pins the fast path this cache
// exists for: when the cache carries an id, the unban deletes by it and never
// calls FindAddress — the traversal that measured ~1.15 s against 22,000
// entries on the production RB5009.
func TestHandleUnban_UsesCachedIDAndSkipsLookup(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.cacheMu.Lock()
	mgr.addressCache["5.5.5.5"] = "*1A2B"
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Value: "5.5.5.5", Proto: "ip"})

	if len(mock.findAddressCalls) != 0 {
		t.Errorf("cached id must skip the lookup, got %d FindAddress calls", len(mock.findAddressCalls))
	}
	if len(mock.removeAddressCalls) != 1 || mock.removeAddressCalls[0].ID != "*1A2B" {
		t.Fatalf("expected one removal of *1A2B, got %+v", mock.removeAddressCalls)
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["5.5.5.5"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("expected address removed from cache after unban")
	}
}

// TestHandleUnban_StaleCachedIDSettlesQuietly pins the safety argument: an id
// that no longer exists comes back as ErrNotFound, which means the entry is
// already gone — the outcome the unban wanted. It must settle the decision and
// evict the cache, not fall back to a lookup or report an error.
func TestHandleUnban_StaleCachedIDSettlesQuietly(t *testing.T) {
	mock := &mockROS{removeAddressErr: fmt.Errorf("remove: %w", ros.ErrNotFound)}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.cacheMu.Lock()
	mgr.addressCache["5.5.5.5"] = "*DEAD"
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Value: "5.5.5.5", Proto: "ip"})

	if len(mock.findAddressCalls) != 0 {
		t.Errorf("a vanished id is an answer, not a reason to look up: %d calls", len(mock.findAddressCalls))
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["5.5.5.5"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("expected address removed from cache after a vanished id")
	}
}

// TestHandleUnban_TransportErrorFallsBackToLookup pins the other half: an error
// that says nothing about the id (transport, auth) must NOT settle the unban.
// It falls through to the lookup path so the decision still gets enforced.
func TestHandleUnban_TransportErrorFallsBackToLookup(t *testing.T) {
	mock := &mockROS{
		removeAddressErr: errors.New("connection reset"),
		findAddressEntry: &ros.AddressEntry{ID: "*99", Address: "5.5.5.5", Comment: "crowdsec-bouncer|cscli"},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.cacheMu.Lock()
	mgr.addressCache["5.5.5.5"] = "*1A2B"
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Value: "5.5.5.5", Proto: "ip"})

	if len(mock.findAddressCalls) != 1 {
		t.Fatalf("expected the lookup fallback, got %d FindAddress calls", len(mock.findAddressCalls))
	}
	// Two removals: the failed id attempt, then the one the lookup produced.
	if len(mock.removeAddressCalls) != 2 {
		t.Fatalf("expected 2 RemoveAddress calls, got %d", len(mock.removeAddressCalls))
	}
}

// TestHandleUnban_SuccessfulRemove verifies the full happy-path unban:
// found in cache, found on router, successfully removed.
func TestHandleUnban_SuccessfulRemove(t *testing.T) {
	mock := &mockROS{
		findAddressEntry: &ros.AddressEntry{ID: "*99", Address: "5.5.5.5", Comment: "crowdsec-bouncer|cscli"},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	// Pre-populate cache.
	mgr.cacheMu.Lock()
	mgr.addressCache["5.5.5.5"] = ""
	mgr.cacheMu.Unlock()

	d := &crowdsec.Decision{Value: "5.5.5.5", Proto: "ip"}
	mgr.handleUnban(d)

	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
	if mock.removeAddressCalls[0].ID != "*99" {
		t.Errorf("expected removal of *99, got %q", mock.removeAddressCalls[0].ID)
	}

	// Address should be removed from cache.
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["5.5.5.5"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("expected address removed from cache after unban")
	}
}

// TestHandleUnban_IPv6Disabled verifies unban for IPv6 is skipped when disabled.
func TestHandleUnban_IPv6Disabled(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	d := &crowdsec.Decision{Value: "2001:db8::1", Proto: "ipv6"}
	mgr.handleUnban(d)

	if len(mock.findAddressCalls) != 0 {
		t.Error("expected no FindAddress calls for disabled IPv6")
	}
}

// TestHandleUnban_NotFoundErrorClearsCache verifies expired cache entries are forgotten.
func TestHandleUnban_NotFoundErrorClearsCache(t *testing.T) {
	mock := &mockROS{findAddressErr: fmt.Errorf("wrapped: %w", ros.ErrNotFound)}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.10"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Value: "10.0.0.10", Proto: "ip"})

	if len(mock.removeAddressCalls) != 0 {
		t.Fatalf("expected no RemoveAddress calls, got %d", len(mock.removeAddressCalls))
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.10"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Fatal("expected expired address to be removed from cache")
	}
}

// TestCollectLAPIFirewallCounters verifies RouterOS counters populate LAPI deltas.
func TestCollectLAPIFirewallCounters(t *testing.T) {
	resetLAPICounterDeltas()
	t.Cleanup(resetLAPICounterDeltas)
	mock := &mockROS{
		getCountersResult: &ros.FirewallCounters{
			DroppedBytes:       10,
			DroppedPkts:        1,
			DroppedIPv4Bytes:   6,
			DroppedIPv4Pkts:    1,
			DroppedIPv6Bytes:   4,
			ProcessedIPv4Bytes: 100,
			ProcessedIPv4Pkts:  2,
			ProcessedIPv6Bytes: 200,
			ProcessedIPv6Pkts:  3,
		},
	}
	mgr := newTestManager(mock, baseConfig())

	mgr.collectLAPIFirewallCounters()

	if mock.getCountersCalls != 1 {
		t.Fatalf("expected one GetFirewallCounters call, got %d", mock.getCountersCalls)
	}
	droppedBytes, droppedPkts := metrics.GetAndResetDroppedDeltas()
	if droppedBytes != 10 || droppedPkts != 1 {
		t.Fatalf("dropped counters = (%d, %d), want (10, 1)", droppedBytes, droppedPkts)
	}
	droppedIPv4Bytes, droppedIPv4Pkts, droppedIPv6Bytes, droppedIPv6Pkts := metrics.GetAndResetDroppedDeltasByIPType()
	if droppedIPv4Bytes != 6 || droppedIPv4Pkts != 1 || droppedIPv6Bytes != 4 || droppedIPv6Pkts != 0 {
		t.Fatalf("dropped ip counters = (%d, %d, %d, %d), want (6, 1, 4, 0)", droppedIPv4Bytes, droppedIPv4Pkts, droppedIPv6Bytes, droppedIPv6Pkts)
	}
	processedIPv4Bytes, processedIPv4Pkts, processedIPv6Bytes, processedIPv6Pkts := metrics.GetAndResetProcessedDeltas()
	if processedIPv4Bytes != 100 || processedIPv4Pkts != 2 || processedIPv6Bytes != 200 || processedIPv6Pkts != 3 {
		t.Fatalf("processed counters = (%d, %d, %d, %d), want (100, 2, 200, 3)", processedIPv4Bytes, processedIPv4Pkts, processedIPv6Bytes, processedIPv6Pkts)
	}
}

// TestCollectLAPIFirewallCountersError verifies failed counter reads leave deltas unchanged.
func TestCollectLAPIFirewallCountersError(t *testing.T) {
	resetLAPICounterDeltas()
	t.Cleanup(resetLAPICounterDeltas)
	mock := &mockROS{getCountersErr: errors.New("counter read failed")}
	mgr := newTestManager(mock, baseConfig())

	mgr.collectLAPIFirewallCounters()

	if mock.getCountersCalls != 1 {
		t.Fatalf("expected one GetFirewallCounters call, got %d", mock.getCountersCalls)
	}
	droppedBytes, droppedPkts := metrics.GetAndResetDroppedDeltas()
	droppedIPv4Bytes, droppedIPv4Pkts, droppedIPv6Bytes, droppedIPv6Pkts := metrics.GetAndResetDroppedDeltasByIPType()
	processedIPv4Bytes, processedIPv4Pkts, processedIPv6Bytes, processedIPv6Pkts := metrics.GetAndResetProcessedDeltas()
	if droppedBytes != 0 || droppedPkts != 0 || droppedIPv4Bytes != 0 || droppedIPv4Pkts != 0 || droppedIPv6Bytes != 0 || droppedIPv6Pkts != 0 ||
		processedIPv4Bytes != 0 || processedIPv4Pkts != 0 || processedIPv6Bytes != 0 || processedIPv6Pkts != 0 {
		t.Fatalf("expected counters to remain unchanged on error")
	}
}

// TestStartLAPIMetricsEnabledWithCanceledContext verifies startLAPIMetrics
// handles a pre-canceled context without panicking or blocking.
func TestStartLAPIMetricsEnabledWithCanceledContext(t *testing.T) {
	cfg := baseConfig()
	cfg.CrowdSec.LapiMetricsInterval = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mgr := newTestManagerWithStream(&mockROS{}, &mockStream{}, cfg)

	mgr.startLAPIMetrics(ctx)
}

// resetLAPICounterDeltas clears process-global LAPI metric delta state between tests.
func resetLAPICounterDeltas() {
	metrics.SetDroppedCounters(0, 0)
	_, _ = metrics.GetAndResetDroppedDeltas()
	metrics.SetDroppedCountersByIPType(0, 0, 0, 0)
	_, _, _, _ = metrics.GetAndResetDroppedDeltasByIPType()
	metrics.SetProcessedCounters(0, 0, 0, 0)
	_, _, _, _ = metrics.GetAndResetProcessedDeltas()
}

// TestReconciliationChannelEnabled verifies positive intervals create a ticker channel.
func TestReconciliationChannelEnabled(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.cfg.CrowdSec.ReconciliationInterval = time.Millisecond

	reconcileC, stop := mgr.reconciliationChannel()
	defer stop()
	if reconcileC == nil {
		t.Fatal("expected reconciliation ticker channel")
	}
	select {
	case <-reconcileC:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reconciliation tick")
	}
}

// TestReconciliationChannelDisabled verifies zero intervals disable periodic reconciliation.
func TestReconciliationChannelDisabled(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.cfg.CrowdSec.ReconciliationInterval = 0

	reconcileC, stop := mgr.reconciliationChannel()
	defer stop()
	if reconcileC != nil {
		t.Fatal("expected nil reconciliation channel when disabled")
	}
}

// TestProcessLiveDecisionsReturnsStreamError verifies stream errors stop live processing.
func TestProcessLiveDecisionsReturnsStreamError(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	banCh := make(chan *crowdsec.Decision)
	deleteCh := make(chan *crowdsec.Decision)
	errCh := make(chan error, 1)
	errCh <- errors.New("stream failed")

	err := mgr.processLiveDecisions(context.Background(), banCh, deleteCh, errCh, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "CrowdSec stream error") {
		t.Fatalf("expected stream error, got %v", err)
	}
}

// TestProcessLiveDecisionsRunsPeriodicReconciliation verifies ticker events fetch snapshots.
func TestProcessLiveDecisionsRunsPeriodicReconciliation(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{
		ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
			cancel()
			return nil, nil
		},
	}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	banCh := make(chan *crowdsec.Decision)
	deleteCh := make(chan *crowdsec.Decision)
	errCh := make(chan error)
	reconcileC := make(chan time.Time, 1)
	reconcileC <- time.Now()

	if err := mgr.processLiveDecisions(ctx, banCh, deleteCh, errCh, reconcileC, nil, nil); err != nil {
		t.Fatalf("expected nil after context cancellation, got %v", err)
	}
	stream.mu.Lock()
	activeCalled := stream.activeCalled
	stream.mu.Unlock()
	if activeCalled != 1 {
		t.Fatalf("expected one ActiveDecisions call, got %d", activeCalled)
	}
}

// TestRouterRebooted verifies that a boot time (now minus uptime) that moved
// forward by more than the slack is taken for a reboot, also a second reboot
// whose uptime is already past the previous read's, while the first read, a
// failed read and a few seconds of jitter are not.
func TestRouterRebooted(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }

	if mgr.routerRebooted(context.Background()) {
		t.Fatal("the first read is no reboot")
	}
	now = now.Add(time.Hour)
	mock.systemResources = &ros.SystemResources{Uptime: "2h0m2s"}
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("an uptime that grew with the clock, give or take seconds, is no reboot")
	}
	mock.systemResourcesErr = errors.New("timeout")
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("a failed read is no reboot")
	}
	mock.systemResourcesErr = nil
	mock.systemResources = &ros.SystemResources{Uptime: "25s"}
	if !mgr.routerRebooted(context.Background()) {
		t.Fatal("a falling uptime is a reboot")
	}
	// rebooted again 10s later: a minute on, the uptime (50s) is above the
	// last read's (25s), but the boot moved forward by 35s
	now = now.Add(time.Minute)
	mock.systemResources = &ros.SystemResources{Uptime: "50s"}
	if !mgr.routerRebooted(context.Background()) {
		t.Fatal("a second reboot within a check interval is a reboot")
	}
	// boot 20s later than the last read: within the slack
	now = now.Add(10 * time.Minute)
	mock.systemResources = &ros.SystemResources{Uptime: "10m30s"}
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("a boot time 20s on is no reboot")
	}
	// boot 31s later than the last read: past the slack
	now = now.Add(10 * time.Minute)
	mock.systemResources = &ros.SystemResources{Uptime: "19m59s"}
	if !mgr.routerRebooted(context.Background()) {
		t.Fatal("a boot time 31s on is a reboot")
	}
}

// TestRouterRebooted_Unreadable verifies that an uptime that does not parse
// is no reading: it would put the boot time at the read, a reboot every check.
func TestRouterRebooted_Unreadable(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.routerRebooted(context.Background())
	boot := mgr.lastBoot

	now = now.Add(time.Minute)
	mock.systemResources = &ros.SystemResources{Uptime: "00:01:02"}
	if mgr.routerRebooted(context.Background()) || !mgr.lastBoot.Equal(boot) {
		t.Fatalf("an unreadable uptime is no reading, got boot %v", mgr.lastBoot)
	}
}

// TestRouterRebooted_SlowReply verifies that the boot time is taken at the
// middle of the read, so a reply that takes longer than the slack, as after a
// reconnect, is no reboot.
func TestRouterRebooted_SlowReply(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.routerRebooted(context.Background())

	// An hour on, a read takes 80s; the router answers in its middle.
	now = now.Add(time.Hour)
	mock.systemResources = &ros.SystemResources{Uptime: "2h0m40s"}
	mock.systemResourcesFunc = func(int32) { now = now.Add(80 * time.Second) }
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("a slow reply is no reboot")
	}
}

// TestRouterRebooted_QueuedRead verifies that a read that waited for the
// client, behind a long address-list read, is no reading: the router takes its
// uptime at the end of such a call, not in its middle, so its boot time comes
// out early and the next prompt read would look like a reboot.
func TestRouterRebooted_QueuedRead(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.routerRebooted(context.Background())

	// An hour on, the read waits 80s for the client; the router answers at its end.
	now = now.Add(time.Hour)
	mock.systemResources = &ros.SystemResources{Uptime: "2h1m20s"}
	mock.systemResourcesFunc = func(int32) { now = now.Add(80 * time.Second) }
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("a queued read is no reboot")
	}
	// A minute later, a prompt read.
	mock.systemResourcesFunc = nil
	now = now.Add(time.Minute)
	mock.systemResources = &ros.SystemResources{Uptime: "2h2m20s"}
	if mgr.routerRebooted(context.Background()) {
		t.Fatal("a prompt read after a queued one is no reboot")
	}
}

// TestWatchReboots_ReadEndsOnShutdown verifies that the watcher reads the
// uptime with its own context, so a read at shutdown ends at once instead of
// holding Start, and with it the removal of the firewall rules.
func TestWatchReboots_ReadEndsOnShutdown(t *testing.T) {
	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.watchReboots(ctx, make(chan struct{}, 1))
		close(done)
	}()
	for mock.pollCount.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.systemResourcesCtx == nil || mock.systemResourcesCtx.Err() == nil {
		t.Fatalf("expected the read to get the watcher's context, got %v", mock.systemResourcesCtx)
	}
}

// TestStart_RebootDuringInitialReconcile verifies that a reboot while the
// initial reconcile runs is reconciled: it removes what the pass added, and
// the boot time is read before the pass, not after it.
func TestStart_RebootDuringInitialReconcile(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	prev := rebootCheckInterval
	rebootCheckInterval = time.Hour // only the watcher's first read
	t.Cleanup(func() { rebootCheckInterval = prev })

	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mock.listAddressesFunc = func() error {
		mock.systemResources = &ros.SystemResources{Uptime: "1s"} // rebooted during the pass
		return nil
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the reboot during the initial reconcile reconciled")
	}
}

// TestStart_BaselineFallsBackToPassStart verifies that when the uptime read
// before the initial reconcile fails, a boot after the pass's start, past the
// slack, still counts as a reboot.
func TestStart_BaselineFallsBackToPassStart(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	prev := rebootCheckInterval
	rebootCheckInterval = time.Hour // only the watcher's first read
	t.Cleanup(func() { rebootCheckInterval = prev })

	var mu sync.Mutex
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{systemResourcesErr: errors.New("timeout")}
	mock.listAddressesFunc = func() error {
		// the router rebooted a minute into a two-minute pass
		mu.Lock()
		now = now.Add(2 * time.Minute)
		mu.Unlock()
		mock.systemResourcesErr = nil
		mock.systemResources = &ros.SystemResources{Uptime: "1m"}
		return nil
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	mgr.clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the reboot after a failed baseline read reconciled")
	}
}

// TestWatchReboots_Signals verifies that the watcher reports a reboot on its
// channel, and only then.
func TestWatchReboots_Signals(t *testing.T) {
	prev := rebootCheckInterval
	rebootCheckInterval = 5 * time.Millisecond
	t.Cleanup(func() { rebootCheckInterval = prev })

	mock := &mockROS{systemResources: &ros.SystemResources{Uptime: "1h"}}
	mgr := newTestManager(mock, baseConfig())
	rebootC := make(chan struct{}, 1)
	go mgr.watchReboots(t.Context(), rebootC)

	select {
	case <-rebootC:
		t.Fatal("no reboot yet")
	case <-time.After(30 * time.Millisecond):
	}
	mock.mu.Lock()
	mock.systemResources = &ros.SystemResources{Uptime: "1m"}
	mock.mu.Unlock()
	select {
	case <-rebootC:
	case <-time.After(time.Second):
		t.Fatal("expected the reboot reported")
	}
}

// TestProcessLiveDecisions_RebootReconcileRetried verifies that a reboot
// reconciles, and that a reconcile that fails, as when LAPI is not back yet,
// is retried until it succeeds: the router lost its dynamic entries, and the
// cache would make live bans for them no-ops.
func TestProcessLiveDecisions_RebootReconcileRetried(t *testing.T) {
	prev := reconcileRetryInterval
	reconcileRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval = prev })

	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("LAPI not reachable")
		}
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	rebootC := make(chan struct{}, 1)
	rebootC <- struct{}{}

	done := make(chan error, 1)
	go func() {
		done <- mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), nil, rebootC, nil)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil after cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the failed reconcile retried")
	}
	if calls != 2 {
		t.Fatalf("expected 2 reconcile attempts, got %d", calls)
	}
}

// TestProcessLiveDecisions_RetriedUntilSuccess verifies that a reconcile owed
// runs again after each failure until one succeeds, and that a failed
// snapshot, which says nothing about the router, backs off only up to
// snapshotRetryMax: after an outage the router would otherwise stay empty for
// up to reconcileRetryMax once LAPI is back.
func TestProcessLiveDecisions_RetriedUntilSuccess(t *testing.T) {
	prev, prevMax := reconcileRetryInterval, snapshotRetryMax
	reconcileRetryInterval, snapshotRetryMax = 5*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval, snapshotRetryMax = prev, prevMax })

	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mgr *Manager
	var delays []time.Duration
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		delays = append(delays, mgr.retryDelay)
		if len(delays) <= 3 {
			return nil, errors.New("LAPI not reachable")
		}
		cancel()
		return nil, nil
	}}
	mgr = newTestManagerWithStream(&mockROS{}, stream, cfg)
	rebootC := make(chan struct{}, 1)
	rebootC <- struct{}{}

	done := make(chan error, 1)
	go func() {
		done <- mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), nil, rebootC, nil)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the reconcile retried until it succeeded")
	}
	want := []time.Duration{0, reconcileRetryInterval, snapshotRetryMax, snapshotRetryMax}
	if !slices.Equal(delays, want) {
		t.Fatalf("expected 4 attempts backing off to snapshotRetryMax, got %v", delays)
	}
	if mgr.retryDelay != 0 {
		t.Fatalf("expected the success to reset the delay, got %v", mgr.retryDelay)
	}
}

// TestProcessLiveDecisions_RebootRestartsBackOff verifies that the pass a
// reboot triggers starts from the first wait if it fails: the router lost
// every dynamic entry, and an earlier back-off of up to an hour would keep it
// empty that long.
func TestProcessLiveDecisions_RebootRestartsBackOff(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mgr *Manager
	var seen time.Duration
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		seen = mgr.retryDelay
		cancel()
		return nil, nil
	}}
	mgr = newTestManagerWithStream(&mockROS{}, stream, cfg)
	mgr.retryDelay = time.Hour
	rebootC := make(chan struct{}, 1)
	rebootC <- struct{}{}

	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), nil, rebootC, time.After(time.Hour)); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if seen != 0 {
		t.Fatalf("expected the reboot pass to start without back-off, got %v", seen)
	}
}

// TestProcessLiveDecisions_PeriodicSuccessClearsRetry verifies that a periodic
// pass that succeeds settles a retry still pending, so it runs no second pass.
func TestProcessLiveDecisions_PeriodicSuccessClearsRetry(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &mockStream{}
	mgr := newTestManagerWithStream(&mockROS{}, stream, cfg)
	mgr.retryDelay = time.Minute
	reconcileC := make(chan time.Time, 1)
	reconcileC <- time.Now()
	retryC := time.After(20 * time.Millisecond)

	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), reconcileC, nil, retryC); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.activeCalled != 1 || mgr.retryDelay != 0 {
		t.Fatalf("expected one pass and the delay reset, got %d passes, delay %v", stream.activeCalled, mgr.retryDelay)
	}
}

// TestProcessLiveDecisions_FailedBanReconciles verifies that a live ban whose
// add failed without the router refusing it owes a reconcile: the router may
// be unreachable without rebooting, and with crowdsec.reconciliation_interval
// 0 nothing else would add the address when it is back.
func TestProcessLiveDecisions_FailedBanReconciles(t *testing.T) {
	prev := reconcileRetryInterval
	reconcileRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval = prev })

	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(&mockROS{addAddressErr: errors.New("i/o timeout")}, stream, cfg)
	banCh := make(chan *crowdsec.Decision, 1)
	banCh <- &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour}

	done := make(chan error, 1)
	go func() {
		done <- mgr.processLiveDecisions(ctx, banCh, make(chan *crowdsec.Decision), make(chan error), nil, nil, nil)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the failed ban to reconcile")
	}
}

// TestProcessLiveDecisions_FailedBanNotHeldByBackOff verifies that the
// reconcile a failed live ban owes runs after reconcileRetryInterval also while
// a retry backed off far is pending: after a long outage the ban would wait for
// up to reconcileRetryMax once the router is back.
func TestProcessLiveDecisions_FailedBanNotHeldByBackOff(t *testing.T) {
	prev := reconcileRetryInterval
	reconcileRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval = prev })

	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(&mockROS{addAddressErr: errors.New("i/o timeout")}, stream, cfg)
	mgr.retryDelay, mgr.retryAt = time.Hour, time.Now().Add(time.Hour)
	banCh := make(chan *crowdsec.Decision, 1)
	banCh <- &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour}

	done := make(chan error, 1)
	go func() {
		done <- mgr.processLiveDecisions(ctx, banCh, make(chan *crowdsec.Decision), make(chan error), nil, nil, time.After(time.Hour))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("expected the failed ban to reconcile without waiting for the back-off")
	}
}

// TestReconcileActiveDecisions_ReportsReconcileError verifies that a pass whose
// router side failed reports it, so the caller retries.
func TestReconcileActiveDecisions_ReportsReconcileError(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManagerWithStream(&mockROS{listAddressesErr: errors.New("timeout")}, &mockStream{}, cfg)

	if err := mgr.reconcileActiveDecisions(context.Background()); err == nil {
		t.Fatal("expected the listing error reported")
	}
}

// TestReconcileAddresses_StopsBetweenProtocols verifies that a shutdown during
// the IPv4 pass skips the IPv6 one.
func TestReconcileAddresses_StopsBetweenProtocols(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mock := &mockROS{listAddressesFunc: func() error {
		cancel()
		return nil
	}}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = true
	mgr := newTestManager(mock, cfg)

	if err := mgr.reconcileAddresses(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the shutdown reported, got %v", err)
	}
	if mock.listAddressesCalls != 1 {
		t.Fatalf("expected one listing, got %d", mock.listAddressesCalls)
	}
}

// TestReconcileAddresses_ReportsAddError verifies that adds that failed make
// the reconcile report an error, so a retry adds them: the entries are not
// cached, and an active decision sends no live ban again.
func TestReconcileAddresses_ReportsAddError(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: errors.New("timeout")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	decisions := []*crowdsec.Decision{{Proto: "ip", Value: "1.2.3.4", Type: "ban", Duration: time.Hour}}

	mock.listAddresses = []ros.AddressEntry{{ID: "*9", Address: "9.9.9.9", Comment: "crowdsec-bouncer|stale"}}

	if err := mgr.reconcileAddresses(context.Background(), decisions); err == nil {
		t.Fatal("expected the add error reported")
	}
	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected the stale entry still removed, got %d removals", len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_AddErrorStillRetiresOrigins verifies that a pass
// whose adds failed but whose list was read still takes the entries it
// removes off their origin, and does not count an address it could not add:
// the per-origin gauge counts what the router holds.
func TestReconcileAddresses_AddErrorStillRetiresOrigins(t *testing.T) {
	mock := &mockROS{addAddressID: "*2", bulkAddFailN: 1, bulkAddErr: errors.New("timeout"), listAddresses: []ros.AddressEntry{
		{ID: "*2", Address: "2.2.2.2", Timeout: "59m", Comment: "crowdsec-bouncer|capi"},
	}}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.ban(&crowdsec.Decision{Value: "2.2.2.2", Proto: "ip", Duration: time.Hour, Origin: "adderr-CAPI"}, true)

	err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Value: "1.1.1.1", Proto: "ip", Duration: time.Hour, Origin: "adderr-crowdsec"},
	})
	if err == nil {
		t.Fatal("expected the add error reported")
	}
	if got := metrics.GetActiveDecisionsByOrigin(); got["adderr-CAPI"] != 0 || got["adderr-crowdsec"] != 0 {
		t.Fatalf("want neither origin counted after the pass, got %v", got)
	}
}

// TestReconcileAddresses_CanceledAddsNoError verifies that adds stopped by a
// shutdown are no failure that a retry would follow.
func TestReconcileAddresses_CanceledAddsNoError(t *testing.T) {
	mock := &mockROS{bulkAddFailN: 1, bulkAddErr: context.Canceled}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	decisions := []*crowdsec.Decision{{Proto: "ip", Value: "1.2.3.4", Type: "ban", Duration: time.Hour}}
	ctx, cancel := context.WithCancel(context.Background())
	mock.listAddressesFunc = func() error {
		cancel()
		return nil
	}

	if err := mgr.reconcileProtocolAddresses(ctx, "ip", decisions, time.Now()); err != nil {
		t.Fatalf("expected no error after a shutdown, got %v", err)
	}
}

// TestScheduleReconcileRetry_BacksOff verifies that each further failed
// reconcile doubles the wait up to reconcileRetryMax, and that a pass that
// succeeds resets it: an add the router refuses every time would otherwise
// reconcile every minute for good.
func TestScheduleReconcileRetry_BacksOff(t *testing.T) {
	prevInterval, prevMax := reconcileRetryInterval, reconcileRetryMax
	reconcileRetryInterval, reconcileRetryMax = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval, reconcileRetryMax = prevInterval, prevMax })

	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManagerWithStream(&mockROS{}, &mockStream{}, cfg)
	ms := time.Millisecond
	for i, want := range []time.Duration{ms, 2 * ms, 4 * ms, 4 * ms} {
		mgr.scheduleReconcileRetry(errors.New("refused"), reconcileRetryMax)
		if mgr.retryDelay != want {
			t.Fatalf("retry %d: expected %v, got %v", i+1, want, mgr.retryDelay)
		}
	}
	l := &decisionLoop{m: mgr, retryC: make(chan time.Time)}
	l.afterPass(context.Background(), passPeriodic, nil)
	if l.retryC != nil || mgr.retryDelay != 0 {
		t.Fatalf("expected a successful pass to reset the delay, got %v", mgr.retryDelay)
	}
}

// TestStart_InitialReconcileRetried verifies that a failed initial reconcile
// is retried: with crowdsec.reconciliation_interval 0 no periodic pass would
// ever add the active decisions.
func TestStart_InitialReconcileRetried(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	prev := reconcileRetryInterval
	reconcileRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { reconcileRetryInterval = prev })

	mock := &mockROS{listAddressesErr: errors.New("timeout")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	var logs syncBuffer
	mgr.logger = zerolog.New(&logs)

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}
	if stream.activeCalled != 1 {
		t.Fatalf("expected the failed reconcile retried, got %d snapshots", stream.activeCalled)
	}
	// The line operators look for still says live decisions are processed.
	if !strings.Contains(logs.String(), "processing live decisions") {
		t.Fatalf("expected the live-decision line after a failed first pass, got %s", logs.String())
	}
}

// TestStart_CanceledDuringInitialReconcile verifies that a shutdown during the
// initial reconcile returns without starting the reboot watcher.
func TestStart_CanceledDuringInitialReconcile(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mock := &mockROS{}
	mock.listAddressesFunc = func() error {
		cancel()
		return nil
	}
	mgr := newTestManagerWithStream(mock, &mockStream{}, baseConfig())

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}
	if got := mock.pollCount.Load(); got != 1 {
		t.Fatalf("expected only the read before the pass, got %d", got)
	}
}

// TestStart_WaitsForRebootWatcher verifies that Start returns only after the
// reboot watcher stopped, so no uptime read runs after Shutdown closed the
// client and reconnects it.
func TestStart_WaitsForRebootWatcher(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	prev := rebootCheckInterval
	rebootCheckInterval = time.Millisecond
	t.Cleanup(func() { rebootCheckInterval = prev })

	entered := make(chan struct{})
	release := make(chan struct{})
	mock := &mockROS{}
	mock.systemResourcesFunc = func(call int32) {
		if call == 2 { // the watcher's first read, after the one before the pass
			close(entered)
			<-release
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr := newTestManagerWithStream(mock, &mockStream{}, baseConfig())

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("expected the watcher to read the uptime")
	}
	cancel()
	select {
	case err := <-errCh:
		t.Fatalf("Start returned (%v) while the watcher still reads", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start returned unexpected error: %v", err)
	}
}

// TestReconcileAddresses_ReportsListError verifies that a protocol whose
// listing fails makes the reconcile report an error, so a retry can follow.
func TestReconcileAddresses_ReportsListError(t *testing.T) {
	mock := &mockROS{listAddressesErr: errors.New("timeout")}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	if err := mgr.reconcileAddresses(context.Background(), nil); err == nil {
		t.Fatal("expected the listing error reported")
	}
}

// TestOutputRuleNoInlinePlacement verifies output rules are positioned by block placement.
func TestOutputRuleTopPlacement(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementTop}
	mgr := newTestManager(&mockROS{}, cfg)

	rule := mgr.outputRule("ip", "crowdsec-banned")
	if rule.PlaceBefore != "" {
		t.Fatalf("expected output rule PlaceBefore to be empty, got %q", rule.PlaceBefore)
	}
}

// TestBulkAddMethod verifies reconciliation adds through a script only with
// the default method, and with "api" one call per entry: through the pool
// when there is one, else through the primary client.
func TestBulkAddMethod(t *testing.T) {
	entries := []ros.BulkEntry{{Address: "1.1.1.1"}, {Address: "2.2.2.2"}}

	mock := &mockROS{bulkAddCount: 2}
	mgr := newTestManager(mock, baseConfig())
	if added, failed, err := mgr.bulkAdd(context.Background(), "ip", "list", entries); err != nil || added != 2 || len(failed) != 0 {
		t.Fatalf("script: got (%d, %v, %v)", added, failed, err)
	}
	if len(mock.bulkAddCalls) != 1 || len(mock.addEachCalls) != 0 {
		t.Fatalf("script: expected 1 bulk call, got %d bulk and %d each", len(mock.bulkAddCalls), len(mock.addEachCalls))
	}
	if got := mgr.bulkAddMethod(); got != config.BulkAddScript {
		t.Fatalf("script: method %q", got)
	}

	cfg := baseConfig()
	cfg.MikroTik.BulkAddMethod = config.BulkAddAPI
	mock = &mockROS{}
	mgr = newTestManager(mock, cfg)
	if added, failed, err := mgr.bulkAdd(context.Background(), "ip", "list", entries); err != nil || added != 2 || len(failed) != 0 {
		t.Fatalf("api without pool: got (%d, %v, %v)", added, failed, err)
	}
	if len(mock.bulkAddCalls) != 0 || len(mock.addEachCalls) != 1 {
		t.Fatalf("api without pool: expected 1 each call, got %d bulk and %d each", len(mock.bulkAddCalls), len(mock.addEachCalls))
	}
	if got := mgr.bulkAddMethod(); got != config.BulkAddAPI {
		t.Fatalf("api: method %q", got)
	}

	mock = &mockROS{}
	mgr = newTestManager(mock, cfg)
	pool := &fakeRouterOSPool{addErrs: []error{errors.New("add timeout")}}
	mgr.pool = pool
	added, failed, err := mgr.bulkAdd(context.Background(), "ip", "list", entries)
	if added != 1 || err == nil || !strings.Contains(err.Error(), "1 add errors") || len(failed) != 1 || failed[0].Address != "1.1.1.1" {
		t.Fatalf("api with pool: got (%d, %v, %v)", added, failed, err)
	}
	if len(pool.addEntries) != 2 || pool.addList != "list" || len(mock.bulkAddCalls)+len(mock.addEachCalls) != 0 {
		t.Fatalf("api with pool: expected the pool to add both entries, got %v", pool.addEntries)
	}
}

// TestAddEntriesToCacheKeepsIDs verifies that reconciled adds keep the id the
// per-entry path reported, so a live unban removes them without a lookup.
func TestAddEntriesToCacheKeepsIDs(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.addEntriesToCache("ip", []ros.BulkEntry{{Address: "1.1.1.1", ID: "*A1"}, {Address: "2.2.2.2"}}, nil)
	if got := mgr.addressCache["1.1.1.1"]; got != "*A1" {
		t.Fatalf("expected the cached id *A1, got %q", got)
	}
	if got, ok := mgr.addressCache["2.2.2.2"]; !ok || got != "" {
		t.Fatalf("expected 2.2.2.2 cached without an id, got %q (present %v)", got, ok)
	}
}

// TestProcessLiveDecisions_PeriodicPassWaitsForCalmRouter verifies that a
// periodic pass waits on the pacer, at most reconcileCalmWaitMax, before it
// reads the address list: one command the pacer cannot spread out.
func TestProcessLiveDecisions_PeriodicPassWaitsForCalmRouter(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	fp := &fakePacer{}
	mgr.pacer = fp
	reconcileC := make(chan time.Time, 1)
	reconcileC <- time.Now()

	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), reconcileC, nil, nil); err != nil {
		t.Fatal(err)
	}
	if fp.waitCalls != 1 || fp.waitMost[0] != reconcileCalmWaitMax {
		t.Fatalf("expected one wait of at most %v, got %d %v", reconcileCalmWaitMax, fp.waitCalls, fp.waitMost)
	}
	if stream.activeCalled != 1 {
		t.Fatalf("expected the pass to run after the wait, snapshot fetched %d times", stream.activeCalled)
	}
}

// TestProcessLiveDecisions_RetryWaitsForCalmRouter verifies that a retried
// pass waits on the pacer too.
func TestProcessLiveDecisions_RetryWaitsForCalmRouter(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	fp := &fakePacer{}
	mgr.pacer = fp
	retryC := make(chan time.Time, 1)
	retryC <- time.Now()

	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), nil, nil, retryC); err != nil {
		t.Fatal(err)
	}
	if fp.waitCalls != 1 || stream.activeCalled != 1 {
		t.Fatalf("expected one wait and one pass, got %d waits, %d passes", fp.waitCalls, stream.activeCalled)
	}
}

// TestProcessLiveDecisions_RebootPassDoesNotWait verifies that the pass after
// a reboot starts at once: the router has just lost every dynamic entry.
func TestProcessLiveDecisions_RebootPassDoesNotWait(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{ActiveDecisionsFunc: func(context.Context) ([]*crowdsec.Decision, error) {
		cancel()
		return nil, nil
	}}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	fp := &fakePacer{}
	mgr.pacer = fp
	rebootC := make(chan struct{}, 1)
	rebootC <- struct{}{}

	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), nil, rebootC, nil); err != nil {
		t.Fatal(err)
	}
	if fp.waitCalls != 0 || stream.activeCalled != 1 {
		t.Fatalf("expected the reboot pass at once, got %d waits, %d passes", fp.waitCalls, stream.activeCalled)
	}
}

// TestProcessLiveDecisions_ShutdownWhileWaitingForCalm verifies that a
// shutdown during the wait skips the pass and returns.
func TestProcessLiveDecisions_ShutdownWhileWaitingForCalm(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	ctx, cancel := context.WithCancel(context.Background())
	stream := &mockStream{}
	mgr := newTestManagerWithStream(mock, stream, cfg)
	mgr.pacer = &fakePacer{waitFunc: func(context.Context) error {
		cancel()
		return context.Canceled
	}}
	reconcileC := make(chan time.Time, 1)
	reconcileC <- time.Now()

	if err := mgr.processLiveDecisions(ctx, make(chan *crowdsec.Decision), make(chan *crowdsec.Decision), make(chan error), reconcileC, nil, nil); err != nil {
		t.Fatal(err)
	}
	if stream.activeCalled != 0 {
		t.Fatalf("expected no pass after the shutdown, snapshot fetched %d times", stream.activeCalled)
	}
}

// TestRemoveAddressesSequential_WaitsOnThePacer verifies that sequential
// removals wait on the pacer, and stop when it reports a shutdown.
func TestRemoveAddressesSequential_WaitsOnThePacer(t *testing.T) {
	entries := []ros.AddressEntry{{ID: "*1"}, {ID: "*2"}, {ID: "*3"}}
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	fp := &fakePacer{}
	mgr.pacer = fp

	if got := mgr.removeAddressesSequential(context.Background(), "ip", entries); got != 3 {
		t.Fatalf("expected 3 removed, got %d", got)
	}
	if fp.entries != 3 {
		t.Fatalf("expected a wait before each removal, got %d", fp.entries)
	}

	mock2 := &mockROS{}
	mgr2 := newTestManager(mock2, baseConfig())
	mgr2.pacer = &fakePacer{entryErr: context.Canceled}
	if got := mgr2.removeAddressesSequential(context.Background(), "ip", entries); got != 0 || len(mock2.removeAddressCalls) != 0 {
		t.Fatalf("expected no removal once the pacer reports a shutdown, got %d removed, %d calls", got, len(mock2.removeAddressCalls))
	}
}

// TestReconcileProtocolAddresses_LogsThrottledTime verifies that a pass that
// waited for the router's CPU says how long.
func TestReconcileProtocolAddresses_LogsThrottledTime(t *testing.T) {
	var logs bytes.Buffer
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.logger = zerolog.New(&logs)
	mgr.pacer = &fakePacer{waitedSeq: []time.Duration{0, 2 * time.Second}}

	if err := mgr.reconcileProtocolAddresses(context.Background(), "ip", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), `"throttled":2000`) {
		t.Fatalf("expected the throttled time in the log, got %s", logs.String())
	}
}

// TestNewManager_BuildsThePacerFromConfig verifies that NewManager makes a
// router pacer, also with cpu_limit 0, where it never waits.
func TestNewManager_BuildsThePacerFromConfig(t *testing.T) {
	for _, limit := range []int{80, 0} {
		cfg := baseConfig()
		cfg.MikroTik.CPULimit = limit
		mgr := NewManager(cfg, "test")
		if p, ok := mgr.pacer.(*ros.Pacer); !ok || p == nil || p != mgr.routerPacer {
			t.Fatalf("cpu_limit %d: expected a *routeros.Pacer, also for the pool, got %T", limit, mgr.pacer)
		}
	}
}

// TestReconcileAddresses_RestsThePacer verifies that every pass ends the
// pacer's slowing down, a failed one too: otherwise a pass that ends throttled
// leaves crowdsec_bouncer_routeros_throttled at 1 until the next pass.
func TestReconcileAddresses_RestsThePacer(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	fp := &fakePacer{}
	mgr.pacer = fp

	if err := mgr.reconcileAddresses(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	mock.listAddressesErr = errors.New("listing failed")
	if err := mgr.reconcileAddresses(context.Background(), nil); err == nil {
		t.Fatal("expected the listing error")
	}

	if fp.restCount() != 2 {
		t.Fatalf("expected the pacer to rest after both passes, got %d", fp.restCount())
	}
}
