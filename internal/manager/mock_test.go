// Tests for the manager package covering the core orchestration methods that
// interact with the RouterOS client. These tests use a mock implementation of
// the RouterOSClient interface (defined in routeros_iface.go) to verify
// ban/unban logic, firewall rule lifecycle, and address reconciliation
// without needing a real MikroTik router.
//
// Test structure:
//   - mockROS:       configurable mock implementing RouterOSClient
//   - newTestManager: creates a Manager wired to the mock
//   - baseConfig:    returns a minimal valid config for most tests
//
// Covered methods (Manager):
//   - handleBan          — optimistic-add with "already exists" fallback
//   - handleUnban        — cache-aware find-and-remove
//   - ensureFirewallRule — idempotent create-if-not-exists
//   - createFirewallRules— multi-proto, multi-chain rule creation
//   - removeFirewallRules— best-effort cleanup with error tolerance
//   - reconcileAddresses — diff-based bulk add/remove on startup
//   - getAddressListName — proto→list mapping
package manager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/jmrplens/cs-routeros-bouncer/internal/config"
	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// ---------------------------------------------------------------------------
// Mock RouterOS client
// ---------------------------------------------------------------------------

// mockROS is a test double for RouterOSClient that records every call and
// returns pre-configured values. All methods are guarded by a mutex so the
// mock is safe for concurrent use (e.g. reconcileAddresses iterates protos
// sequentially but could be extended to parallel in the future).
type mockROS struct {
	mu sync.RWMutex

	// Return values — set these before calling the method under test.
	connectErr        error
	connectFunc       func() error // if set, takes priority over connectErr
	identityName      string
	identityErr       error
	maxSessions       int
	addAddressID      string
	addAddressHook    func() // runs inside AddAddress, e.g. to move a test clock
	addAddressErr     error
	findAddressEntry  *ros.AddressEntry
	findAddressErr    error
	updateTimeoutErr  error
	removeAddressErr  error
	removeAddressFunc func() // called after each RemoveAddress, inside the lock
	listAddresses     []ros.AddressEntry
	listAddressesErr  error
	listAddressesFunc func() error // per-call error (takes priority), called under mu
	bulkAddCount      int
	bulkAddErr        error
	bulkAddFailN      int             // the first n entries of a bulk add fail
	bulkAddCtx        context.Context // the context of the last bulk add
	listAddressesCtx  context.Context // the context of the last listing

	addRuleID         string
	addRuleIDs        []string
	addRuleErr        error
	moveRuleErr       error
	moveRuleErrs      []error
	removeRuleErr     error
	removeRuleErrFunc func(proto, mode, id string) error // per-call error (takes priority)
	findRuleEntry     *ros.RuleEntry
	findRuleErr       error

	listFirewallRulesResult []ros.RuleEntry
	listFirewallRulesErr    error

	getCountersResult *ros.FirewallCounters
	getCountersErr    error

	systemResources     *ros.SystemResources
	systemResourcesErr  error
	systemHealth        *ros.SystemHealth
	systemHealthErr     error
	pollCount           atomic.Int32     // tracks GetSystemResources calls
	systemResourcesFunc func(call int32) // called first, without mu held
	systemResourcesCtx  context.Context  // the context of the last GetSystemResourcesContext

	// Call tracking — inspected in assertions after calling the method under test.
	connectCalls        int
	closeCalls          int
	identityCalls       int
	addAddressCalls     []addAddressCall
	findAddressCalls    []findAddressCall
	updateTimeoutCalls  []updateTimeoutCall
	removeAddressCalls  []removeAddressCall
	listAddressesCalls  int
	listAddressesPrefix string
	bulkAddCalls        []bulkAddCall
	addEachCalls        []bulkAddCall
	addRuleCalls        []addRuleCall
	moveRuleCalls       []moveRuleCall
	removeRuleCalls     []removeRuleCall
	findRuleCalls       []findRuleCall
	getCountersCalls    int
}

// addAddressCall captures the arguments to a single AddAddress invocation.
type addAddressCall struct {
	Proto, List, Address, Timeout, Comment string
}

// findAddressCall captures the arguments to a single FindAddress invocation.
type findAddressCall struct {
	Proto, List, Address string
}

// updateTimeoutCall captures the arguments to a single UpdateAddressTimeout invocation.
type updateTimeoutCall struct {
	Proto, ID, Timeout string
}

// removeAddressCall captures the arguments to a single RemoveAddress invocation,
// including the proto so tests can verify the correct address family was used.
type removeAddressCall struct {
	Proto, ID string
}

// bulkAddCall captures the arguments to a single BulkAddAddresses invocation.
type bulkAddCall struct {
	Proto, List string
	Entries     []ros.BulkEntry
}

// addRuleCall captures the arguments to a single AddFirewallRule invocation.
type addRuleCall struct {
	Proto, Mode string
	Rule        ros.FirewallRule
}

// moveRuleCall captures the arguments to a single MoveFirewallRule invocation.
type moveRuleCall struct {
	Proto, Mode, RuleID, BeforeID string
}

// removeRuleCall captures the arguments to a single RemoveFirewallRule invocation.
type removeRuleCall struct {
	Proto, Mode, ID string
}

// findRuleCall captures the arguments to a single FindFirewallRuleByComment invocation.
type findRuleCall struct {
	Proto, Mode, Comment string
}

// Connect implements RouterOSClient.Connect and returns the configured error or
// calls connectFunc if set. Increments connectCalls for verification.
func (m *mockROS) Connect() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connectCalls++
	if m.connectFunc != nil {
		return m.connectFunc()
	}
	return m.connectErr
}

// Close implements RouterOSClient.Close and increments closeCalls for verification.
func (m *mockROS) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeCalls++
}

// GetAPIMaxSessions implements RouterOSClient.GetAPIMaxSessions and returns the
// configured maxSessions value.
func (m *mockROS) GetAPIMaxSessions() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.maxSessions
}

// GetIdentity implements RouterOSClient.GetIdentity and returns the configured
// identity name and error.
func (m *mockROS) GetIdentity() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.identityCalls++
	return m.identityName, m.identityErr
}

// AddAddress implements RouterOSClient.AddAddress and records the call arguments
// for later inspection.
func (m *mockROS) AddAddress(proto, list, address, timeout, comment string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addAddressCalls = append(m.addAddressCalls, addAddressCall{proto, list, address, timeout, comment})
	if m.addAddressHook != nil {
		m.addAddressHook()
	}
	return m.addAddressID, m.addAddressErr
}

// FindAddress implements RouterOSClient.FindAddress and returns the pre-configured
// entry and error.
func (m *mockROS) FindAddress(proto, list, address string) (*ros.AddressEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findAddressCalls = append(m.findAddressCalls, findAddressCall{proto, list, address})
	return m.findAddressEntry, m.findAddressErr
}

// UpdateAddressTimeout implements RouterOSClient.UpdateAddressTimeout and records
// the call arguments for later inspection.
func (m *mockROS) UpdateAddressTimeout(proto, id, timeout string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateTimeoutCalls = append(m.updateTimeoutCalls, updateTimeoutCall{proto, id, timeout})
	return m.updateTimeoutErr
}

// RemoveAddress implements RouterOSClient.RemoveAddress and records the call
// arguments for later inspection.
func (m *mockROS) RemoveAddress(proto, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeAddressCalls = append(m.removeAddressCalls, removeAddressCall{proto, id})
	if m.removeAddressFunc != nil {
		m.removeAddressFunc()
	}
	return m.removeAddressErr
}

// ListAddresses implements RouterOSClient.ListAddresses and returns the
// pre-configured address list and error.
func (m *mockROS) ListAddresses(ctx context.Context, proto, list, commentPrefix string) ([]ros.AddressEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listAddressesCalls++
	m.listAddressesCtx = ctx
	m.listAddressesPrefix = commentPrefix
	if m.listAddressesFunc != nil {
		return m.listAddresses, m.listAddressesFunc()
	}
	return m.listAddresses, m.listAddressesErr
}

// BulkAddAddresses implements RouterOSClient.BulkAddAddresses and records the
// call arguments including the batch of entries.
func (m *mockROS) BulkAddAddresses(ctx context.Context, proto, list string, entries []ros.BulkEntry) (added int, failed []ros.BulkEntry, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bulkAddCtx = ctx
	m.bulkAddCalls = append(m.bulkAddCalls, bulkAddCall{proto, list, entries})
	return m.bulkAddCount, entries[:min(m.bulkAddFailN, len(entries))], m.bulkAddErr
}

// AddAddressesEach implements RouterOSClient.AddAddressesEach and records the
// call arguments including the batch of entries.
func (m *mockROS) AddAddressesEach(ctx context.Context, proto, list string, entries []ros.BulkEntry) (added int, failed []ros.BulkEntry, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addEachCalls = append(m.addEachCalls, bulkAddCall{proto, list, entries})
	return len(entries), nil, nil
}

// AddFirewallRule implements RouterOSClient.AddFirewallRule and records the call
// arguments for verifying firewall rule creation logic.
func (m *mockROS) AddFirewallRule(proto, mode string, rule ros.FirewallRule) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addRuleCalls = append(m.addRuleCalls, addRuleCall{proto, mode, rule})
	id := m.addRuleID
	if index := len(m.addRuleCalls) - 1; index < len(m.addRuleIDs) {
		id = m.addRuleIDs[index]
	}
	return id, m.addRuleErr
}

// MoveFirewallRule implements RouterOSClient.MoveFirewallRule and records the
// requested move operation.
func (m *mockROS) MoveFirewallRule(proto, mode, ruleID, beforeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.moveRuleCalls = append(m.moveRuleCalls, moveRuleCall{proto, mode, ruleID, beforeID})
	if index := len(m.moveRuleCalls) - 1; index < len(m.moveRuleErrs) {
		return m.moveRuleErrs[index]
	}
	return m.moveRuleErr
}

// RemoveFirewallRule implements RouterOSClient.RemoveFirewallRule and optionally
// delegates to removeRuleErrFunc for per-call error control.
func (m *mockROS) RemoveFirewallRule(proto, mode, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeRuleCalls = append(m.removeRuleCalls, removeRuleCall{proto, mode, id})
	if m.removeRuleErrFunc != nil {
		return m.removeRuleErrFunc(proto, mode, id)
	}
	return m.removeRuleErr
}

// FindFirewallRuleByComment implements RouterOSClient.FindFirewallRuleByComment
// and returns the pre-configured rule entry and error.
func (m *mockROS) FindFirewallRuleByComment(proto, mode, comment string) (*ros.RuleEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findRuleCalls = append(m.findRuleCalls, findRuleCall{proto, mode, comment})
	return m.findRuleEntry, m.findRuleErr
}

// ListFirewallRules implements RouterOSClient.ListFirewallRules and returns the
// pre-configured rule list.
func (m *mockROS) ListFirewallRules(proto, mode, commentPrefix string) ([]ros.RuleEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listFirewallRulesResult != nil {
		return m.listFirewallRulesResult, m.listFirewallRulesErr
	}
	return nil, m.listFirewallRulesErr
}

// ListFirewallRulesBySignature implements RouterOSClient.ListFirewallRulesBySignature
// and filters the pre-configured rules by comment signature substring.
func (m *mockROS) ListFirewallRulesBySignature(proto, mode, signature string) ([]ros.RuleEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Reuse the same result set, filtering by signature for test accuracy
	var filtered []ros.RuleEntry
	for _, r := range m.listFirewallRulesResult {
		if strings.Contains(r.Comment, signature) {
			filtered = append(filtered, r)
		}
	}
	return filtered, m.listFirewallRulesErr
}

// GetFirewallCounters implements RouterOSClient.GetFirewallCounters and returns
// the pre-configured counters or an empty struct if none configured.
func (m *mockROS) GetFirewallCounters(commentPrefix string) (*ros.FirewallCounters, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getCountersCalls++
	if m.getCountersResult != nil {
		return m.getCountersResult, m.getCountersErr
	}
	return &ros.FirewallCounters{}, m.getCountersErr
}

// GetSystemResourcesContext implements RouterOSClient.GetSystemResourcesContext:
// GetSystemResources, recording ctx.
func (m *mockROS) GetSystemResourcesContext(ctx context.Context) (*ros.SystemResources, error) {
	m.mu.Lock()
	m.systemResourcesCtx = ctx
	m.mu.Unlock()
	return m.GetSystemResources()
}

// GetSystemResources implements RouterOSClient.GetSystemResources and returns
// the pre-configured resources or sensible defaults (5% CPU, ~75% memory).
func (m *mockROS) GetSystemResources() (*ros.SystemResources, error) {
	call := m.pollCount.Add(1)
	if m.systemResourcesFunc != nil {
		m.systemResourcesFunc(call)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.systemResources != nil {
		return m.systemResources, m.systemResourcesErr
	}
	return &ros.SystemResources{CPULoad: 5, FreeMemory: 800000000, TotalMemory: 1073741824}, m.systemResourcesErr
}

// GetSystemHealth implements RouterOSClient.GetSystemHealth and returns the
// pre-configured health data or a default 38°C CPU temperature.
func (m *mockROS) GetSystemHealth() (*ros.SystemHealth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.systemHealth != nil {
		return m.systemHealth, m.systemHealthErr
	}
	return &ros.SystemHealth{CPUTemperature: 38}, m.systemHealthErr
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// newTestManager creates a Manager wired to the given mock with a no-op logger,
// empty caches, and the provided config. This bypasses NewManager (which creates
// a real Client and Stream) so the test has full control.
func newTestManager(mock *mockROS, cfg config.Config) *Manager {
	return &Manager{
		cfg:          cfg,
		ros:          mock,
		logger:       zerolog.Nop(),
		version:      "test",
		ruleIDs:      make(map[string]string),
		addressCache: make(map[string]string),
	}
}

// baseConfig returns a minimal config with both IPv4 and IPv6 enabled,
// the "drop" deny action (required by config validation), and sensible
// address list names. Callers can override individual fields as needed.
func baseConfig() config.Config {
	return config.Config{
		Firewall: config.FirewallConfig{
			DenyAction: "drop",
			IPv4: config.ProtoConfig{
				Enabled:     true,
				AddressList: "crowdsec-banned",
			},
			IPv6: config.ProtoConfig{
				Enabled:     true,
				AddressList: "crowdsec6-banned",
			},
		},
		Metrics: config.MetricsConfig{
			TrackProcessed: true,
		},
	}
}

// ===========================================================================
// handleBan tests
// ===========================================================================

// TestHandleBan_NilDecision verifies that a nil decision is silently ignored
// without any RouterOS API calls.
func TestHandleBan_NilDecision(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.handleBan(nil)
	if len(mock.addAddressCalls) != 0 {
		t.Error("expected no AddAddress calls for nil decision")
	}
}

// TestHandleBan_DisabledProtoIPv4 verifies that an IPv4 ban is skipped when
// the IPv4 protocol family is disabled in configuration.
func TestHandleBan_DisabledProtoIPv4(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv4.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "1.2.3.4"})
	if len(mock.addAddressCalls) != 0 {
		t.Error("expected no AddAddress calls when IPv4 disabled")
	}
}

// TestHandleBan_DisabledProtoIPv6 verifies that an IPv6 ban is skipped when
// the IPv6 protocol family is disabled in configuration.
func TestHandleBan_DisabledProtoIPv6(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.handleBan(&crowdsec.Decision{Proto: "ipv6", Value: "::1"})
	if len(mock.addAddressCalls) != 0 {
		t.Error("expected no AddAddress calls when IPv6 disabled")
	}
}

// TestHandleBan_Success verifies the happy path: a new address is added to
// the correct list, a non-empty timeout is set for Duration > 0, and the
// address is recorded in the internal cache.
func TestHandleBan_Success(t *testing.T) {
	mock := &mockROS{addAddressID: "*1"}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 3600 * time.Second})

	if len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected 1 AddAddress call, got %d", len(mock.addAddressCalls))
	}
	call := mock.addAddressCalls[0]
	if call.Proto != "ip" || call.Address != "10.0.0.1" || call.List != "crowdsec-banned" {
		t.Errorf("unexpected AddAddress args: %+v", call)
	}
	if call.Timeout == "" {
		t.Error("expected non-empty timeout for duration > 0")
	}

	// Address must be present in the local cache after a successful add.
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("expected address to be in cache after successful ban")
	}
}

// TestHandleBan_IPv6Success verifies that an IPv6 decision is routed to the
// correct IPv6 address list.
func TestHandleBan_IPv6Success(t *testing.T) {
	mock := &mockROS{addAddressID: "*2"}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ipv6", Value: "2001:db8::1"})

	if len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected 1 AddAddress call, got %d", len(mock.addAddressCalls))
	}
	if mock.addAddressCalls[0].List != "crowdsec6-banned" {
		t.Errorf("expected ipv6 list, got %s", mock.addAddressCalls[0].List)
	}
}

// TestHandleBan_ZeroDurationNoTimeout verifies that a duration of 0 (permanent
// ban) results in an empty timeout string, meaning the address never expires.
func TestHandleBan_ZeroDurationNoTimeout(t *testing.T) {
	mock := &mockROS{addAddressID: "*1"}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 0})

	if len(mock.addAddressCalls) != 1 {
		t.Fatal("expected 1 call")
	}
	if mock.addAddressCalls[0].Timeout != "" {
		t.Errorf("expected empty timeout for duration 0, got %q", mock.addAddressCalls[0].Timeout)
	}
}

// TestHandleBan_CacheHitSkipsRouterOS verifies live duplicate decisions for
// addresses already discovered during reconciliation do not issue RouterOS API
// writes. This keeps repeated stream entries from churning the router.
func TestHandleBan_CacheHitSkipsRouterOS(t *testing.T) {
	mock := &mockROS{addAddressID: "*1"}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})

	if len(mock.addAddressCalls) != 0 {
		t.Fatalf("expected no AddAddress call for cached address, got %d", len(mock.addAddressCalls))
	}
	if len(mock.findAddressCalls) != 0 {
		t.Fatalf("expected no FindAddress call for cached address, got %d", len(mock.findAddressCalls))
	}
	if len(mock.updateTimeoutCalls) != 0 {
		t.Fatalf("expected no UpdateAddressTimeout call for cached address, got %d", len(mock.updateTimeoutCalls))
	}
}

// TestHandleBan_AddAddressSuccessCachesEntry verifies that a new address added
// through RouterOS is cached without manager-level duplicate lookup/update calls.
func TestHandleBan_AddAddressSuccessCachesEntry(t *testing.T) {
	mock := &mockROS{
		addAddressID: "*5",
	}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 7200 * time.Second})

	if len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected 1 AddAddress call, got %d", len(mock.addAddressCalls))
	}
	if len(mock.findAddressCalls) != 0 {
		t.Errorf("expected 0 FindAddress calls, got %d", len(mock.findAddressCalls))
	}
	if len(mock.updateTimeoutCalls) != 0 {
		t.Errorf("expected 0 UpdateTimeout calls, got %d", len(mock.updateTimeoutCalls))
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("address should be cached after a successful AddAddress call")
	}
}

// TestHandleBan_ForeignEntryNotCached verifies that a live ban for an address
// a foreign entry already holds leaves it alone and does not cache it, so a
// later unban cannot remove the foreign entry.
func TestHandleBan_ForeignEntryNotCached(t *testing.T) {
	mock := &mockROS{addAddressErr: fmt.Errorf("add address 10.0.0.1 to list: %w", ros.ErrForeignEntry)}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})

	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("expected the foreign address to stay out of the cache")
	}
}

// TestNewManager_ClientOwnerPrefix verifies that the manager's client knows
// the comment prefix, so it can tell its own entries from foreign ones.
func TestNewManager_ClientOwnerPrefix(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.CommentPrefix = "my-bouncer"
	mgr := NewManager(cfg, "test")
	client, ok := mgr.ros.(*ros.Client)
	if !ok {
		t.Fatalf("expected a *ros.Client, got %T", mgr.ros)
	}
	if client.OwnerPrefix() != "my-bouncer" {
		t.Fatalf("expected owner prefix my-bouncer, got %q", client.OwnerPrefix())
	}
}

// TestNewManager_ClientDefaultOwnerPrefix verifies that without a configured
// comment prefix the client owns the default one.
func TestNewManager_ClientDefaultOwnerPrefix(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.CommentPrefix = ""
	mgr := NewManager(cfg, "test")
	if got := mgr.ros.(*ros.Client).OwnerPrefix(); got != defaultCommentPrefix {
		t.Fatalf("expected owner prefix %q, got %q", defaultCommentPrefix, got)
	}
}

// TestNewConnectionPool_OwnerPrefix verifies that the manager's pool hands the
// comment prefix to its clients.
func TestNewConnectionPool_OwnerPrefix(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.CommentPrefix = "my-bouncer"
	mgr := newTestManager(&mockROS{}, cfg)
	if got := mgr.newConnectionPool(2).OwnerPrefix(); got != "my-bouncer" {
		t.Fatalf("expected owner prefix my-bouncer, got %q", got)
	}
}

// TestHandleBan_AlreadyExists_ZeroDuration verifies that when an address
// already exists and the decision has duration 0 (permanent), AddAddress
// is still called and succeeds (duplicate handled internally).
func TestHandleBan_AlreadyExists_ZeroDuration(t *testing.T) {
	mock := &mockROS{
		addAddressID: "*5",
	}
	mgr := newTestManager(mock, baseConfig())

	// Pre-populate cache
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 0})

	if len(mock.addAddressCalls) != 0 {
		t.Fatalf("expected 0 AddAddress calls for cached duplicate, got %d", len(mock.addAddressCalls))
	}
	if len(mock.findAddressCalls) != 0 {
		t.Error("should not call FindAddress for cached duplicate")
	}
}

// TestHandleBan_AlreadyExists_FindReturnsNil verifies that a new address
// (not in cache) that AddAddress adds successfully is placed in the cache.
func TestHandleBan_AlreadyExists_FindReturnsNil(t *testing.T) {
	mock := &mockROS{
		addAddressID: "*7",
	}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 3600 * time.Second})

	// AddAddress succeeded — address should be in cache
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("address should be in cache after successful AddAddress")
	}
}

// TestHandleBan_AddError verifies that a non-"already have" AddAddress error
// is handled gracefully (no panic) and the address is NOT added to the cache.
func TestHandleBan_AddError(t *testing.T) {
	mock := &mockROS{addAddressErr: errors.New("connection refused")}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("address should NOT be in cache after add error")
	}
}

// ===========================================================================
// handleUnban tests
// ===========================================================================

// TestHandleUnban_NilDecision verifies that a nil decision is silently ignored.
func TestHandleUnban_NilDecision(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.handleUnban(nil)
	if len(mock.findAddressCalls) != 0 {
		t.Error("expected no calls for nil decision")
	}
}

// TestHandleUnban_DisabledProto verifies that an unban for a disabled protocol
// family is skipped entirely.
func TestHandleUnban_DisabledProto(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	cfg.Firewall.IPv4.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "1.2.3.4"})
	if len(mock.findAddressCalls) != 0 {
		t.Error("expected no calls when proto disabled")
	}
}

// TestHandleUnban_NotInCache verifies the fast-path: if the address is not in
// the local cache, no RouterOS API call is made (it was never added or already
// expired and was cleaned up).
func TestHandleUnban_NotInCache(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.findAddressCalls) != 0 {
		t.Error("expected no FindAddress call when address not in cache")
	}
}

// TestHandleUnban_InCache_FoundAndRemoved verifies the full unban flow: address
// is in cache → FindAddress locates it on the router → RemoveAddress deletes it
// → cache entry is cleared.
func TestHandleUnban_InCache_FoundAndRemoved(t *testing.T) {
	mock := &mockROS{
		findAddressEntry: &ros.AddressEntry{ID: "*7", Address: "10.0.0.1", Comment: "crowdsec-bouncer|cscli"},
	}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
	if mock.removeAddressCalls[0].ID != "*7" {
		t.Errorf("expected remove ID *7, got %s", mock.removeAddressCalls[0].ID)
	}

	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("address should be removed from cache after unban")
	}
}

// TestHandleUnban_InCache_NotFoundOnRouter verifies that when an address is in
// the local cache but not found on the router (expired naturally), the cache
// entry is cleaned up without attempting a remove call.
func TestHandleUnban_InCache_NotFoundOnRouter(t *testing.T) {
	mock := &mockROS{findAddressEntry: nil}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.removeAddressCalls) != 0 {
		t.Error("should not call RemoveAddress when entry not found on router")
	}

	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if inCache {
		t.Error("address should be removed from cache when not found on router")
	}
}

// TestHandleUnban_FindError verifies that a FindAddress error preserves the
// cache entry (we don't know if the address is still on the router) and does
// not attempt a remove.
func TestHandleUnban_FindError(t *testing.T) {
	mock := &mockROS{findAddressErr: errors.New("timeout")}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	if len(mock.removeAddressCalls) != 0 {
		t.Error("should not try remove after find error")
	}
	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("cache entry should be preserved on find error")
	}
}

// TestHandleUnban_RemoveError verifies that a RemoveAddress error preserves
// the cache entry (the address may still be on the router).
func TestHandleUnban_RemoveError(t *testing.T) {
	mock := &mockROS{
		findAddressEntry: &ros.AddressEntry{ID: "*7", Address: "10.0.0.1", Comment: "crowdsec-bouncer|cscli"},
		removeAddressErr: errors.New("connection reset"),
	}
	mgr := newTestManager(mock, baseConfig())
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.cacheMu.Unlock()

	mgr.handleUnban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"})

	mgr.cacheMu.RLock()
	_, inCache := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.RUnlock()
	if !inCache {
		t.Error("cache entry should be preserved on remove error")
	}
}

// ===========================================================================
// ensureFirewallRule tests
// ===========================================================================

// TestEnsureFirewallRule_AlreadyExists verifies that when a rule with the same
// comment already exists, no new rule is created and the existing ID is stored.
func TestEnsureFirewallRule_AlreadyExists(t *testing.T) {
	mock := &mockROS{
		findRuleEntry: &ros.RuleEntry{ID: "*A1", Comment: "crowdsec-bouncer:filter-input-input-v4"},
	}
	mgr := newTestManager(mock, baseConfig())

	rule := ros.FirewallRule{Comment: "crowdsec-bouncer:filter-input-input-v4"}
	if _, err := mgr.ensureFirewallRuleRef("ip", "filter", rule); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.addRuleCalls) != 0 {
		t.Error("should not call AddFirewallRule when rule already exists")
	}

	mgr.ruleMu.Lock()
	id := mgr.ruleIDs["crowdsec-bouncer:filter-input-input-v4"]
	mgr.ruleMu.Unlock()
	if id != "*A1" {
		t.Errorf("expected ruleID *A1, got %s", id)
	}
}

// TestEnsureFirewallRule_Creates verifies the creation path: no existing rule
// found → AddFirewallRule is called → the returned ID is stored in ruleIDs.
func TestEnsureFirewallRule_Creates(t *testing.T) {
	mock := &mockROS{
		findRuleEntry: nil,
		addRuleID:     "*B2",
	}
	mgr := newTestManager(mock, baseConfig())

	rule := ros.FirewallRule{
		Chain:          "input",
		Action:         "drop",
		SrcAddressList: "crowdsec-banned",
		Comment:        "crowdsec-bouncer:filter-input-input-v4",
	}
	if _, err := mgr.ensureFirewallRuleRef("ip", "filter", rule); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.addRuleCalls) != 1 {
		t.Fatalf("expected 1 AddFirewallRule call, got %d", len(mock.addRuleCalls))
	}
	if mock.addRuleCalls[0].Rule.Chain != "input" {
		t.Errorf("unexpected chain: %s", mock.addRuleCalls[0].Rule.Chain)
	}

	mgr.ruleMu.Lock()
	id := mgr.ruleIDs[rule.Comment]
	mgr.ruleMu.Unlock()
	if id != "*B2" {
		t.Errorf("expected ruleID *B2, got %s", id)
	}
}

// TestEnsureFirewallRule_FindError verifies that a FindFirewallRuleByComment
// failure is propagated as an error.
func TestEnsureFirewallRule_FindError(t *testing.T) {
	mock := &mockROS{findRuleErr: errors.New("timeout")}
	mgr := newTestManager(mock, baseConfig())

	rule := ros.FirewallRule{Comment: "test-comment"}
	_, err := mgr.ensureFirewallRuleRef("ip", "filter", rule)
	if err == nil {
		t.Fatal("expected error from FindFirewallRuleByComment failure")
	}
}

// TestEnsureFirewallRule_AddError verifies that an AddFirewallRule failure
// is propagated as an error.
func TestEnsureFirewallRule_AddError(t *testing.T) {
	mock := &mockROS{addRuleErr: errors.New("out of memory")}
	mgr := newTestManager(mock, baseConfig())

	rule := ros.FirewallRule{Comment: "test-comment"}
	_, err := mgr.ensureFirewallRuleRef("ip", "filter", rule)
	if err == nil {
		t.Fatal("expected error from AddFirewallRule failure")
	}
}

// ===========================================================================
// createFirewallRules tests
// ===========================================================================

// TestCreateFirewallRules_FilterOnly verifies that enabling only the filter
// table with a single chain creates rules for both IPv4 and IPv6.
func TestCreateFirewallRules_FilterOnly(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// IPv4 input + IPv4 counting + IPv6 input + IPv6 counting = 4 rules
	if len(mock.addRuleCalls) != 4 {
		t.Errorf("expected 4 rule creations (ipv4+ipv6 input+counting), got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_FilterWithOutput verifies that enabling block_output
// doubles the number of filter rules (input + output per proto).
func TestCreateFirewallRules_FilterWithOutput(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// IPv4 input + counting + IPv4 output + IPv6 input + counting + IPv6 output = 6
	if len(mock.addRuleCalls) != 6 {
		t.Errorf("expected 6 rule creations, got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_RawOnly verifies that enabling only the raw table
// creates rules for both protocol families.
func TestCreateFirewallRules_RawOnly(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// IPv4 prerouting + counting + IPv6 prerouting + counting = 4
	if len(mock.addRuleCalls) != 4 {
		t.Errorf("expected 4 rule creations, got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_FilterAndRaw verifies that enabling both filter and
// raw tables creates the combined set of rules.
func TestCreateFirewallRules_FilterAndRaw(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// (filter input + counting + raw prerouting + counting) × 2 protos = 8
	if len(mock.addRuleCalls) != 8 {
		t.Errorf("expected 8 rule creations (filter+raw × ipv4+ipv6 with counting), got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_WithInterface verifies that the block_input.interface
// config option is propagated to all input rules as in-interface.
func TestCreateFirewallRules_WithInterface(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockInput.Interface = "ether1"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, call := range mock.addRuleCalls {
		if call.Rule.InInterface != "ether1" {
			t.Errorf("expected in-interface ether1, got %q", call.Rule.InInterface)
		}
	}
}

// TestCreateFirewallRules_WithInterfaceList verifies that the
// block_input.interface_list config option is propagated to all input rules.
func TestCreateFirewallRules_WithInterfaceList(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockInput.InterfaceList = "WAN"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, call := range mock.addRuleCalls {
		if call.Rule.InInterfaceList != "WAN" {
			t.Errorf("expected in-interface-list WAN, got %q", call.Rule.InInterfaceList)
		}
	}
}

// TestCreateFirewallRules_TopPlacement verifies that rule_placement: "top"
// moves created blocks before the first existing rule.
func TestCreateFirewallRules_TopPlacement(t *testing.T) {
	mock := &mockROS{
		addRuleID:               "*R1",
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user rule"}},
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementTop}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.moveRuleCalls) == 0 {
		t.Fatal("expected top placement to move created rules")
	}
	for _, call := range mock.moveRuleCalls {
		if call.BeforeID != "*U1" {
			t.Errorf("expected move before *U1, got %q", call.BeforeID)
		}
	}
}

func TestCreateFirewallRules_PositionOutOfRangeAppends(t *testing.T) {
	position := 5
	mock := &mockROS{
		addRuleIDs:              []string{"*C1", "*D1"},
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user one"}, {ID: "*U2", Comment: "user two"}},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementPosition, Position: &position}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("expected out-of-range position to append at bottom, got moves: %#v", mock.moveRuleCalls)
	}
}

func TestCreateFirewallRules_PositionRetriesLowerRules(t *testing.T) {
	position := 0
	mock := &mockROS{
		addRuleIDs: []string{"*C1", "*D1"},
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*U1", Comment: "dynamic counter"},
			{ID: "*U2", Comment: "drop invalid"},
		},
		moveRuleErrs: []error{errors.New("cannot move before dynamic"), nil, nil},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementPosition, Position: &position}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 3 {
		t.Fatalf("expected one failed move and two retry moves, got %#v", mock.moveRuleCalls)
	}
	if mock.moveRuleCalls[0].BeforeID != "*U1" || mock.moveRuleCalls[1].BeforeID != "*U2" || mock.moveRuleCalls[2].BeforeID != "*U2" {
		t.Fatalf("unexpected retry targets: %#v", mock.moveRuleCalls)
	}
}

func TestCreateFirewallRules_AfterCommentPlacement(t *testing.T) {
	mock := &mockROS{
		addRuleIDs: []string{"*C1", "*D1"},
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*U1", Comment: "drop invalid input"},
			{ID: "*U2", Comment: "accept established"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{
		Strategy:     config.RulePlacementAfterComment,
		Comment:      "drop invalid",
		CommentMatch: config.RulePlacementMatchContains,
	}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 2 {
		t.Fatalf("expected block moved after anchor, got %#v", mock.moveRuleCalls)
	}
	for _, call := range mock.moveRuleCalls {
		if call.BeforeID != "*U2" {
			t.Fatalf("expected block inserted before rule after anchor, got %#v", mock.moveRuleCalls)
		}
	}
}

func TestCreateFirewallRules_CommentPlacementMissingAnchorUsesBottomFallback(t *testing.T) {
	mock := &mockROS{
		addRuleIDs:              []string{"*C1", "*D1"},
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "accept established"}},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{
		Strategy: config.RulePlacementBeforeComment,
		Comment:  "drop invalid",
		Fallback: config.RulePlacementBottom,
	}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("expected bottom fallback to append without moves, got %#v", mock.moveRuleCalls)
	}
}

func TestCreateFirewallRules_TableOverrideAffectsOnlySelectedTable(t *testing.T) {
	mock := &mockROS{
		addRuleIDs: []string{"*FC", "*FD", "*RC", "*RD"},
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*U1", Comment: "drop invalid"},
			{ID: "*U2", Comment: "accept established"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{
		Strategy: config.RulePlacementTop,
		Filter: &config.RulePlacementConfig{
			Strategy: config.RulePlacementAfterComment,
			Comment:  "drop invalid",
		},
		Raw: &config.RulePlacementConfig{Strategy: config.RulePlacementBottom},
	}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 2 {
		t.Fatalf("expected only filter block moves, got %#v", mock.moveRuleCalls)
	}
	for _, call := range mock.moveRuleCalls {
		if call.Mode != "filter" || call.BeforeID != "*U2" {
			t.Fatalf("unexpected table override move: %#v", mock.moveRuleCalls)
		}
	}
}

func TestCreateFirewallRules_ProtocolOverrideAffectsOnlySelectedProtocol(t *testing.T) {
	mock := &mockROS{
		addRuleID:               "*R1",
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user rule"}},
	}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Raw.Enabled = false
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementBottom}
	cfg.Firewall.IPv6.RulePlacement = &config.RulePlacementConfig{Strategy: config.RulePlacementTop}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mock.moveRuleCalls) != 2 {
		t.Fatalf("expected only IPv6 block moves, got %#v", mock.moveRuleCalls)
	}
	for _, call := range mock.moveRuleCalls {
		if call.Proto != "ipv6" || call.Mode != "filter" || call.BeforeID != "*U1" {
			t.Fatalf("unexpected protocol override move: %#v", mock.moveRuleCalls)
		}
	}
}

func TestPlacementCandidatesFiltersBouncerRulesAndErrors(t *testing.T) {
	mock := &mockROS{listFirewallRulesResult: []ros.RuleEntry{
		{ID: "*U1", Comment: "user rule"},
		{ID: "*B1", Comment: "crowdsec-bouncer:filter-input-input-v4 @cs-routeros-bouncer"},
	}}
	mgr := newTestManager(mock, baseConfig())

	candidates, err := mgr.placementCandidates("ip", "filter")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(candidates) != 1 || candidates[0].ID != "*U1" {
		t.Fatalf("expected only user rule candidate, got %#v", candidates)
	}

	mock.listFirewallRulesErr = errors.New("router unavailable")
	if _, listErr := mgr.placementCandidates("ip", "filter"); listErr == nil {
		t.Fatal("expected list firewall rules error")
	}
}

func TestPlaceFirewallBlockSkipsEmptyBottomAndListError(t *testing.T) {
	refs := []firewallRuleRef{{Comment: "managed", ID: "*M1"}}

	position := 0
	mock := &mockROS{listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user"}}}
	cfg := baseConfig()
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementPosition, Position: &position}
	mgr := newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", nil)
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("empty refs should not move rules, got %#v", mock.moveRuleCalls)
	}

	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementBottom}
	mock = &mockROS{listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user"}}}
	mgr = newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", refs)
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("bottom placement should not move rules, got %#v", mock.moveRuleCalls)
	}

	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementTop}
	mock = &mockROS{listFirewallRulesErr: errors.New("list failed")}
	mgr = newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", refs)
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("list error should leave block at bottom, got %#v", mock.moveRuleCalls)
	}
}

func TestPlaceFirewallBlockPositionDefaultAndAllMovesFail(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{
			{ID: "*U1", Comment: "first"},
			{ID: "*U2", Comment: "second"},
		},
		moveRuleErr: errors.New("cannot move"),
	}
	cfg := baseConfig()
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementPosition}
	mgr := newTestManager(mock, cfg)

	mgr.placeFirewallBlock("ip", "filter", "input", []firewallRuleRef{{Comment: "managed", ID: "*M1"}})
	if len(mock.moveRuleCalls) != 2 {
		t.Fatalf("expected retry across all candidates, got %#v", mock.moveRuleCalls)
	}
	if mock.moveRuleCalls[0].BeforeID != "*U1" || mock.moveRuleCalls[1].BeforeID != "*U2" {
		t.Fatalf("unexpected retry targets: %#v", mock.moveRuleCalls)
	}
}

func TestPlaceFirewallBlockBeforeCommentMoveErrorUsesDefaultTopFallback(t *testing.T) {
	mock := &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*A1", Comment: "anchor"}, {ID: "*U2", Comment: "next"}},
		moveRuleErrs:            []error{errors.New("anchor move failed"), nil},
	}
	cfg := baseConfig()
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementBeforeComment, Comment: "anchor"}
	mgr := newTestManager(mock, cfg)

	mgr.placeFirewallBlock("ip", "filter", "input", []firewallRuleRef{{Comment: "managed", ID: "*M1"}})
	if len(mock.moveRuleCalls) != 2 {
		t.Fatalf("expected failed anchor move plus fallback move, got %#v", mock.moveRuleCalls)
	}
	if mock.moveRuleCalls[0].BeforeID != "*A1" || mock.moveRuleCalls[1].BeforeID != "*A1" {
		t.Fatalf("unexpected before-comment fallback targets: %#v", mock.moveRuleCalls)
	}
}

func TestPlaceFirewallBlockAfterCommentFallbackBranches(t *testing.T) {
	refs := []firewallRuleRef{{Comment: "managed", ID: "*M1"}}
	cfg := baseConfig()
	cfg.Firewall.RulePlacement = config.RulePlacementConfig{
		Strategy: config.RulePlacementAfterComment,
		Comment:  "missing",
		Fallback: config.RulePlacementBottom,
	}
	mock := &mockROS{listFirewallRulesResult: []ros.RuleEntry{{ID: "*U1", Comment: "user"}}}
	mgr := newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", refs)
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("missing anchor with bottom fallback should not move, got %#v", mock.moveRuleCalls)
	}

	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementAfterComment, Comment: "anchor"}
	mock = &mockROS{listFirewallRulesResult: []ros.RuleEntry{{ID: "*A1", Comment: "anchor"}}}
	mgr = newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", refs)
	if len(mock.moveRuleCalls) != 0 {
		t.Fatalf("anchor at end should append without moves, got %#v", mock.moveRuleCalls)
	}

	cfg.Firewall.RulePlacement = config.RulePlacementConfig{Strategy: config.RulePlacementAfterComment, Comment: "anchor", Fallback: config.RulePlacementBottom}
	mock = &mockROS{
		listFirewallRulesResult: []ros.RuleEntry{{ID: "*A1", Comment: "anchor"}, {ID: "*U2", Comment: "next"}},
		moveRuleErr:             errors.New("after move failed"),
	}
	mgr = newTestManager(mock, cfg)
	mgr.placeFirewallBlock("ip", "filter", "input", refs)
	if len(mock.moveRuleCalls) != 1 || mock.moveRuleCalls[0].BeforeID != "*U2" {
		t.Fatalf("expected one failed after-comment move before next rule, got %#v", mock.moveRuleCalls)
	}
}

// TestCreateFirewallRules_NoneEnabled verifies that no rules are created when
// both filter and raw tables are disabled.
func TestCreateFirewallRules_NoneEnabled(t *testing.T) {
	mock := &mockROS{}
	cfg := baseConfig()
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.addRuleCalls) != 0 {
		t.Errorf("expected 0 rule creations when nothing enabled, got %d", len(mock.addRuleCalls))
	}
}

// TestCreateFirewallRules_OutputInterfaceSettings verifies that
// block_output.interface and block_output.interface_list are applied only to
// output rules (not input rules).
func TestCreateFirewallRules_OutputInterfaceSettings(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.Interface = "ether2"
	cfg.Firewall.BlockOutput.InterfaceList = "LAN"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, call := range mock.addRuleCalls {
		if call.Rule.Chain == "output" {
			if call.Rule.OutInterface != "ether2" {
				t.Errorf("expected out-interface ether2, got %q", call.Rule.OutInterface)
			}
			if call.Rule.OutInterfaceList != "LAN" {
				t.Errorf("expected out-interface-list LAN, got %q", call.Rule.OutInterfaceList)
			}
		}
	}
}

// ===========================================================================
// removeFirewallRules tests
// ===========================================================================

// TestRemoveFirewallRules verifies that all tracked rules are removed from the
// router and the ruleIDs map is cleared afterwards.
func TestRemoveFirewallRules(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())

	mgr.ruleIDs["crowdsec-bouncer:filter-input-input-v4"] = "*A1"
	mgr.ruleIDs["crowdsec-bouncer:raw-prerouting-input-v4"] = "*A2"

	mgr.removeFirewallRules()

	if len(mock.removeRuleCalls) != 2 {
		t.Fatalf("expected 2 RemoveFirewallRule calls, got %d", len(mock.removeRuleCalls))
	}

	if len(mgr.ruleIDs) != 0 {
		t.Errorf("expected ruleIDs to be cleared, got %d entries", len(mgr.ruleIDs))
	}
}

// TestRemoveFirewallRules_ErrorContinues verifies that removal errors do not
// stop the cleanup of remaining rules. All tracked rules are attempted and the
// ruleIDs map is reset regardless of errors.
func TestRemoveFirewallRules_ErrorContinues(t *testing.T) {
	mock := &mockROS{removeRuleErr: errors.New("not found")}
	mgr := newTestManager(mock, baseConfig())
	mgr.ruleIDs["crowdsec-bouncer:filter-input-input-v4"] = "*A1"
	mgr.ruleIDs["crowdsec-bouncer:raw-prerouting-input-v6"] = "*A2"

	mgr.removeFirewallRules()

	if len(mock.removeRuleCalls) != 2 {
		t.Errorf("expected 2 remove attempts despite errors, got %d", len(mock.removeRuleCalls))
	}
	if len(mgr.ruleIDs) != 0 {
		t.Errorf("ruleIDs should be cleared even after errors, got %d entries", len(mgr.ruleIDs))
	}
}

// TestRemoveFirewallRules_Empty verifies that calling removeFirewallRules with
// no tracked rules is a no-op.
func TestRemoveFirewallRules_Empty(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())

	mgr.removeFirewallRules()

	if len(mock.removeRuleCalls) != 0 {
		t.Errorf("expected 0 remove calls for empty ruleIDs, got %d", len(mock.removeRuleCalls))
	}
}

// TestRemoveFirewallRules_UnparseableComment verifies that a rule with an
// unparseable comment is skipped (not sent to RemoveFirewallRule) but the
// ruleIDs map is still reset.
func TestRemoveFirewallRules_UnparseableComment(t *testing.T) {
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.ruleIDs["invalid-comment-format"] = "*X1"
	mgr.ruleIDs["crowdsec-bouncer:filter-input-input-v4"] = "*A1"

	mgr.removeFirewallRules()

	// Only the valid comment should result in a remove call
	if len(mock.removeRuleCalls) != 1 {
		t.Errorf("expected 1 remove call (skipping unparseable), got %d", len(mock.removeRuleCalls))
	}
	if len(mgr.ruleIDs) != 0 {
		t.Errorf("ruleIDs should be cleared, got %d entries", len(mgr.ruleIDs))
	}
}

// ===========================================================================
// reconcileAddresses tests
// ===========================================================================

// TestReconcileAddresses_Empty verifies that nil decisions with an empty router
// list results in no bulk-add or remove calls.
func TestReconcileAddresses_Empty(t *testing.T) {
	mock := &mockROS{listAddresses: []ros.AddressEntry{}}
	mgr := newTestManager(mock, baseConfig())

	mgr.reconcileAddresses(context.Background(), nil)

	if len(mock.bulkAddCalls) != 0 {
		t.Error("expected no bulk add calls for nil decisions")
	}
}

// TestReconcileAddresses_AddOnly verifies that when the router list is empty
// and there are CrowdSec decisions, all addresses are bulk-added.
func TestReconcileAddresses_AddOnly(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{},
		bulkAddCount:  2,
	}
	mgr := newTestManager(mock, baseConfig())

	decisions := []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: 3600 * time.Second, Origin: "cscli"},
		{Proto: "ip", Value: "10.0.0.2", Duration: 3600 * time.Second, Origin: "cscli"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	if len(mock.bulkAddCalls) != 1 {
		t.Fatalf("expected 1 BulkAddAddresses call for IPv4, got %d", len(mock.bulkAddCalls))
	}
	if len(mock.bulkAddCalls[0].Entries) != 2 {
		t.Errorf("expected 2 entries to add, got %d", len(mock.bulkAddCalls[0].Entries))
	}
}

// TestReconcileAddresses_RemoveOnly verifies that addresses on the router that
// are NOT in the CrowdSec decision list are removed during reconciliation.
// Uses IPv4-only config to keep assertions simple.
func TestReconcileAddresses_RemoveOnly(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.99", Comment: "crowdsec-bouncer|old"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{})

	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected 1 RemoveAddress call, got %d", len(mock.removeAddressCalls))
	}
	if mock.removeAddressCalls[0].ID != "*1" {
		t.Errorf("expected remove ID *1, got %s", mock.removeAddressCalls[0].ID)
	}
}

// TestReconcileAddresses_ListError verifies that a ListAddresses error is
// handled gracefully: no bulk-add is attempted and the proto is skipped.
func TestReconcileAddresses_ListError(t *testing.T) {
	mock := &mockROS{listAddressesErr: errors.New("connection reset")}
	mgr := newTestManager(mock, baseConfig())

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1"},
	})

	if len(mock.bulkAddCalls) != 0 {
		t.Error("should not attempt bulk add after list error")
	}
}

// TestReconcileAddresses_MixedAddRemove verifies the core reconcile logic:
// addresses that should exist are added, and stale addresses are removed.
// Uses IPv4-only config to keep assertions simple.
func TestReconcileAddresses_MixedAddRemove(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|keep"},
			{ID: "*2", Address: "10.0.0.99", Comment: "crowdsec-bouncer|stale"},
		},
		bulkAddCount: 1,
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Origin: "cscli"}, // Already exists
		{Proto: "ip", Value: "10.0.0.2", Origin: "cscli"}, // New → add
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	if len(mock.bulkAddCalls) != 1 {
		t.Fatalf("expected 1 BulkAdd call, got %d", len(mock.bulkAddCalls))
	}
	if len(mock.bulkAddCalls[0].Entries) != 1 {
		t.Errorf("expected 1 entry to add (10.0.0.2), got %d", len(mock.bulkAddCalls[0].Entries))
	}
	if len(mock.removeAddressCalls) != 1 {
		t.Fatalf("expected 1 RemoveAddress call (10.0.0.99), got %d", len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_PopulatesCache verifies that the address cache is
// populated with both existing router addresses and newly added addresses
// after reconciliation.
func TestReconcileAddresses_PopulatesCache(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|existing"},
		},
		bulkAddCount: 1,
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	decisions := []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Origin: "cscli"},
		{Proto: "ip", Value: "10.0.0.2", Origin: "cscli"},
	}

	mgr.reconcileAddresses(context.Background(), decisions)

	mgr.cacheMu.RLock()
	_, has1 := mgr.addressCache["10.0.0.1"]
	_, has2 := mgr.addressCache["10.0.0.2"]
	mgr.cacheMu.RUnlock()

	if !has1 {
		t.Error("expected existing address 10.0.0.1 in cache")
	}
	if !has2 {
		t.Error("expected newly added address 10.0.0.2 in cache")
	}
}

// TestReconcileAddresses_LeavesForeignEntries verifies that an address held by
// an entry with a foreign comment is neither added again (AddAddress would
// rewrite the entry's comment and timeout and so take it over), nor removed,
// nor cached, and that the listing asks for every entry of the list.
func TestReconcileAddresses_LeavesForeignEntries(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|existing"},
			{ID: "*2", Address: "10.0.0.2", Comment: "blocked by hand"},
			// another bouncer whose prefix merely starts with ours
			{ID: "*4", Address: "10.0.0.4", Comment: "crowdsec-bouncer-site2|cscli"},
		},
		bulkAddCount: 1,
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Origin: "cscli"},
		{Proto: "ip", Value: "10.0.0.2", Origin: "cscli"},
		{Proto: "ip", Value: "10.0.0.3", Origin: "cscli"},
	})

	if mock.listAddressesPrefix != "" {
		t.Errorf("expected the whole list, got prefix %q", mock.listAddressesPrefix)
	}
	if len(mock.bulkAddCalls) != 1 || len(mock.bulkAddCalls[0].Entries) != 1 || mock.bulkAddCalls[0].Entries[0].Address != "10.0.0.3" {
		t.Fatalf("expected only 10.0.0.3 to be added, got %+v", mock.bulkAddCalls)
	}
	if len(mock.removeAddressCalls) != 0 {
		t.Errorf("expected no removal, got %+v", mock.removeAddressCalls)
	}
	mgr.cacheMu.RLock()
	_, hasForeign := mgr.addressCache["10.0.0.2"]
	mgr.cacheMu.RUnlock()
	if hasForeign {
		t.Error("expected the foreign address to stay out of the cache")
	}
}

// TestReconcileAddresses_PurgesStaleCacheEntries verifies that reconciliation
// removes local cache entries that are no longer present on the router.
func TestReconcileAddresses_PurgesStaleCacheEntries(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Comment: "crowdsec-bouncer|existing"},
		},
	}
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	mgr := newTestManager(mock, cfg)
	mgr.cacheMu.Lock()
	mgr.addressCache["10.0.0.1"] = ""
	mgr.addressCache["10.0.0.99"] = ""
	mgr.cacheMu.Unlock()

	mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Origin: "cscli"},
	})

	mgr.cacheMu.RLock()
	_, hasCurrent := mgr.addressCache["10.0.0.1"]
	_, hasStale := mgr.addressCache["10.0.0.99"]
	mgr.cacheMu.RUnlock()

	if !hasCurrent {
		t.Error("expected current router address to stay in cache")
	}
	if hasStale {
		t.Error("expected stale address to be purged from cache")
	}
}

// ===========================================================================
// getAddressListName tests
// ===========================================================================

// TestGetAddressListName verifies the protocol-to-list-name mapping for both
// IPv4 and IPv6.
func TestGetAddressListName(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())

	if got := mgr.getAddressListName("ip"); got != "crowdsec-banned" {
		t.Errorf("expected crowdsec-banned for ip, got %s", got)
	}
	if got := mgr.getAddressListName("ipv6"); got != "crowdsec6-banned" {
		t.Errorf("expected crowdsec6-banned for ipv6, got %s", got)
	}
}

// ===========================================================================
// Feature 1: Output passthrough tests
// ===========================================================================

// TestCreateFirewallRules_OutputPassthroughV4IP verifies that when block_output
// is enabled with a single IPv4 passthrough IP, the output rule includes a
// negated src-address for that IP.
func TestCreateFirewallRules_OutputPassthroughV4IP(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV4 = "10.0.0.5"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Find the IPv4 output rule
	for _, c := range mock.addRuleCalls {
		if c.Proto == "ip" && c.Rule.DstAddressList != "" {
			if c.Rule.SrcAddress != "!10.0.0.5" {
				t.Errorf("expected SrcAddress=!10.0.0.5 on IPv4 output rule, got %q", c.Rule.SrcAddress)
			}
			return
		}
	}
	t.Error("IPv4 output rule not found")
}

// TestCreateFirewallRules_OutputPassthroughV4List verifies that when both
// PassthroughV4 (single IP) and PassthroughV4List (address list) are configured,
// the address list takes precedence and the single IP is ignored.
func TestCreateFirewallRules_OutputPassthroughV4List(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV4 = "10.0.0.5"       // should be ignored
	cfg.Firewall.BlockOutput.PassthroughV4List = "whitelist4" // takes precedence
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Proto == "ip" && c.Rule.DstAddressList != "" {
			if c.Rule.SrcAddressList != "!whitelist4" {
				t.Errorf("expected SrcAddressList=!whitelist4 (list takes precedence), got %q", c.Rule.SrcAddressList)
			}
			if c.Rule.SrcAddress != "" {
				t.Errorf("expected empty SrcAddress when list is set, got %q", c.Rule.SrcAddress)
			}
			return
		}
	}
	t.Error("IPv4 output rule not found")
}

// TestCreateFirewallRules_OutputPassthroughV6 verifies that when block_output is
// enabled with an IPv6 passthrough address list, the output rule includes a
// negated src-address-list for that list.
func TestCreateFirewallRules_OutputPassthroughV6(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV6List = "whitelist6"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Proto == "ipv6" && c.Rule.DstAddressList != "" {
			if c.Rule.SrcAddressList != "!whitelist6" {
				t.Errorf("expected SrcAddressList=!whitelist6 on IPv6 output, got %q", c.Rule.SrcAddressList)
			}
			return
		}
	}
	t.Error("IPv6 output rule not found")
}

// TestCreateFirewallRules_OutputPassthroughV6IP verifies that when block_output
// is enabled with a single IPv6 passthrough IP (no list), the output rule
// includes a negated src-address for that IP.
func TestCreateFirewallRules_OutputPassthroughV6IP(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV6 = "2001:db8::1"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Proto == "ipv6" && c.Rule.DstAddressList != "" {
			if c.Rule.SrcAddress != "!2001:db8::1" {
				t.Errorf("expected SrcAddress=!2001:db8::1 on IPv6 output, got %q", c.Rule.SrcAddress)
			}
			if c.Rule.SrcAddressList != "" {
				t.Errorf("expected empty SrcAddressList when PassthroughV6 (single IP) is set, got %q", c.Rule.SrcAddressList)
			}
			return
		}
	}
	t.Error("IPv6 output rule not found")
}

// TestCreateFirewallRules_OutputPassthroughV6ListPrecedence verifies that when
// both PassthroughV6 (single IP) and PassthroughV6List are configured, the
// address list takes precedence and the single IP is ignored.
func TestCreateFirewallRules_OutputPassthroughV6ListPrecedence(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.PassthroughV6 = "2001:db8::1"
	cfg.Firewall.BlockOutput.PassthroughV6List = "whitelist6"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Proto == "ipv6" && c.Rule.DstAddressList != "" {
			if c.Rule.SrcAddressList != "!whitelist6" {
				t.Errorf("expected SrcAddressList=!whitelist6, got %q", c.Rule.SrcAddressList)
			}
			if c.Rule.SrcAddress != "" {
				t.Errorf("expected empty SrcAddress when list precedence applies, got %q", c.Rule.SrcAddress)
			}
			return
		}
	}
	t.Error("IPv6 output rule not found")
}

// TestCreateFirewallRules_ConnectionState verifies that when connection_state is
// configured, all non-passthrough filter rules include the connection-state
// parameter in the generated firewall rules.
func TestCreateFirewallRules_ConnectionState(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Filter.ConnectionState = "new,invalid"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.Action == "passthrough" {
			continue // counting rules don't filter by connection-state
		}
		if c.Rule.ConnectionState != "new,invalid" {
			t.Errorf("expected connection-state=new,invalid, got %q", c.Rule.ConnectionState)
		}
	}
}

// TestCreateFirewallRules_ConnectionStateNotOnRaw verifies that connection-state
// is never applied to raw table rules, even when filter.connection_state is
// configured, because the raw table processes packets before connection tracking.
func TestCreateFirewallRules_ConnectionStateNotOnRaw(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	cfg.Firewall.Filter.ConnectionState = "new" // should NOT appear on raw rules
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.ConnectionState != "" {
			t.Errorf("raw rules must not have connection-state, got %q", c.Rule.ConnectionState)
		}
	}
}

// ===========================================================================
// Feature 3: Hierarchical log-prefix tests
// ===========================================================================

// TestCreateFirewallRules_LogPrefixGlobal verifies that when only a global
// log_prefix is configured, all non-counting firewall rules inherit the global
// log prefix value.
func TestCreateFirewallRules_LogPrefixGlobal(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.LogPrefix = "global-prefix"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.Action == "passthrough" {
			continue // counting rules don't use log-prefix
		}
		if c.Rule.LogPrefix != "global-prefix" {
			t.Errorf("expected global log-prefix, got %q", c.Rule.LogPrefix)
		}
	}
}

// TestCreateFirewallRules_LogPrefixPerType verifies that per-type log_prefix
// overrides (filter, raw, output) take precedence over the global log_prefix
// for their respective rule types.
func TestCreateFirewallRules_LogPrefixPerType(t *testing.T) { // NOSONAR: scenario assertions intentionally stay together.
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.LogPrefix = "global"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Filter.LogPrefix = "filter-prefix"
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	cfg.Firewall.Raw.LogPrefix = "raw-prefix"
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.LogPrefix = "output-prefix"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.Action == "passthrough" {
			continue // counting rules don't use log-prefix
		}
		switch c.Mode {
		case "filter":
			if c.Rule.DstAddressList != "" {
				// output rule
				if c.Rule.LogPrefix != "output-prefix" {
					t.Errorf("output rule: expected output-prefix, got %q", c.Rule.LogPrefix)
				}
			} else {
				// input rule
				if c.Rule.LogPrefix != "filter-prefix" {
					t.Errorf("filter input rule: expected filter-prefix, got %q", c.Rule.LogPrefix)
				}
			}
		case "raw":
			if c.Rule.LogPrefix != "raw-prefix" {
				t.Errorf("raw rule: expected raw-prefix, got %q", c.Rule.LogPrefix)
			}
		}
	}
}

// ===========================================================================
// Feature 4: Input whitelist tests
// ===========================================================================

// TestCreateFirewallRules_InputWhitelist verifies that when an input whitelist
// address list is configured, accept rules are created before the deny rules to
// allow traffic from trusted hosts through the CrowdSec blocklist.
func TestCreateFirewallRules_InputWhitelist(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockInput.Whitelist = "trusted-hosts"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should create: whitelist-accept-v4, counting-v4, drop-v4, whitelist-accept-v6, counting-v6, drop-v6 = 6 rules
	if len(mock.addRuleCalls) != 6 {
		t.Fatalf("expected 6 rules (2 whitelist + 2 drop + 2 counting), got %d", len(mock.addRuleCalls))
	}

	// First rule should be the whitelist accept
	first := mock.addRuleCalls[0]
	if first.Rule.Action != "accept" {
		t.Errorf("first rule should be accept (whitelist), got %q", first.Rule.Action)
	}
	if first.Rule.SrcAddressList != "trusted-hosts" {
		t.Errorf("whitelist rule should have src-address-list=trusted-hosts, got %q", first.Rule.SrcAddressList)
	}

	// The input block should keep the deny rule after whitelist/counting.
	third := mock.addRuleCalls[2]
	if third.Rule.Action != "drop" {
		t.Errorf("third rule should be drop, got %q", third.Rule.Action)
	}
}

// TestCreateFirewallRules_InputWhitelistWithRaw verifies that input whitelist
// rules also work with the raw table and that raw whitelist rules do not include
// a connection-state parameter.
func TestCreateFirewallRules_InputWhitelistWithRaw(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	cfg.Firewall.BlockInput.Whitelist = "trusted-hosts"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Whitelist also applies to raw rules: 6 rules total (2 whitelist + 2 drop + 2 counting)
	if len(mock.addRuleCalls) != 6 {
		t.Fatalf("expected 6 rules (2 whitelist + 2 raw drop + 2 counting), got %d", len(mock.addRuleCalls))
	}

	// First raw whitelist should NOT have connection-state
	first := mock.addRuleCalls[0]
	if first.Rule.ConnectionState != "" {
		t.Errorf("raw whitelist rule should not have connection-state, got %q", first.Rule.ConnectionState)
	}
}

// ===========================================================================
// Feature 5: reject-with tests
// ===========================================================================

// TestCreateFirewallRules_RejectWith verifies that when deny_action is "reject"
// and reject_with is set, every reject rule carries it in its family's own
// vocabulary: the configured value on IPv4, the IPv6 equivalent on IPv6.
func TestCreateFirewallRules_RejectWith(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-host-unreachable"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.InterfaceList = "WAN"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := map[string]string{"ip": "icmp-host-unreachable", "ipv6": "icmp-address-unreachable"}
	seen := map[string]int{}
	for _, c := range mock.addRuleCalls {
		if c.Rule.Action != "reject" {
			continue
		}
		seen[c.Proto]++
		if c.Rule.RejectWith != want[c.Proto] {
			t.Errorf("%s %s rule: expected reject-with=%s, got %q", c.Proto, c.Rule.Chain, want[c.Proto], c.Rule.RejectWith)
		}
	}
	if seen["ip"] != 2 || seen["ipv6"] != 2 {
		t.Fatalf("expected an input and an output reject rule per family, got %v", seen)
	}
}

// TestCreateFirewallRules_RejectWithNotOnAccept verifies that reject-with is
// never applied to accept rules (whitelist rules), even when deny_action is
// "reject" and a whitelist is configured alongside reject-with.
func TestCreateFirewallRules_RejectWithNotOnAccept(t *testing.T) {
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-admin-prohibited"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.BlockInput.Whitelist = "trusted"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Rule.Action == "accept" && c.Rule.RejectWith != "" {
			t.Errorf("accept rules must not have reject-with, got %q", c.Rule.RejectWith)
		}
	}
}

// TestCreateFirewallRules_RawForcesDropOnReject verifies that raw rules always
// use action=drop even when DenyAction is "reject", because the RouterOS raw
// table does not support the reject action or reject-with parameter.
func TestCreateFirewallRules_RawForcesDropOnReject(t *testing.T) { // NOSONAR: scenario assertions intentionally stay together.
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-admin-prohibited"
	cfg.Firewall.Filter.Enabled = false
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, c := range mock.addRuleCalls {
		if c.Mode == "raw" {
			if c.Rule.Action == "passthrough" {
				continue // counting rules are expected to be passthrough
			}
			if c.Rule.Action == "reject" {
				t.Errorf("raw rules must not use action=reject, got %q", c.Rule.Action)
			}
			if c.Rule.Action != "drop" {
				t.Errorf("raw rules should force action=drop, got %q", c.Rule.Action)
			}
			if c.Rule.RejectWith != "" {
				t.Errorf("raw rules must not have reject-with, got %q", c.Rule.RejectWith)
			}
		}
	}
}

// TestCreateFirewallRules_FilterRejectRawDrop verifies that when both filter
// and raw are enabled with deny_action=reject, filter rules use reject while
// raw rules are forced to drop.
func TestCreateFirewallRules_FilterRejectRawDrop(t *testing.T) { // NOSONAR: scenario assertions intentionally stay together.
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-admin-prohibited"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Raw.Enabled = true
	cfg.Firewall.Raw.Chains = []string{"prerouting"}
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var filterReject, rawDrop bool
	for _, c := range mock.addRuleCalls {
		if c.Mode == "filter" && c.Rule.Action == "reject" && c.Rule.RejectWith == "icmp-admin-prohibited" {
			filterReject = true
		}
		if c.Mode == "raw" && c.Rule.Action == "drop" {
			rawDrop = true
		}
		if c.Mode == "raw" && c.Rule.Action == "reject" {
			t.Errorf("raw rules must not use reject action")
		}
		if c.Mode == "raw" && c.Rule.RejectWith != "" {
			t.Errorf("raw rules must not have reject-with, got %q", c.Rule.RejectWith)
		}
	}
	if !filterReject {
		t.Error("expected filter rules to use action=reject with reject-with=icmp-admin-prohibited")
	}
	if !rawDrop {
		t.Error("expected raw rules to use action=drop")
	}
}

// ===========================================================================
// resolveLogPrefix unit tests
// ===========================================================================

// TestResolveLogPrefix_Fallback verifies that resolveLogPrefix returns the
// global log_prefix for all rule types (filter, raw, output, unknown) when no
// per-type overrides are configured.
func TestResolveLogPrefix_Fallback(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.LogPrefix = "global"
	mgr := newTestManager(&mockROS{}, cfg)

	if got := mgr.resolveLogPrefix("filter"); got != "global" {
		t.Errorf("expected global fallback, got %q", got)
	}
	if got := mgr.resolveLogPrefix("raw"); got != "global" {
		t.Errorf("expected global fallback, got %q", got)
	}
	if got := mgr.resolveLogPrefix("output"); got != "global" {
		t.Errorf("expected global fallback, got %q", got)
	}
	if got := mgr.resolveLogPrefix("unknown"); got != "global" {
		t.Errorf("expected global fallback for unknown type, got %q", got)
	}
}

// TestResolveLogPrefix_Overrides verifies that per-type log_prefix values
// (filter, raw, output) override the global log_prefix when both are configured.
func TestResolveLogPrefix_Overrides(t *testing.T) {
	cfg := baseConfig()
	cfg.Firewall.LogPrefix = "global"
	cfg.Firewall.Filter.LogPrefix = "filter-only"
	cfg.Firewall.Raw.LogPrefix = "raw-only"
	cfg.Firewall.BlockOutput.LogPrefix = "output-only"
	mgr := newTestManager(&mockROS{}, cfg)

	if got := mgr.resolveLogPrefix("filter"); got != "filter-only" {
		t.Errorf("expected filter override, got %q", got)
	}
	if got := mgr.resolveLogPrefix("raw"); got != "raw-only" {
		t.Errorf("expected raw override, got %q", got)
	}
	if got := mgr.resolveLogPrefix("output"); got != "output-only" {
		t.Errorf("expected output override, got %q", got)
	}
}

// ===========================================================================
// Combined features test
// ===========================================================================

// TestCreateFirewallRules_AllFeaturesCombined is an integration-style test that
// exercises all firewall rule features simultaneously: reject-with, log-prefix,
// connection-state, input whitelist, and output passthrough (IPv4 single IP and
// IPv6 address list). It verifies the correct number of rules and spot-checks
// key properties on whitelist, reject, and output rules.
func TestCreateFirewallRules_AllFeaturesCombined(t *testing.T) { // NOSONAR: scenario assertions intentionally stay together.
	mock := &mockROS{addRuleID: "*R1"}
	cfg := baseConfig()
	cfg.Firewall.DenyAction = "reject"
	cfg.Firewall.RejectWith = "icmp-admin-prohibited"
	cfg.Firewall.LogPrefix = "cs"
	cfg.Firewall.Filter.Enabled = true
	cfg.Firewall.Filter.Chains = []string{"input"}
	cfg.Firewall.Filter.LogPrefix = "cs-filter"
	cfg.Firewall.Filter.ConnectionState = "new"
	cfg.Firewall.BlockInput.Whitelist = "trusted"
	cfg.Firewall.BlockOutput.Enabled = true
	cfg.Firewall.BlockOutput.LogPrefix = "cs-output"
	cfg.Firewall.BlockOutput.PassthroughV4 = "192.168.1.100"
	cfg.Firewall.BlockOutput.PassthroughV6List = "v6-bypass"
	mgr := newTestManager(mock, cfg)

	if err := mgr.createFirewallRules(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Expected: per proto: whitelist-accept + counting + reject-input + reject-output = 4
	// For 2 protos: 8 rules total
	if len(mock.addRuleCalls) != 8 {
		t.Fatalf("expected 8 rules, got %d", len(mock.addRuleCalls))
	}

	// Verify connection-state on whitelist accept rule (filter)
	wl := mock.addRuleCalls[0]
	if wl.Rule.ConnectionState != "new" {
		t.Errorf("whitelist rule should inherit connection-state, got %q", wl.Rule.ConnectionState)
	}

	// Verify reject-with on input reject rule
	var inputRule *addRuleCall
	for i := range mock.addRuleCalls {
		if mock.addRuleCalls[i].Proto == "ip" && mock.addRuleCalls[i].Rule.Action == "reject" && mock.addRuleCalls[i].Rule.SrcAddressList != "" {
			inputRule = &mock.addRuleCalls[i]
			break
		}
	}
	if inputRule == nil {
		t.Fatal("input reject rule not found")
	}
	if inputRule.Rule.RejectWith != "icmp-admin-prohibited" {
		t.Errorf("input reject rule should have reject-with, got %q", inputRule.Rule.RejectWith)
	}

	// Verify IPv4 output passthrough
	var v4out *addRuleCall
	for i := range mock.addRuleCalls {
		if mock.addRuleCalls[i].Proto == "ip" && mock.addRuleCalls[i].Rule.DstAddressList != "" {
			v4out = &mock.addRuleCalls[i]
			break
		}
	}
	if v4out == nil {
		t.Fatal("IPv4 output rule not found")
	}
	if v4out.Rule.SrcAddress != "!192.168.1.100" {
		t.Errorf("expected SrcAddress=!192.168.1.100 on v4 output, got %q", v4out.Rule.SrcAddress)
	}
	if v4out.Rule.LogPrefix != "cs-output" {
		t.Errorf("expected output log prefix, got %q", v4out.Rule.LogPrefix)
	}

	// Verify IPv6 output passthrough (list)
	var v6out *addRuleCall
	for i := range mock.addRuleCalls {
		if mock.addRuleCalls[i].Proto == "ipv6" && mock.addRuleCalls[i].Rule.DstAddressList != "" {
			v6out = &mock.addRuleCalls[i]
			break
		}
	}
	if v6out == nil {
		t.Fatal("IPv6 output rule not found")
	}
	if v6out.Rule.SrcAddressList != "!v6-bypass" {
		t.Errorf("expected SrcAddressList=!v6-bypass on v6 output, got %q", v6out.Rule.SrcAddressList)
	}
}

// fakePacer records how the manager waits on its pacer.
type fakePacer struct {
	mu        sync.Mutex
	entries   int
	entryErr  error
	waitCalls int
	waitMost  []time.Duration
	waitFunc  func(ctx context.Context) error
	waitedSeq []time.Duration // successive Waited answers; the last repeats
	rests     int
	entryFunc func(ctx context.Context) error // called by Entry when set
}

func (f *fakePacer) Rest() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rests++
}

func (f *fakePacer) restCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rests
}

func (f *fakePacer) Entry(ctx context.Context) (func(), error) {
	f.mu.Lock()
	f.entries++
	fn, err := f.entryFunc, f.entryErr
	f.mu.Unlock()
	if fn != nil {
		if fnErr := fn(ctx); fnErr != nil {
			return func() {}, fnErr
		}
	}
	return func() {}, err
}

func (f *fakePacer) waitCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waitCalls
}

func (f *fakePacer) WaitCalm(ctx context.Context, most time.Duration) error {
	f.mu.Lock()
	f.waitCalls++
	f.waitMost = append(f.waitMost, most)
	fn := f.waitFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}

func (f *fakePacer) Waited() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.waitedSeq) == 0 {
		return 0
	}
	v := f.waitedSeq[0]
	if len(f.waitedSeq) > 1 {
		f.waitedSeq = f.waitedSeq[1:]
	}
	return v
}

// syncBuffer is a bytes.Buffer safe for the loggers of several goroutines:
// the decision loop and the pass beside it log at the same time.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
