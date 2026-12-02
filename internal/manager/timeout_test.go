package manager

import (
	"context"
	"testing"
	"time"

	"github.com/jmrplens/cs-routeros-bouncer/internal/config"
	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// ipv4OnlyConfig is baseConfig without IPv6: the mock lists the same entries
// for both protocols.
func ipv4OnlyConfig() config.Config {
	cfg := baseConfig()
	cfg.Firewall.IPv6.Enabled = false
	return cfg
}

// timeoutWithin fails t unless the RouterOS timeout s is within [lo, hi].
func timeoutWithin(t *testing.T, s string, lo, hi time.Duration) {
	t.Helper()
	got := time.Duration(ros.ParseMikroTikUptime(s) * float64(time.Second))
	if got < lo || got > hi {
		t.Fatalf("timeout %q (%v) not within [%v, %v]", s, got, lo, hi)
	}
}

// TestDesiredAddressMap_KeepsLongestDecision verifies that an address with
// several active decisions is expected with the one that lasts longest,
// whatever order the snapshot lists them in: the entry's timeout comes from
// it, and a shorter one leaves the address unblocked once it runs out while
// the longer decision is still active.
func TestDesiredAddressMap_KeepsLongestDecision(t *testing.T) {
	day := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour, Scenario: "honeypot"}
	week := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour, Scenario: "ports-scan"}
	forever := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 0, Scenario: "manual"}

	for name, tc := range map[string]struct {
		decisions []*crowdsec.Decision
		want      *crowdsec.Decision
	}{
		"longest last":     {[]*crowdsec.Decision{day, week}, week},
		"longest first":    {[]*crowdsec.Decision{week, day}, week},
		"no duration wins": {[]*crowdsec.Decision{week, forever, day}, forever},
	} {
		t.Run(name, func(t *testing.T) {
			got := desiredAddressMap("ip", tc.decisions)["10.0.0.1"]
			if got != tc.want {
				t.Fatalf("expected the %s decision, got %+v", tc.want.Scenario, got)
			}
		})
	}
}

// TestReconcileAddresses_ExtendsShortEntry verifies that a pass extends, by
// id, an entry whose remaining timeout is shorter than its longest active
// decision, and leaves alone one that is about as long, one without a
// timeout, and one the decision would shorten.
func TestReconcileAddresses_ExtendsShortEntry(t *testing.T) {
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "23h", Comment: "crowdsec-bouncer|a"},
		{ID: "*2", Address: "10.0.0.2", Timeout: "6d23h59m30s", Comment: "crowdsec-bouncer|b"},
		{ID: "*3", Address: "10.0.0.3", Timeout: "", Comment: "crowdsec-bouncer|c"},
		{ID: "*4", Address: "10.0.0.4", Timeout: "10d", Comment: "crowdsec-bouncer|d"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	week := 7 * 24 * time.Hour
	decisions := []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour},
		{Proto: "ip", Value: "10.0.0.1", Duration: week},
		{Proto: "ip", Value: "10.0.0.2", Duration: week},
		{Proto: "ip", Value: "10.0.0.3", Duration: week},
		{Proto: "ip", Value: "10.0.0.4", Duration: week},
	}

	if err := mgr.reconcileAddresses(context.Background(), decisions); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected one timeout update, got %+v", mock.updateTimeoutCalls)
	}
	call := mock.updateTimeoutCalls[0]
	if call.Proto != "ip" || call.ID != "*1" {
		t.Fatalf("expected *1 extended, got %+v", call)
	}
	timeoutWithin(t, call.Timeout, week-5*time.Second, week)
	if len(mock.bulkAddCalls) != 0 || len(mock.removeAddressCalls) != 0 {
		t.Fatalf("expected no adds or removals, got %d adds, %d removals", len(mock.bulkAddCalls), len(mock.removeAddressCalls))
	}
}

// TestReconcileAddresses_CappedDecisionNotChurned verifies that a decision
// longer than RouterOS keeps (MaxTimeout) does not extend its capped entry on
// every pass: only once the entry has lost a day to the cap.
func TestReconcileAddresses_CappedDecisionNotChurned(t *testing.T) {
	long := []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Duration: 400 * 24 * time.Hour}}

	fresh := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: ros.DurationToMikroTik(ros.MaxTimeout - 2*time.Hour), Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(fresh, ipv4OnlyConfig())
	if err := mgr.reconcileAddresses(context.Background(), long); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(fresh.updateTimeoutCalls) != 0 {
		t.Fatalf("expected no update within a day of the cap, got %+v", fresh.updateTimeoutCalls)
	}

	aged := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: ros.DurationToMikroTik(ros.MaxTimeout - 2*24*time.Hour), Comment: "crowdsec-bouncer|a"},
	}}
	mgr = newTestManager(aged, ipv4OnlyConfig())
	if err := mgr.reconcileAddresses(context.Background(), long); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(aged.updateTimeoutCalls) != 1 {
		t.Fatalf("expected the capped entry refreshed, got %+v", aged.updateTimeoutCalls)
	}
	timeoutWithin(t, aged.updateTimeoutCalls[0].Timeout, ros.MaxTimeout-time.Second, ros.MaxTimeout)
}

// TestReconcileAddresses_ExtendGoneEntryForgotten verifies that an entry that
// vanished before its extension (it expired, or was removed by hand) leaves
// the cache, so a live ban adds it again instead of skipping it.
func TestReconcileAddresses_ExtendGoneEntryForgotten(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Timeout: "1s", Comment: "crowdsec-bouncer|a"},
		},
		updateTimeoutErr: ros.ErrNotFound,
	}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	decisions := []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour}}

	if err := mgr.reconcileAddresses(context.Background(), decisions); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, known := mgr.knownAddress("10.0.0.1"); known {
		t.Fatal("expected the vanished entry to leave the cache")
	}
}

// TestHandleBan_CachedLongerDecisionExtends verifies that a live ban for an
// address already on the router extends its entry, by the cached id, when the
// new decision outlasts what the entry was given, and writes nothing when it
// does not.
func TestHandleBan_CachedLongerDecisionExtends(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(24*time.Hour))

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 12 * time.Hour})
	if len(mock.updateTimeoutCalls) != 0 || len(mock.addAddressCalls) != 0 {
		t.Fatalf("a shorter decision must write nothing, got %d updates, %d adds", len(mock.updateTimeoutCalls), len(mock.addAddressCalls))
	}

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour})
	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected one timeout update, got %+v", mock.updateTimeoutCalls)
	}
	if got := mock.updateTimeoutCalls[0]; got.ID != "*5" || got.Timeout != "7d" {
		t.Fatalf("expected *5 set to 7d, got %+v", got)
	}

	// The cache now knows the longer end: the same decision again is a no-op.
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour})
	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected no second update, got %+v", mock.updateTimeoutCalls)
	}
}

// TestHandleBan_CachedWithoutIDExtendsThroughAdd verifies that a longer live
// ban for a cached address whose id is unknown (a bulk script add) goes
// through AddAddress, which refreshes the entry the router already holds.
func TestHandleBan_CachedWithoutIDExtendsThroughAdd(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{addAddressID: "*9"}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "", now.Add(time.Hour))

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour})

	if len(mock.addAddressCalls) != 1 || mock.addAddressCalls[0].Timeout != "1d" {
		t.Fatalf("expected one AddAddress with 1d, got %+v", mock.addAddressCalls)
	}
	if id, _ := mgr.knownAddress("10.0.0.1"); id != "*9" {
		t.Fatalf("expected the id AddAddress returned cached, got %q", id)
	}
}

// TestHandleBan_CachedExtendGoneEntryAddsAgain verifies that when the entry
// to extend is gone from the router, the ban adds it again.
func TestHandleBan_CachedExtendGoneEntryAddsAgain(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{addAddressID: "*9", updateTimeoutErr: ros.ErrNotFound}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Hour))

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour})

	if len(mock.updateTimeoutCalls) != 1 || len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected an update then an add, got %d updates, %d adds", len(mock.updateTimeoutCalls), len(mock.addAddressCalls))
	}
	if id, _ := mgr.knownAddress("10.0.0.1"); id != "*9" {
		t.Fatalf("expected the new id cached, got %q", id)
	}
}

// TestReconcileThenLiveBan_ListingSeedsEnds verifies the listing tells the
// cache when each entry ends, so a longer live ban after a pass extends the
// entry without waiting for the next pass.
func TestReconcileThenLiveBan_ListingSeedsEnds(t *testing.T) {
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "1d", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(mock.updateTimeoutCalls) != 0 {
		t.Fatalf("expected no update from the pass, got %+v", mock.updateTimeoutCalls)
	}

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 3 * 24 * time.Hour})

	if len(mock.updateTimeoutCalls) != 1 || mock.updateTimeoutCalls[0].ID != "*1" {
		t.Fatalf("expected *1 extended by the live ban, got %+v", mock.updateTimeoutCalls)
	}
}

// TestReconcile_DoesNotShortenLiveExtension verifies that a pass does not
// write its (shorter) extension over the one a live ban made after the pass
// read the list: the entry would then run out while the live decision lasts.
func TestReconcile_DoesNotShortenLiveExtension(t *testing.T) {
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "1h", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	month := 30 * 24 * time.Hour
	var once bool
	mgr.pacer = &fakePacer{entryFunc: func(context.Context) error {
		if !once {
			once = true
			mgr.liveBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: month})
		}
		return nil
	}}
	mgr.beginPass()

	week := []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour}}
	if err := mgr.reconcileAddresses(context.Background(), week); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected only the live extension, got %+v", mock.updateTimeoutCalls)
	}
	timeoutWithin(t, mock.updateTimeoutCalls[0].Timeout, month-5*time.Second, month)
}

// TestReconcile_ExtendGoneForgetsOnlyThatEntry verifies that an extension
// that finds its entry gone forgets the address only while the cache still
// names that entry: the live path may have added it again under a new id.
func TestReconcile_ExtendGoneForgetsOnlyThatEntry(t *testing.T) {
	mock := &mockROS{
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Timeout: "1h", Comment: "crowdsec-bouncer|a"},
		},
		updateTimeoutErr: ros.ErrNotFound,
	}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	var once bool
	mgr.pacer = &fakePacer{entryFunc: func(context.Context) error {
		if !once {
			once = true
			// Unbanned and banned again during the pass: a new entry.
			mgr.cacheAddressUntil("10.0.0.1", "*2", time.Time{})
		}
		return nil
	}}

	week := []*crowdsec.Decision{{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour}}
	if err := mgr.reconcileAddresses(context.Background(), week); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if id, known := mgr.knownAddress("10.0.0.1"); !known || id != "*2" {
		t.Fatalf("expected the new entry *2 still cached, got %q (known %v)", id, known)
	}
}

// TestLeaveToLive_KeepsLongerSnapshotDecision verifies that a live ban during
// a pass does not replace a longer decision of the snapshot for the same
// address: the entry is still owed the longest one.
func TestLeaveToLive_KeepsLongerSnapshotDecision(t *testing.T) {
	week := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 7 * 24 * time.Hour}
	day := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour}
	diff := buildReconcileDiff("ip", []*crowdsec.Decision{week}, nil, nil, "crowdsec-bouncer")
	diff.leaveToLive("ip", map[string]liveDuringPass{"10.0.0.1": {d: day, ban: true}}, nil, "crowdsec-bouncer")
	if got := diff.shouldExist["10.0.0.1"]; got != week {
		t.Fatalf("expected the week-long decision kept, got %+v", got)
	}
}

// TestReconcile_PermanentDecisionExtendsTimedEntry verifies that an address
// whose longest decision has no duration keeps its timed entry: the pass
// gives it the longest timeout RouterOS keeps, instead of letting it run out.
func TestReconcile_PermanentDecisionExtendsTimedEntry(t *testing.T) {
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "1d", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	decisions := []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour},
		{Proto: "ip", Value: "10.0.0.1", Duration: 0},
	}

	if err := mgr.reconcileAddresses(context.Background(), decisions); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected one timeout update, got %+v", mock.updateTimeoutCalls)
	}
	timeoutWithin(t, mock.updateTimeoutCalls[0].Timeout, ros.MaxTimeout-time.Second, ros.MaxTimeout)
}

// TestHandleBan_CachedPermanentDecisionExtends verifies that a live ban with
// no duration extends a cached timed entry to the longest timeout RouterOS
// keeps, and that the same decision again writes nothing.
func TestHandleBan_CachedPermanentDecisionExtends(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Hour))

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 0})
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 0})

	if len(mock.updateTimeoutCalls) != 1 {
		t.Fatalf("expected one timeout update, got %+v", mock.updateTimeoutCalls)
	}
	if got := mock.updateTimeoutCalls[0]; got.ID != "*5" || got.Timeout != ros.DurationToMikroTik(ros.MaxTimeout) {
		t.Fatalf("expected *5 set to the cap, got %+v", got)
	}
}
