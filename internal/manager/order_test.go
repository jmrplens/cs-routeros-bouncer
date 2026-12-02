package manager

import (
	"context"
	"testing"
	"time"

	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// TestProcessLiveDecisions_DeletionThenBanKeepsTheBan verifies that the loop
// applies a pull's deletion and the next pull's ban of the same address in
// the stream's order: a ban the loop applied first would be removed by the
// older deletion, and the address left unblocked while its decision lasts.
func TestProcessLiveDecisions_DeletionThenBanKeepsTheBan(t *testing.T) {
	mock := &mockROS{addAddressID: "*1"}
	mgr := ipv4Manager(mock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := newLoopChans()
	c.ban = make(chan *crowdsec.Decision, 3) // the one channel of startCrowdSecStream
	first, deleted, again := liveDecision("203.0.113.40", "crowdsec"), liveDecision("203.0.113.40", "crowdsec"), liveDecision("203.0.113.40", "crowdsec")
	deleted.Deleted = true
	c.ban <- first
	c.ban <- deleted
	c.ban <- again
	result := c.run(ctx, mgr)
	waitForManagerCondition(t, "the second ban", func() bool { return len(addedAddresses(mock)) == 2 })
	cancel()
	if err := waitForManagerResult(t, result); err != nil {
		t.Fatal(err)
	}
	mgr.cacheMu.Lock()
	_, cached := mgr.addressCache["203.0.113.40"]
	mgr.cacheMu.Unlock()
	mock.mu.Lock()
	removals := len(mock.removeAddressCalls)
	mock.mu.Unlock()
	if !cached || removals != 1 {
		t.Fatalf("expected the address banned again after one removal, got cached=%v removals=%d", cached, removals)
	}
}

// TestStartCrowdSecStream_OneChannelForBoth verifies that the stream is given
// one channel for bans and deletions, so their order holds.
func TestStartCrowdSecStream_OneChannelForBoth(t *testing.T) {
	same := make(chan bool, 1)
	stream := &mockStream{RunFunc: func(_ context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
		same <- banCh == deleteCh
		return nil
	}}
	mgr := newTestManagerWithStream(&mockROS{}, stream, ipv4Config())
	mgr.startCrowdSecStream(t.Context())
	select {
	case ok := <-same:
		if !ok {
			t.Fatal("expected one channel for bans and deletions")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream never ran")
	}
}

// TestInitialBurst_BanAfterDeletionStands verifies that the startup burst
// keeps a ban that came after a deletion of its address, and drops one that
// came before.
func TestInitialBurst_BanAfterDeletionStands(t *testing.T) {
	b := initialBurst{deleted: make(map[string]int)}
	b.add(liveDecision("10.0.0.1", "crowdsec"))
	b.add(&crowdsec.Decision{Value: "10.0.0.1", Proto: "ip", Deleted: true})
	b.add(&crowdsec.Decision{Value: "10.0.0.2", Proto: "ip", Deleted: true})
	b.add(liveDecision("10.0.0.2", "cscli"))
	bans, deletes := b.result()
	if len(bans) != 1 || bans[0].Value != "10.0.0.2" {
		t.Fatalf("expected only 10.0.0.2's ban to stand, got %v", bans)
	}
	if _, ok := deletes["10.0.0.1"]; !ok || len(deletes) != 1 {
		t.Fatalf("expected only 10.0.0.1 deleted, got %v", deletes)
	}
}

// TestReconcile_LiveBanDuringAddKeepsItsLongerEnd verifies that a live ban
// that lengthened an entry during the pass's bulk add keeps its end and
// origin in the cache: with the pass's shorter end, an early deletion of the
// live decision after that end made no router call (ranOut), and the entry
// stayed for hours with no decision.
func TestReconcile_LiveBanDuringAddKeepsItsLongerEnd(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{bulkAddCount: 1, addAddressID: "*7", findAddressEntry: &ros.AddressEntry{ID: "*7", Address: "10.0.0.1"}}
	h := &bulkHookROS{mockROS: mock}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = h
	mgr.clock = func() time.Time { return now }
	a, b := "insight-addend-a", "insight-addend-b"
	short := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 10 * time.Minute, Origin: a}
	long := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 4 * time.Hour, Origin: b}
	mgr.beginPass()
	h.before = func() { mgr.liveBan(long) }
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{short}); err != nil {
		t.Fatal(err)
	}
	// Still in the pass (another protocol's part, paced): settleLive has not
	// run, so nothing repairs the cache yet.
	mgr.cacheMu.Lock()
	end := mgr.addressEnds["10.0.0.1"]
	mgr.cacheMu.Unlock()
	if end.Before(now.Add(4*time.Hour - time.Minute)) {
		t.Fatalf("expected the live ban's 4h end cached, got %v", end.Sub(now))
	}
	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 0 || gb != 1 {
		t.Fatalf("expected the address under %s, got %s=%v %s=%v", b, a, ga, b, gb)
	}

	now = now.Add(11 * time.Minute)
	mgr.liveUnban(long) // deleted early; the 10 min decision has run out
	mgr.settleLive()
	mock.mu.Lock()
	calls := len(mock.removeAddressCalls) + len(mock.findAddressCalls)
	mock.mu.Unlock()
	if calls == 0 {
		t.Fatal("the unban made no router call: the 4h entry stays")
	}
}

// keptBulkROS reports every entry of a bulk add as a duplicate that kept a
// longer timeout, after running before.
type keptBulkROS struct {
	*mockROS
	before func()
	left   string
}

func (k *keptBulkROS) BulkAddAddresses(ctx context.Context, proto, list string, entries []ros.BulkEntry) (int, []ros.BulkEntry, error) {
	if k.before != nil {
		k.before()
	}
	n, failed, err := k.mockROS.BulkAddAddresses(ctx, proto, list, entries)
	for i := range entries {
		entries[i].Kept, entries[i].Timeout = true, k.left
	}
	return n, failed, err
}

// TestReconcile_KeptEntryKeepsTheLiveOrigin verifies that an entry the pass
// found kept with a longer timeout, for a live ban, stays under the live
// ban's origin: it does not last for the pass's shorter decision.
func TestReconcile_KeptEntryKeepsTheLiveOrigin(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{bulkAddCount: 1, addAddressID: "*7"}
	k := &keptBulkROS{mockROS: mock, left: "3h59m59s"}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = k
	mgr.clock = func() time.Time { return now }
	a, b := "insight-kept-a", "insight-kept-b"
	short := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 10 * time.Minute, Origin: a}
	long := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 4 * time.Hour, Origin: b}
	mgr.beginPass()
	k.before = func() {
		mgr.liveBan(long)
		// The router reports what is left when the pass looks, in whole
		// seconds: counted from later, it can end after the live ban's end.
		now = now.Add(2 * time.Second)
	}
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{short}); err != nil {
		t.Fatal(err)
	}
	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 0 || gb != 1 {
		t.Fatalf("expected the address under %s during the pass, got %s=%v %s=%v", b, a, ga, b, gb)
	}
	mgr.settleLive()
}

// TestReconcile_GoneLiveEntryIDNotKept verifies that a pass's add, reported
// without an id, does not take the id of an entry a live ban added during
// the bulk add and that ran out before the pass reached the address: an
// unban by that id would find nothing and leave the pass's entry.
func TestReconcile_GoneLiveEntryIDNotKept(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{bulkAddCount: 1, addAddressID: "*7"}
	h := &bulkHookROS{mockROS: mock}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = h
	mgr.clock = func() time.Time { return now }
	pass := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 4 * time.Hour, Origin: "insight-goneid"}
	mgr.beginPass()
	h.before = func() {
		mgr.liveBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Minute, Origin: "insight-goneid"})
		now = now.Add(2 * time.Minute)
	}
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{pass}); err != nil {
		t.Fatal(err)
	}
	mgr.settleLive()
	mgr.cacheMu.Lock()
	id := mgr.addressCache["10.0.0.1"]
	mgr.cacheMu.Unlock()
	if id == "*7" {
		t.Fatal("the pass's entry took the id of the live entry that ran out")
	}
}
