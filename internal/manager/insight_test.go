package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"

	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// bulkHookROS runs before ahead of each bulk add, to put a live decision
// inside a pass's adds.
type bulkHookROS struct {
	*mockROS
	before func()
}

func (h *bulkHookROS) BulkAddAddresses(ctx context.Context, proto, list string, entries []ros.BulkEntry) (int, []ros.BulkEntry, error) {
	if h.before != nil {
		h.before()
	}
	return h.mockROS.BulkAddAddresses(ctx, proto, list, entries)
}

// decisionCount reads crowdsec_bouncer_decisions_total for the labels from the
// default registry the metrics package registers with.
func decisionCount(t *testing.T, action, proto, origin string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "crowdsec_bouncer_decisions_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["action"] == action && labels["proto"] == proto && labels["origin"] == origin {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// logLines decodes the JSON lines of a test logger's buffer.
func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for raw := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line %q: %v", raw, err)
		}
		lines = append(lines, line)
	}
	return lines
}

// linesWith returns the lines whose message is msg.
func linesWith(lines []map[string]any, msg string) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		if l["message"] == msg {
			out = append(out, l)
		}
	}
	return out
}

// --- unban of an entry that already ran out ---------------------------------

// TestUnban_RanOutMakesNoCall verifies that the unban of an address whose
// cached entry ran out more than ranOutSlack ago settles the decision without
// a call to the router: RouterOS has dropped the entry itself.
func TestUnban_RanOutMakesNoCall(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(-ranOutSlack-time.Second))
	before := decisionCount(t, "unban", "ipv4", "insight-ranout")

	if !mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: "insight-ranout"}, true) {
		t.Fatal("expected the unban to be finished")
	}
	if len(mock.removeAddressCalls) != 0 || len(mock.findAddressCalls) != 0 {
		t.Fatalf("expected no router call, got removes %+v, finds %+v", mock.removeAddressCalls, mock.findAddressCalls)
	}
	if _, known := mgr.knownAddress("10.0.0.1"); known {
		t.Fatal("expected the address to leave the cache")
	}
	if got := decisionCount(t, "unban", "ipv4", "insight-ranout") - before; got != 1 {
		t.Fatalf("expected the unban counted once, got %v", got)
	}
}

// TestUnban_NotRanOutRemoves verifies the unbans that still call the router:
// an entry within ranOutSlack of its end, one without a timeout, one whose end
// is unknown, and an address whose add is uncertain.
func TestUnban_NotRanOutRemoves(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for name, setup := range map[string]func(m *Manager){
		"within slack":  func(m *Manager) { m.cacheAddressUntil("10.0.0.1", "*5", now.Add(-time.Second)) },
		"still running": func(m *Manager) { m.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Hour)) },
		"no timeout":    func(m *Manager) { m.cacheAddressUntil("10.0.0.1", "*5", time.Time{}) },
		"end unknown":   func(m *Manager) { m.addressCache["10.0.0.1"] = "*5" },
		"uncertain": func(m *Manager) {
			m.cacheAddressUntil("10.0.0.1", "*5", now.Add(-time.Hour))
			m.markUncertain("ip", []ros.BulkEntry{{Address: "10.0.0.1"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			mock := &mockROS{findAddressEntry: &ros.AddressEntry{ID: "*5", Address: "10.0.0.1"}}
			mgr := newTestManager(mock, baseConfig())
			mgr.clock = func() time.Time { return now }
			setup(mgr)

			mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"}, true)

			if len(mock.removeAddressCalls) == 0 {
				t.Fatal("expected the unban to remove the entry on the router")
			}
		})
	}
}

// TestRanOut_AfterPassListing verifies that an end the pass read from the
// router's listing counts: an entry listed with 30 s left has run out once
// they and the slack have passed, and not before.
func TestRanOut_AfterPassListing(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "30s", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: 30 * time.Second},
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	if mgr.ranOut("10.0.0.1", now.Add(30*time.Second)) {
		t.Fatal("ran out at its end, before the slack")
	}
	if !mgr.ranOut("10.0.0.1", now.Add(30*time.Second+ranOutSlack+time.Millisecond)) {
		t.Fatal("expected it to have run out after its end and the slack")
	}
}

// TestUnban_LiveExtensionKeepsEntry verifies that an entry a longer live ban
// extended is not taken as run out at its first end: the unban of the shorter
// decision then still goes to the router.
func TestUnban_LiveExtensionKeepsEntry(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Minute))
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})

	now = now.Add(10 * time.Minute)
	if mgr.ranOut("10.0.0.1", now) {
		t.Fatal("the extended entry is still running")
	}
}

// --- attribution of a pass's adds -------------------------------------------

// TestAheadOfStream verifies which of a pass's adds are ahead of the stream:
// those all of whose decisions have ids above what the stream handed over.
func TestAheadOfStream(t *testing.T) {
	decisions := []*crowdsec.Decision{
		{ID: 90, Proto: "ip", Value: "10.0.0.1"},  // streamed
		{ID: 120, Proto: "ip", Value: "10.0.0.2"}, // new
		{ID: 80, Proto: "ip", Value: "10.0.0.3"},  // streamed, and
		{ID: 130, Proto: "ip", Value: "10.0.0.3"}, // a new one on the same address
		{ID: 0, Proto: "ip", Value: "10.0.0.4"},   // no id: counts as streamed
		{ID: 140, Proto: "ipv6", Value: "10.0.0.1"},
	}
	toAdd := []ros.BulkEntry{{Address: "10.0.0.1"}, {Address: "10.0.0.2"}, {Address: "10.0.0.3"}, {Address: "10.0.0.4"}}

	got := aheadOfStream("ip", decisions, toAdd, 100)

	want := map[string]bool{"10.0.0.1": false, "10.0.0.2": true, "10.0.0.3": false, "10.0.0.4": false}
	for addr, ahead := range want {
		if got[addr] != ahead {
			t.Errorf("%s: ahead %v, want %v", addr, got[addr], ahead)
		}
	}
	if aheadOfStream("ip", decisions, nil, 100) != nil {
		t.Error("expected nil for no adds")
	}
}

// TestNoteStreamed_KeepsHighest verifies that the stream's mark only moves
// up, and ignores decisions without an id and nil ones.
func TestNoteStreamed_KeepsHighest(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	for _, id := range []int64{5, 9, 7, 0} {
		mgr.noteStreamed(&crowdsec.Decision{ID: id})
	}
	mgr.noteStreamed(nil)
	if got := mgr.streamedID.Load(); got != 9 {
		t.Fatalf("expected 9, got %d", got)
	}
}

// TestReconcile_AttributesAdds verifies that a pass counts an address ahead of
// the stream under its decision's origin, as its live ban will find it cached,
// and one the router lost under "reconcile", and logs each with its reason.
func TestReconcile_AttributesAdds(t *testing.T) {
	var logs bytes.Buffer
	mock := &mockROS{bulkAddCount: 2}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.logger = zerolog.New(&logs)
	mgr.noteStreamed(&crowdsec.Decision{ID: 100})
	lostBefore := decisionCount(t, "ban", "ipv4", "reconcile")
	newBefore := decisionCount(t, "ban", "ipv4", "insight-new")

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{ID: 50, Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: "insight-lost", Scenario: "s1"},
		{ID: 150, Proto: "ip", Value: "10.0.0.2", Duration: time.Hour, Origin: "insight-new", Scenario: "s2"},
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	if got := decisionCount(t, "ban", "ipv4", "reconcile") - lostBefore; got != 1 {
		t.Errorf("expected the lost address under reconcile once, got %v", got)
	}
	if got := decisionCount(t, "ban", "ipv4", "insight-new") - newBefore; got != 1 {
		t.Errorf("expected the new address under its origin once, got %v", got)
	}
	if got := decisionCount(t, "ban", "ipv4", "insight-lost"); got != 0 {
		t.Errorf("expected nothing under the lost decision's origin, got %v", got)
	}
	added := linesWith(logLines(t, &logs), "reconciliation added address")
	if len(added) != 2 {
		t.Fatalf("expected two added lines, got %v", added)
	}
	for _, l := range added {
		want := l["address"] == "10.0.0.2"
		if l["ahead_of_stream"] != want || l["level"] != "info" || l["timeout"] != "1h" {
			t.Errorf("unexpected line %v", l)
		}
	}
}

// TestReconcile_AheadThenLiveBanCountsOnce verifies the whole of an address
// ahead of the stream: the pass adds and counts it, and its live ban, coming
// after the pass, finds it cached and counts nothing more.
func TestReconcile_AheadThenLiveBanCountsOnce(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	d := &crowdsec.Decision{ID: 7, Proto: "ip", Value: "10.0.0.9", Duration: time.Hour, Origin: "insight-once"}
	before := decisionCount(t, "ban", "ipv4", "insight-once")

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{d}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	streamed := *d
	streamed.Duration = time.Hour - time.Second // its live ban, a pull later
	mgr.liveBan(&streamed)

	if got := decisionCount(t, "ban", "ipv4", "insight-once") - before; got != 1 {
		t.Fatalf("expected the decision counted once, got %v", got)
	}
	if len(mock.addAddressCalls) != 0 || len(mock.updateTimeoutCalls) != 0 {
		t.Fatalf("expected the live ban to write nothing, got adds %+v, updates %+v", mock.addAddressCalls, mock.updateTimeoutCalls)
	}
}

// --- per-address change lines -----------------------------------------------

// TestReconcile_LogsRemovalsAndExtensions verifies the lines of an address a
// pass removes, with what its entry had left, and of one it extends, with
// both timeouts.
func TestReconcile_LogsRemovalsAndExtensions(t *testing.T) {
	var logs bytes.Buffer
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "5m", Comment: "crowdsec-bouncer|a"},
		{ID: "*2", Address: "10.0.0.2", Timeout: "1h", Comment: "crowdsec-bouncer|b"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.logger = zerolog.New(&logs)

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.2", Duration: 24 * time.Hour},
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	lines := logLines(t, &logs)
	removed := linesWith(lines, "reconciliation removing address")
	if len(removed) != 1 || removed[0]["address"] != "10.0.0.1" || removed[0]["timeout"] != "5m" {
		t.Fatalf("unexpected removal lines %v", removed)
	}
	extended := linesWith(lines, "reconciliation extended address timeout")
	if len(extended) != 1 || extended[0]["address"] != "10.0.0.2" || extended[0]["from"] != "1h" {
		t.Fatalf("unexpected extension lines %v", extended)
	}
	timeoutWithin(t, extended[0]["timeout"].(string), 24*time.Hour-time.Minute, 24*time.Hour)
}

// TestReconcile_CapsChangeLines verifies that a pass with many changes of one
// kind logs the first maxLoggedChanges at info, the rest at debug, and their
// count at info.
func TestReconcile_CapsChangeLines(t *testing.T) {
	var logs bytes.Buffer
	n := maxLoggedChanges + 5
	decisions := make([]*crowdsec.Decision, 0, n)
	for i := range n {
		decisions = append(decisions, &crowdsec.Decision{Proto: "ip", Value: fmt.Sprintf("10.0.1.%d", i), Duration: time.Hour})
	}
	mock := &mockROS{bulkAddCount: n}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.logger = zerolog.New(&logs).Level(zerolog.DebugLevel)

	if err := mgr.reconcileAddresses(context.Background(), decisions); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	lines := logLines(t, &logs)
	info, debug := 0, 0
	for _, l := range linesWith(lines, "reconciliation added address") {
		switch l["level"] {
		case "info":
			info++
		case "debug":
			debug++
		}
	}
	if info != maxLoggedChanges || debug != 5 {
		t.Fatalf("expected %d info and 5 debug lines, got %d and %d", maxLoggedChanges, info, debug)
	}
	more := linesWith(lines, "reconciliation added more addresses")
	if len(more) != 1 || more[0]["more"] != float64(5) || more[0]["level"] != "info" {
		t.Fatalf("unexpected summary %v", more)
	}
}

// TestChangeLog_NoSummaryWithinCap verifies that a pass within the cap logs
// no summary line.
func TestChangeLog_NoSummaryWithinCap(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	var c changeLog
	for range maxLoggedChanges {
		c.event(&logger).Msg("x")
	}
	c.done(&logger, "more")
	if got := len(linesWith(logLines(t, &logs), "more")); got != 0 {
		t.Fatalf("expected no summary, got %d", got)
	}
}

// --- the LAPI metrics provider at shutdown ----------------------------------

// TestLAPIProviderStopLevel verifies the level of the provider's stop line: a
// stop the shutdown caused is no warning, any other is.
func TestLAPIProviderStopLevel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx   context.Context
		err   error
		level string
	}{
		"shutdown":     {ctx, context.Canceled, "debug"},
		"other error":  {context.Background(), errors.New("boom"), "warn"},
		"other at end": {ctx, errors.New("boom"), "warn"},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			mgr := newTestManager(&mockROS{}, baseConfig())
			mgr.logger = zerolog.New(&logs).Level(zerolog.DebugLevel)

			mgr.logLAPIProviderStop(tc.ctx, tc.err)

			lines := linesWith(logLines(t, &logs), "LAPI metrics provider stopped")
			if len(lines) != 1 || lines[0]["level"] != tc.level {
				t.Fatalf("expected one %s line, got %v", tc.level, lines)
			}
		})
	}
}

// TestLiveBan_NotesStreamed verifies that a live ban moves the stream's mark,
// so a pass after it counts its decision as one the stream handed over.
func TestLiveBan_NotesStreamed(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.liveBan(&crowdsec.Decision{ID: 42, Proto: "ip", Value: "10.0.0.1", Duration: time.Hour})
	if got := mgr.streamedID.Load(); got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}
}

// TestStart_InitialBansNoteStreamed verifies that the bans the stream sent at
// startup move the stream's mark before the periodic passes start.
func TestStart_InitialBansNoteStreamed(t *testing.T) {
	setTestInitialCollectionTimings(t, time.Millisecond, time.Millisecond)
	stream := &mockStream{
		RunFunc: func(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error {
			banCh <- &crowdsec.Decision{ID: 31, Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Type: "ban"}
			banCh <- &crowdsec.Decision{ID: 77, Proto: "ip", Value: "10.0.0.2", Duration: time.Hour, Type: "ban"}
			<-ctx.Done()
			return nil
		},
	}
	cfg := baseConfig()
	cfg.CrowdSec.ReconciliationInterval = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	mgr := newTestManagerWithStream(&mockROS{identityName: "R", maxSessions: 20}, stream, cfg)
	var seen int64
	stream.ActiveDecisionsFunc = func(context.Context) ([]*crowdsec.Decision, error) {
		seen = mgr.streamedID.Load()
		cancel()
		return nil, nil
	}

	errCh := make(chan error, 1)
	go func() { errCh <- mgr.Start(ctx) }()
	if err := waitForManagerResult(t, errCh); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if seen != 77 {
		t.Fatalf("expected the first periodic pass to see 77, got %d", seen)
	}
}

// TestReconcile_LiveBanDuringAddsCountsOnce verifies that a live ban arriving
// while the pass adds its address, the stream's next pull landing inside a
// long bulk add, counts the decision once: the live ban counted it, so the
// pass does not.
func TestReconcile_LiveBanDuringAddsCountsOnce(t *testing.T) {
	for name, streamedID := range map[string]int64{"ahead of the stream": 5, "lost by the router": 9} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			mock := &mockROS{bulkAddCount: 1}
			h := &bulkHookROS{mockROS: mock}
			mgr := newTestManager(mock, ipv4OnlyConfig())
			mgr.ros = h
			mgr.logger = zerolog.New(&logs)
			mgr.noteStreamed(&crowdsec.Decision{ID: streamedID})
			origin := "insight-during-" + fmt.Sprint(streamedID)
			d := &crowdsec.Decision{ID: 7, Proto: "ip", Value: "10.0.0.9", Duration: time.Hour, Origin: origin}
			mgr.beginPass()
			h.before = func() {
				streamed := *d
				mgr.liveBan(&streamed)
			}
			total := func() float64 {
				return decisionCount(t, "ban", "ipv4", origin) + decisionCount(t, "ban", "ipv4", "reconcile")
			}
			before := total()

			if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{d}); err != nil {
				t.Fatal(err)
			}
			mgr.settleLive()

			if got := total() - before; got != 1 {
				t.Fatalf("expected the decision counted once, got %v", got)
			}
			added := linesWith(logLines(t, &logs), "reconciliation added address")
			if len(added) != 1 || added[0]["live_ban_during_add"] != true {
				t.Fatalf("expected the line to say the live ban came during the add, got %v", added)
			}
		})
	}
}

// TestReconcile_StaleLiveBanStillCounted verifies that a live ban noted before
// the pass planned, which did nothing as the cache said the address was there,
// leaves the pass to count the address it repairs.
func TestReconcile_StaleLiveBanStillCounted(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.cacheAddressUntil("10.0.0.8", "*9", time.Time{}) // stale: the router lost it
	mgr.beginPass()
	mgr.liveBan(&crowdsec.Decision{ID: 3, Proto: "ip", Value: "10.0.0.8", Duration: time.Hour, Origin: "insight-stale"})
	before := decisionCount(t, "ban", "ipv4", "reconcile")

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{ID: 3, Proto: "ip", Value: "10.0.0.8", Duration: time.Hour, Origin: "insight-stale"},
	}); err != nil {
		t.Fatal(err)
	}
	mgr.settleLive()

	if got := decisionCount(t, "ban", "ipv4", "reconcile") - before; got != 1 {
		t.Fatalf("expected the pass to count the repaired address, got %v", got)
	}
}

// TestUnban_AfterFailedExtensionRemoves verifies that an extension whose write
// failed, maybe after reaching the router, lets the entry last until the end
// the write asked for: an early unban past its old end still removes it on the
// router.
func TestUnban_AfterFailedExtensionRemoves(t *testing.T) {
	for name, extend := range map[string]func(m *Manager, now time.Time){
		"live": func(m *Manager, _ time.Time) {
			m.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour}, true)
		},
		"pass": func(m *Manager, now time.Time) {
			m.extendShortEntry("ip", shortEntry{
				entry: ros.AddressEntry{ID: "*5", Address: "10.0.0.1", Timeout: "1m"},
				want:  now.Add(24 * time.Hour),
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
			mock := &mockROS{updateTimeoutErr: errors.New("i/o timeout")}
			mgr := newTestManager(mock, baseConfig())
			mgr.clock = func() time.Time { return now }
			mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Minute))
			extend(mgr, now)

			now = now.Add(2 * time.Minute)
			mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"}, true)

			if len(mock.removeAddressCalls) == 0 {
				t.Fatal("expected the unban to remove the entry on the router")
			}
		})
	}
}

// TestBan_EndCountsFromReply verifies that the cached end of an added entry
// counts from the router's reply, not from before the call: a slow add (a
// duplicate's lookup walks the whole list) must not make the cache think the
// entry ends before the router does.
func TestBan_EndCountsFromReply(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{addAddressID: "*7"}
	mock.addAddressHook = func() { now = now.Add(5 * time.Second) } // the call takes 5 s
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }

	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Minute})

	if mgr.ranOut("10.0.0.1", now.Add(time.Minute)) {
		t.Fatal("the cache took the entry as run out while the router still held it")
	}
}

// TestReconcile_LeavesEntriesAboutToRunOut verifies that a pass does not
// remove a stale entry with less than ranOutSlack left, as RouterOS drops it
// itself, and that its decision's expiry then makes no call: the pass took it
// out of the cache. A stale entry with more time left, or none, is removed.
func TestReconcile_LeavesEntriesAboutToRunOut(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "0s", Comment: "crowdsec-bouncer|a"},
		{ID: "*2", Address: "10.0.0.2", Timeout: "1s", Comment: "crowdsec-bouncer|b"},
		{ID: "*3", Address: "10.0.0.3", Timeout: "2s", Comment: "crowdsec-bouncer|c"},
		{ID: "*4", Address: "10.0.0.4", Timeout: "", Comment: "crowdsec-bouncer|d"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }

	if err := mgr.reconcileAddresses(context.Background(), nil); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	removed := map[string]bool{}
	for _, c := range mock.removeAddressCalls {
		removed[c.ID] = true
	}
	want := map[string]bool{"*3": true, "*4": true}
	if len(removed) != len(want) || !removed["*3"] || !removed["*4"] {
		t.Fatalf("expected *3 and *4 removed, got %+v", mock.removeAddressCalls)
	}

	now = now.Add(15 * time.Second) // the stream's expiry, a pull later
	calls := len(mock.removeAddressCalls)
	mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"}, true)
	if len(mock.removeAddressCalls) != calls || len(mock.findAddressCalls) != 0 {
		t.Fatal("expected the expiry of an entry left to run out to make no call")
	}
}

// TestRunningOut covers the timeouts a listing prints.
func TestRunningOut(t *testing.T) {
	for timeout, want := range map[string]bool{"": false, "0s": true, "1s": true, "940ms": true, "2s": false, "1m": false} {
		if got := runningOut(timeout); got != want {
			t.Errorf("runningOut(%q) = %v, want %v", timeout, got, want)
		}
	}
}

// gaugeValue reads crowdsec_bouncer_active_decisions for proto.
func gaugeValue(t *testing.T, proto string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "crowdsec_bouncer_active_decisions" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "proto" && l.GetValue() == proto {
					return m.GetGauge().GetValue()
				}
			}
		}
	}
	return 0
}

// TestBan_CachedEntryRunOutAddsAgain verifies that a ban for an address whose
// cached entry has already run out goes to the router: the entry is not there
// to hold it, however close the two timeouts are.
func TestBan_CachedEntryRunOutAddsAgain(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{addAddressID: "*8"}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(-4*time.Second))

	if got := mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 30 * time.Second}, true); got != banAdded {
		t.Fatalf("expected the ban added, got %v", got)
	}
	if len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected one add, got %+v", mock.addAddressCalls)
	}
	if id, _ := mgr.knownAddress("10.0.0.1"); id != "*8" {
		t.Fatalf("expected the new entry cached, got %q", id)
	}
}

// TestReconcile_RunningOutThenNewBanAdds is the case a review raised: a pass
// leaves a stale entry with 1 s left to run out, and a new short ban for the
// address arrives seconds later. It must reach the router.
func TestReconcile_RunningOutThenNewBanAdds(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{
		addAddressID: "*9",
		listAddresses: []ros.AddressEntry{
			{ID: "*1", Address: "10.0.0.1", Timeout: "1s", Comment: "crowdsec-bouncer|a"},
		},
	}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }
	if err := mgr.reconcileAddresses(context.Background(), nil); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	now = now.Add(5 * time.Second)
	mgr.handleBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 30 * time.Second})

	if len(mock.addAddressCalls) != 1 {
		t.Fatalf("expected the new ban added, got %+v", mock.addAddressCalls)
	}
}

// TestReconcile_RunningOutExpiryKeepsGauge verifies that the expiry of an
// entry a pass left to run out does not take it off the active-decision gauge
// a second time: the pass already left it out.
func TestReconcile_RunningOutExpiryKeepsGauge(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "0s", Comment: "crowdsec-bouncer|a"},
		{ID: "*2", Address: "10.0.0.2", Timeout: "1h", Comment: "crowdsec-bouncer|b"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.2", Duration: time.Hour},
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	before := gaugeValue(t, "ipv4")

	now = now.Add(10 * time.Second)
	mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1"}, true)

	if got := gaugeValue(t, "ipv4"); got != before {
		t.Fatalf("expected the gauge to stay at %v, got %v", before, got)
	}
}

// TestLiveBanCounts covers who counts an address a pass added when the live
// journal has a ban for it.
func TestLiveBanCounts(t *testing.T) {
	d1 := &crowdsec.Decision{Value: "10.0.0.1"}
	d2 := &crowdsec.Decision{Value: "10.0.0.1"}
	for name, tc := range map[string]struct {
		before, now map[string]liveDuringPass
		want        bool
	}{
		"no live ban":                            {nil, nil, false},
		"an unban":                               {nil, map[string]liveDuringPass{"a": {d: d1}}, false},
		"planned with":                           {map[string]liveDuringPass{"a": {d: d1, ban: true, done: true}}, map[string]liveDuringPass{"a": {d: d1, ban: true, done: true}}, false},
		"since, counted":                         {nil, map[string]liveDuringPass{"a": {d: d1, ban: true, counted: true, done: true}}, true},
		"since, still applying":                  {nil, map[string]liveDuringPass{"a": {d: d1, ban: true}}, true},
		"since, done, no count":                  {nil, map[string]liveDuringPass{"a": {d: d1, ban: true, done: true}}, false},
		"in flight when planned, counted since":  {map[string]liveDuringPass{"a": {d: d1, ban: true}}, map[string]liveDuringPass{"a": {d: d1, ban: true, counted: true, done: true}}, true},
		"in flight when planned, done, no count": {map[string]liveDuringPass{"a": {d: d1, ban: true}}, map[string]liveDuringPass{"a": {d: d1, ban: true, done: true}}, false},
		"replaced since, counted":                {map[string]liveDuringPass{"a": {d: d1, ban: true, done: true}}, map[string]liveDuringPass{"a": {d: d2, ban: true, counted: true, done: true}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := liveBanCounts(tc.before, tc.now, "a"); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestLiveBan_MarksDone verifies that a live ban during a pass is marked done
// once applied, whatever its outcome.
func TestLiveBan_MarksDone(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	mgr.cacheAddressUntil("10.0.0.1", "*1", time.Time{})
	mgr.beginPass()
	mgr.liveBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour}) // cached: no count
	e := mgr.liveFor("ip")["10.0.0.1"]
	if !e.done || e.counted {
		t.Fatalf("expected done and not counted, got %+v", e)
	}
}

// TestBan_AfterFailedExtensionRunsOutAddsAgain verifies that a failed timeout
// write does not leave later bans for the address to do nothing: once the
// entry's old end passes, a ban goes to the router.
func TestBan_AfterFailedExtensionRunsOutAddsAgain(t *testing.T) {
	for name, extend := range map[string]func(m *Manager, now time.Time){
		"live": func(m *Manager, _ time.Time) {
			m.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour}, true)
		},
		"pass": func(m *Manager, now time.Time) {
			m.extendShortEntry("ip", shortEntry{
				entry: ros.AddressEntry{ID: "*5", Address: "10.0.0.1", Timeout: "1m"},
				want:  now.Add(24 * time.Hour),
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
			mock := &mockROS{updateTimeoutErr: errors.New("i/o timeout"), addAddressID: "*9"}
			mgr := newTestManager(mock, baseConfig())
			mgr.clock = func() time.Time { return now }
			mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(time.Minute))
			extend(mgr, now)

			now = now.Add(10 * time.Minute)
			mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 4 * time.Hour}, true)

			if len(mock.addAddressCalls) != 1 {
				t.Fatalf("expected the ban added, got %+v", mock.addAddressCalls)
			}
		})
	}
}

// TestBan_RebanAfterRunOutKeepsGauge verifies that a ban putting back an entry
// that ran out does not count the address active again: its old decision's
// expiry, which would take it off, never comes, as the new one outlasts it.
func TestBan_RebanAfterRunOutKeepsGauge(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{addAddressID: "*8"}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	mgr.cacheAddressUntil("10.0.0.1", "*5", now.Add(-10*time.Second))
	before := gaugeValue(t, "ipv4")

	if got := mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour}, true); got != banAdded {
		t.Fatalf("expected the ban added, got %v", got)
	}
	if got := gaugeValue(t, "ipv4"); got != before {
		t.Fatalf("expected the gauge to stay at %v, got %v", before, got)
	}
}

// TestReconcile_LiveBanInFlightAtPlanCountsOnce covers a live ban already
// being applied when the pass copied the journal: it adds and counts during
// the pass's adds, and the pass does not count it again.
func TestReconcile_LiveBanInFlightAtPlanCountsOnce(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1, addAddressID: "*3"}
	h := &bulkHookROS{mockROS: mock}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = h
	origin := "insight-inflight"
	d := &crowdsec.Decision{ID: 7, Proto: "ip", Value: "10.0.0.9", Duration: time.Hour, Origin: origin}
	mgr.noteStreamed(&crowdsec.Decision{ID: 9})
	mgr.beginPass()
	streamed := *d
	e := mgr.noteLive(&streamed, true)
	h.before = func() {
		if mgr.ban(&streamed, true) == banAdded {
			mgr.markCounted(e)
		}
		mgr.markDone(e)
	}
	total := func() float64 {
		return decisionCount(t, "ban", "ipv4", origin) + decisionCount(t, "ban", "ipv4", "reconcile")
	}
	before := total()

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{d}); err != nil {
		t.Fatal(err)
	}
	mgr.settleLive()

	if got := total() - before; got != 1 {
		t.Fatalf("expected the decision counted once, got %v", got)
	}
}

// TestReconcile_DeferredLiveBanCountedBySettle covers a live ban the pass left
// its count to while it was being applied, which then found the address
// cached by the pass's adds and counted nothing: settleLive counts it.
func TestReconcile_DeferredLiveBanCountedBySettle(t *testing.T) {
	mock := &mockROS{bulkAddCount: 1}
	h := &bulkHookROS{mockROS: mock}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = h
	origin := "insight-deferred"
	d := &crowdsec.Decision{ID: 7, Proto: "ip", Value: "10.0.0.9", Duration: time.Hour, Origin: origin}
	mgr.noteStreamed(&crowdsec.Decision{ID: 9})
	mgr.beginPass()
	streamed := *d
	var e *liveDuringPass
	h.before = func() { e = mgr.noteLive(&streamed, true) }
	total := func() float64 {
		return decisionCount(t, "ban", "ipv4", origin) + decisionCount(t, "ban", "ipv4", "reconcile")
	}
	before := total()

	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{d}); err != nil {
		t.Fatal(err)
	}
	if got := mgr.ban(&streamed, true); got != banCached {
		t.Fatalf("expected the live ban to find the address cached, got %v", got)
	}
	mgr.markDone(e)
	mgr.settleLive()

	if got := total() - before; got != 1 {
		t.Fatalf("expected the decision counted once, got %v", got)
	}
}

// originGauge reads crowdsec_bouncer_active_decisions_by_origin for origin.
func originGauge(t *testing.T, origin string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "crowdsec_bouncer_active_decisions_by_origin" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "origin" && l.GetValue() == origin {
					return m.GetGauge().GetValue()
				}
			}
		}
	}
	return 0
}

// TestBan_LongerDecisionMovesOrigin verifies that a longer decision from
// another origin, which extends the entry or puts back one that ran out, moves
// the address's per-origin count to its origin, and its unban takes it off
// there: the first decision's expiry never comes.
func TestBan_LongerDecisionMovesOrigin(t *testing.T) {
	for name, later := range map[string]time.Duration{"extends": time.Second, "puts back": 2 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
			mock := &mockROS{addAddressID: "*8"}
			mgr := newTestManager(mock, baseConfig())
			mgr.clock = func() time.Time { return now }
			a, b := "insight-move-a-"+name, "insight-move-b-"+name

			mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: a}, true)
			now = now.Add(later)
			mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour, Origin: b}, true)
			if ga, gb := originGauge(t, a), originGauge(t, b); ga != 0 || gb != 1 {
				t.Fatalf("expected the count moved to %s, got %s=%v %s=%v", b, a, ga, b, gb)
			}
			mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: b}, true)
			if gb := originGauge(t, b); gb != 0 {
				t.Fatalf("expected the unban to take it off %s, got %v", b, gb)
			}
		})
	}
}

// TestUnban_ScriptAddedGoneCounts verifies that an unban whose entry a bulk
// script added (cached without an id) and which the lookup no longer finds is
// counted and taken off the gauge, like a removal by id that finds it gone; an
// address only uncertain, whose add was never counted, is not.
func TestUnban_ScriptAddedGoneCounts(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{findAddressErr: ros.ErrNotFound}
	mgr := newTestManager(mock, baseConfig())
	mgr.clock = func() time.Time { return now }
	origin := "insight-script-gone"
	mgr.cacheAddressUntil("10.0.0.1", "", now.Add(time.Minute))
	mgr.markUncertain("ip", []ros.BulkEntry{{Address: "10.0.0.2"}})
	before := decisionCount(t, "unban", "ipv4", origin)

	if !mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: origin}, true) {
		t.Fatal("expected the cached address's unban finished")
	}
	if mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.2", Origin: origin}, true) {
		t.Fatal("expected the uncertain address's unban not finished")
	}
	if got := decisionCount(t, "unban", "ipv4", origin) - before; got != 1 {
		t.Fatalf("expected one unban counted, got %v", got)
	}
	if _, known := mgr.knownAddress("10.0.0.2"); known {
		t.Fatal("expected the uncertain address forgotten")
	}
}

// TestNoteLive_ReplacedDeferredBanCounts verifies that a live ban the pass
// left its count to, replaced in the journal by a later live decision before
// settleLive, is counted then.
func TestNoteLive_ReplacedDeferredBanCounts(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	origin := "insight-replaced"
	d := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: origin}
	mgr.beginPass()
	e := mgr.noteLive(d, true)
	mgr.markPassDeferred(e)
	mgr.markDone(e)
	before := decisionCount(t, "ban", "ipv4", origin)

	mgr.noteLive(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: origin}, false)

	if got := decisionCount(t, "ban", "ipv4", origin) - before; got != 1 {
		t.Fatalf("expected the replaced ban counted, got %v", got)
	}
}

// TestSettleLive_DeferredLeftAloneCounts verifies that a deferred live ban the
// live path settled for good (left alone) is counted by settleLive: the pass
// added its address.
func TestSettleLive_DeferredLeftAloneCounts(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	origin := "insight-settled"
	d := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: origin}
	mgr.beginPass()
	e := mgr.noteLive(d, true)
	mgr.markPassDeferred(e)
	mgr.markSettled(e)
	mgr.markDone(e)
	before := decisionCount(t, "ban", "ipv4", origin)

	mgr.settleLive()

	if got := decisionCount(t, "ban", "ipv4", origin) - before; got != 1 {
		t.Fatalf("expected the settled ban counted, got %v", got)
	}
}

// TestUnban_TakesOffCountedOrigin verifies that an unban takes the address off
// the origin it counts under, whatever the unban's own origin.
func TestUnban_TakesOffCountedOrigin(t *testing.T) {
	mgr := newTestManager(&mockROS{addAddressID: "*8"}, baseConfig())
	a := "insight-counted-a"
	mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: a}, true)
	mgr.unban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: "insight-counted-other"}, true)
	if ga := originGauge(t, a); ga != 0 {
		t.Fatalf("expected the unban to take it off %s, got %v", a, ga)
	}
}

// TestReconcile_NotesOriginsForLaterMoves verifies that a pass records the
// origin it counts each address under, so a longer live decision from another
// origin moves the count from it.
func TestReconcile_NotesOriginsForLaterMoves(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "59m", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }
	a, b := "insight-noted-a", "insight-noted-b"
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: a},
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if ga := originGauge(t, a); ga != 1 {
		t.Fatalf("expected the pass to count it under %s, got %v", a, ga)
	}

	mgr.ban(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour, Origin: b}, true)

	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 0 || gb != 1 {
		t.Fatalf("expected the count moved to %s, got %s=%v %s=%v", b, a, ga, b, gb)
	}
}

// TestReconcile_LiveExtensionDuringPassKeepsItsOrigin covers a live ban from
// another origin that extends an address during a pass: the pass must not
// reset the address's origin to the one it planned with, or the ban's unban
// takes the wrong origin off.
func TestReconcile_LiveExtensionDuringPassKeepsItsOrigin(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{bulkAddCount: 1, listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "59m", Comment: "crowdsec-bouncer|a"},
	}}
	h := &bulkHookROS{mockROS: mock}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.ros = h
	mgr.clock = func() time.Time { return now }
	a, b := "insight-during-a", "insight-during-b"
	x := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: a}
	y := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.2", Duration: time.Hour, Origin: a}
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{x}); err != nil {
		t.Fatal(err)
	}

	longer := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour, Origin: b}
	mgr.beginPass()
	h.before = func() { mgr.liveBan(longer) }
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{x, y}); err != nil {
		t.Fatal(err)
	}
	mgr.settleLive()
	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 1 || gb != 1 {
		t.Fatalf("expected %s=1 %s=1 after the pass, got %v %v", a, b, ga, gb)
	}

	mgr.liveUnban(longer)

	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 1 || gb != 0 {
		t.Fatalf("expected the unban to take it off %s only, got %s=%v %s=%v", b, a, ga, b, gb)
	}
}

// TestSettleLive_ShorterLiveBanKeepsLongestOrigin verifies that a live ban
// shorter than the decision the pass expected for the address does not move
// its count: it counts under its longest decision.
func TestSettleLive_ShorterLiveBanKeepsLongestOrigin(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mock := &mockROS{listAddresses: []ros.AddressEntry{
		{ID: "*1", Address: "10.0.0.1", Timeout: "23h59m", Comment: "crowdsec-bouncer|a"},
	}}
	mgr := newTestManager(mock, ipv4OnlyConfig())
	mgr.clock = func() time.Time { return now }
	a, b := "insight-shorter-a", "insight-shorter-b"
	long := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: 24 * time.Hour, Origin: a}
	mgr.beginPass()
	if err := mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{long}); err != nil {
		t.Fatal(err)
	}
	mgr.liveBan(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: b})
	mgr.settleLive()
	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 1 || gb != 0 {
		t.Fatalf("expected %s=1 %s=0, got %v %v", a, b, ga, gb)
	}

	mgr.liveUnban(long)

	if ga, gb := originGauge(t, a), originGauge(t, b); ga != 0 || gb != 0 {
		t.Fatalf("expected both 0 after the unban, got %s=%v %s=%v", a, ga, b, gb)
	}
}

// TestReconcile_PartialPassLeavesOriginGauge verifies that a pass that could
// not read one list leaves the origins of that list's addresses counted: an
// origin's decisions can be on both lists.
func TestReconcile_PartialPassLeavesOriginGauge(t *testing.T) {
	mock := &mockROS{addAddressID: "*6", listAddresses: []ros.AddressEntry{
		{ID: "*4", Address: "10.0.0.1", Timeout: "59m", Comment: "crowdsec-bouncer|a"},
	}}
	calls := 0
	mock.listAddressesFunc = func() error {
		calls++
		if calls == 2 {
			return errors.New("i/o timeout")
		}
		return nil
	}
	mgr := newTestManager(mock, baseConfig())
	a := "insight-partial-a"
	mgr.ban(&crowdsec.Decision{Proto: "ipv6", Value: "2001:db8::1", Duration: time.Hour, Origin: a}, true)

	_ = mgr.reconcileAddresses(context.Background(), []*crowdsec.Decision{
		{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: a},
		{Proto: "ipv6", Value: "2001:db8::1", Duration: time.Hour, Origin: a},
	})

	if ga := originGauge(t, a); ga != 2 {
		t.Fatalf("expected %s at 2, got %v", a, ga)
	}
}

// TestMarkPassDeferred_ReplacedRecordCounts covers a live ban the pass left
// its count to after a later decision replaced it in the journal: it is
// counted then, as settleLive will not see it.
func TestMarkPassDeferred_ReplacedRecordCounts(t *testing.T) {
	mgr := newTestManager(&mockROS{}, baseConfig())
	origin := "insight-replaced-first"
	d := &crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Duration: time.Hour, Origin: origin}
	mgr.beginPass()
	e := mgr.noteLive(d, true)
	mgr.markDone(e)
	mgr.noteLive(&crowdsec.Decision{Proto: "ip", Value: "10.0.0.1", Origin: origin}, false)
	before := decisionCount(t, "ban", "ipv4", origin)

	mgr.markPassDeferred(e)

	if got := decisionCount(t, "ban", "ipv4", origin) - before; got != 1 {
		t.Fatalf("expected the replaced ban counted, got %v", got)
	}
}
