package manager

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	"github.com/jmrplens/cs-routeros-bouncer/internal/metrics"
	ros "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// stateROS is a router with state for the invariant test: entries that run
// out on the test's clock, ids that are never reused, and RouterOS's answers
// to a duplicate, a vanished id and a permanent ban on a timed entry. during
// starts once, on its own goroutine as the decision loop is, inside the next
// bulk add or timeout write: a live decision applied while a pass is at work.
// duringDone is closed when it has returned.
type stateROS struct {
	*mockROS
	mu         sync.Mutex
	now        func() time.Time
	nextID     int
	entries    map[string]*stateEntry // by address
	during     func()
	duringDone chan struct{}
}

type stateEntry struct {
	id, comment string
	end         time.Time // zero: no timeout
}

func newStateROS(now func() time.Time) *stateROS {
	return &stateROS{mockROS: &mockROS{}, now: now, entries: map[string]*stateEntry{}}
}

func (r *stateROS) runDuring() {
	r.mu.Lock()
	f, done := r.during, r.duringDone
	r.during = nil
	r.mu.Unlock()
	if f != nil {
		go func() {
			defer close(done)
			f()
		}()
	}
}

// liveLocked returns addr's entry if it has not run out. r.mu must be held.
func (r *stateROS) liveLocked(addr string) *stateEntry {
	e := r.entries[addr]
	if e == nil {
		return nil
	}
	if !e.end.IsZero() && !e.end.After(r.now()) {
		delete(r.entries, addr)
		return nil
	}
	return e
}

func (r *stateROS) byIDLocked(id string) (string, *stateEntry) {
	for addr, e := range r.entries {
		if e.id == id {
			if r.liveLocked(addr) == nil {
				return "", nil
			}
			return addr, e
		}
	}
	return "", nil
}

func (r *stateROS) endFor(timeout string) time.Time {
	if timeout == "" {
		return time.Time{}
	}
	return r.now().Add(time.Duration(ros.ParseMikroTikUptime(timeout) * float64(time.Second)))
}

// addLocked adds addr, or refreshes its entry as the client does: never
// shorter, a permanent ban on a timed entry gets MaxTimeout. kept reports an
// entry that kept a longer timeout, or none, and what it had left.
func (r *stateROS) addLocked(addr, timeout, comment string) (id string, kept *ros.KeptTimeoutError) {
	if e := r.liveLocked(addr); e != nil {
		left := ""
		if !e.end.IsZero() {
			left = ros.DurationToMikroTik(e.end.Sub(r.now()))
		}
		switch {
		case timeout == "" && !e.end.IsZero():
			e.end = r.endFor(ros.DurationToMikroTik(ros.MaxTimeout))
		case timeout == "":
		case e.end.IsZero() || ros.ParseMikroTikUptime(left) > ros.ParseMikroTikUptime(timeout):
			kept = &ros.KeptTimeoutError{ID: e.id, Timeout: left}
		default:
			e.end = r.endFor(timeout)
		}
		e.comment = comment
		return e.id, kept
	}
	r.nextID++
	id = fmt.Sprintf("*%X", r.nextID)
	r.entries[addr] = &stateEntry{id: id, comment: comment, end: r.endFor(timeout)}
	return id, nil
}

func (r *stateROS) AddAddress(_, _, address, timeout, comment string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, kept := r.addLocked(ros.NormalizeAddress(address, "ip"), timeout, comment)
	if kept != nil {
		return id, kept
	}
	return id, nil
}

func (r *stateROS) FindAddress(_, list, address string) (*ros.AddressEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	addr := ros.NormalizeAddress(address, "ip")
	e := r.liveLocked(addr)
	if e == nil {
		return nil, ros.ErrNotFound
	}
	return &ros.AddressEntry{ID: e.id, Address: addr, List: list, Comment: e.comment}, nil
}

func (r *stateROS) UpdateAddressTimeout(_, id, timeout string) error {
	r.runDuring()
	r.mu.Lock()
	defer r.mu.Unlock()
	_, e := r.byIDLocked(id)
	if e == nil {
		return ros.ErrNotFound
	}
	e.end = r.endFor(timeout)
	return nil
}

func (r *stateROS) RemoveAddress(_, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	addr, e := r.byIDLocked(id)
	if e == nil {
		return ros.ErrNotFound
	}
	delete(r.entries, addr)
	return nil
}

func (r *stateROS) ListAddresses(_ context.Context, _, list, _ string) ([]ros.AddressEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ros.AddressEntry
	for addr := range r.entries {
		e := r.liveLocked(addr)
		if e == nil {
			continue
		}
		timeout := ""
		if !e.end.IsZero() {
			timeout = ros.DurationToMikroTik(e.end.Sub(r.now()))
		}
		out = append(out, ros.AddressEntry{ID: e.id, Address: addr, List: list, Timeout: timeout, Comment: e.comment})
	}
	return out, nil
}

// BulkAddAddresses adds as the script method does: no ids come back.
func (r *stateROS) BulkAddAddresses(_ context.Context, _, _ string, entries []ros.BulkEntry) (int, []ros.BulkEntry, error) {
	r.runDuring()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range entries {
		if _, kept := r.addLocked(ros.NormalizeAddress(entries[i].Address, "ip"), entries[i].Timeout, entries[i].Comment); kept != nil {
			entries[i].Timeout, entries[i].Kept = kept.Timeout, true
		}
	}
	return len(entries), nil, nil
}

// outlasts reports whether addr's entry ends after end.
func (r *stateROS) outlasts(addr string, end time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.liveLocked(addr)
	return e != nil && (e.end.IsZero() || e.end.After(end))
}

// onRouter reports whether addr has an entry that has not run out.
func (r *stateROS) onRouter(addr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.liveLocked(addr) != nil
}

// modelDecision is one decision of the invariant test's Local API.
type modelDecision struct {
	id        int64
	addr      string
	origin    string
	end       time.Time
	delivered bool // the stream has handed it to the decision loop
	seen      bool // a pass that read it has ended
}

// TestInvariants_RandomSequences drives the manager through random sequences
// against a router with state: live bans, some the stream delivers late (a
// pass can see them first), expiries and early deletions (sent, as the Local
// API sends them, for an address with no decision left), entries the router
// loses, and passes, some with a live ban landing inside their adds or
// extensions. After each step it checks that:
//   - every address with a decision the bouncer knows of is on the router,
//     but for one whose entry it lost since the last pass, or whose longest
//     decision ends within extendSlack (the margin that decides an extension);
//   - every entry on the router has an active decision (no over-blocking);
//   - the per-origin gauge is the count of the cache's origins, every origin
//     belongs to a cached address, every protected address has one, and it is
//     the origin of one of the address's longest known decisions;
//   - the active-decision gauge counts the addresses with known decisions.
func TestInvariants_RandomSequences(t *testing.T) {
	seeds := int64(500)
	if testing.Short() {
		seeds = 50
	}
	// INVARIANT_SEEDS runs more: 10,000 take about four minutes.
	if n, err := strconv.ParseInt(os.Getenv("INVARIANT_SEEDS"), 10, 64); err == nil && n > 0 {
		seeds = n
	}
	for seed := int64(1); seed <= seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { runInvariantSequence(t, seed) })
	}
}

func runInvariantSequence(t *testing.T, seed int64) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	router := newStateROS(clock)
	mgr := newTestManager(router.mockROS, ipv4OnlyConfig())
	mgr.ros = router
	mgr.clock = clock
	prefix := fmt.Sprintf("inv%d-", seed)
	origins := []string{prefix + "crowdsec", prefix + "CAPI", prefix + "cscli"}
	for _, o := range origins {
		metrics.SetActiveDecisionsByOrigin(o, 0) // a run before, with -count
	}
	durations := []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}

	var model []*modelDecision
	var nextID int64
	lost := map[string]bool{}
	// stale holds the addresses whose longest decision was deleted early
	// while others remain: the Local API sends no deletion for it (its
	// stream dedup), so the entry keeps its timeout and origin until the
	// next pass.
	stale := map[string]bool{}
	activeKnown := func(addr string) []*modelDecision {
		var out []*modelDecision
		for _, d := range model {
			if d.addr == addr && d.end.After(now) && (d.delivered || d.seen) {
				out = append(out, d)
			}
		}
		return out
	}
	toDecision := func(d *modelDecision) *crowdsec.Decision {
		return &crowdsec.Decision{ID: d.id, Proto: "ip", Value: d.addr, Type: "ban", Origin: d.origin, Duration: d.end.Sub(now)}
	}
	newDecision := func() *modelDecision {
		nextID++
		d := &modelDecision{
			id:     nextID,
			addr:   fmt.Sprintf("10.9.%d.%d", seed%200, rng.Intn(6)+1),
			origin: origins[rng.Intn(len(origins))],
			end:    now.Add(durations[rng.Intn(len(durations))] + time.Duration(rng.Intn(600))*time.Second),
		}
		model = append(model, d)
		return d
	}
	deliver := func(d *modelDecision) {
		d.delivered = true
		mgr.liveBan(toDecision(d))
	}
	// sendUnbans sends, as the Local API does, one deletion per address of
	// gone whose decisions have all ended: its longest.
	sendUnbans := func(gone []*modelDecision) {
		byAddr := map[string]*modelDecision{}
		for _, d := range gone {
			if cur, ok := byAddr[d.addr]; !ok || d.end.After(cur.end) {
				byAddr[d.addr] = d
			}
		}
		for addr, d := range byAddr {
			stillActive := false
			for _, m := range model {
				if m.addr == addr && m.end.After(now) {
					stillActive = true
				}
			}
			if !stillActive {
				dd := toDecision(d)
				dd.Duration = 0
				mgr.liveUnban(dd)
			}
		}
	}
	advance := func(dt time.Duration) {
		now = now.Add(dt)
		var gone, kept []*modelDecision
		for _, d := range model {
			if d.end.After(now) {
				kept = append(kept, d)
			} else {
				gone = append(gone, d)
			}
		}
		model = kept
		sendUnbans(gone)
	}
	snapshot := func() []*crowdsec.Decision {
		out := make([]*crowdsec.Decision, 0, len(model))
		for _, d := range model {
			out = append(out, toDecision(d))
		}
		return out
	}
	pass := func(withLive bool, step *string) {
		snapped := append([]*modelDecision(nil), model...)
		snap := snapshot()
		mgr.beginPass()
		var liveDone chan struct{}
		if withLive {
			// A live ban lands inside the pass's adds or extensions.
			liveDone = make(chan struct{})
			router.mu.Lock()
			router.duringDone = liveDone
			router.mu.Unlock()
			router.during = func() {
				d := newDecision()
				*step += fmt.Sprintf(" (live ban %s %s %s inside)", d.addr, d.origin, d.end.Sub(now))
				deliver(d)
			}
		}
		if err := mgr.reconcileAddresses(context.Background(), snap); err != nil {
			t.Fatal(err)
		}
		router.mu.Lock()
		started := router.during == nil
		router.during = nil
		router.mu.Unlock()
		if withLive && started {
			// The decision loop settles the pass once its live ban is done.
			select {
			case <-liveDone:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: the live ban inside the pass never finished", *step)
			}
		}
		mgr.settleLive()
		for _, d := range snapped {
			d.seen = true
		}
		lost = map[string]bool{}
		stale = map[string]bool{}
	}

	check := func(step string) {
		t.Helper()
		known := map[string]time.Time{} // address: its longest known decision's end
		for _, d := range model {
			if d.end.After(now) && (d.delivered || d.seen) && d.end.After(known[d.addr]) {
				known[d.addr] = d.end
			}
		}
		protected := map[string]bool{}
		for addr, latest := range known {
			if !lost[addr] && latest.Sub(now) > extendSlack+time.Second {
				protected[addr] = true
				if !router.onRouter(addr) {
					t.Fatalf("%s: %s has a known decision until %s but is not on the router", step, addr, latest.Sub(now))
				}
			}
		}
		listed, _ := router.ListAddresses(context.Background(), "ip", "l", "")
		for _, e := range listed {
			stillActive := false
			for _, d := range model {
				if d.addr == e.Address && d.end.After(now) {
					stillActive = true
				}
			}
			if !stillActive {
				t.Fatalf("%s: %s is on the router (%s left) with no active decision", step, e.Address, e.Timeout)
			}
		}
		mgr.cacheMu.RLock()
		hist := map[string]int64{}
		var bad string
		for addr, origin := range mgr.addressOrigin {
			if _, cached := mgr.addressCache[addr]; !cached {
				bad = fmt.Sprintf("%s has an origin but is not cached", addr)
			}
			hist[origin]++
			// An entry that outlasts all its decisions, which only a decision
			// deleted early with no deletion sent leaves, holds no ban that
			// needs a longer timeout: a new one does not move its origin, and
			// the next pass sets it.
			if latest, ok := known[addr]; ok && protected[addr] && !stale[addr] && !router.outlasts(addr, latest.Add(extendSlack)) {
				match := false
				for _, d := range activeKnown(addr) {
					if d.origin == origin && !d.end.Before(latest.Add(-extendSlack-time.Second)) {
						match = true
					}
				}
				if !match {
					var ds []string
					for _, d := range model {
						if d.addr == addr {
							ds = append(ds, fmt.Sprintf("{id %d %s ends +%s delivered=%v seen=%v}", d.id, d.origin, d.end.Sub(now), d.delivered, d.seen))
						}
					}
					bad = fmt.Sprintf("%s counts under %s, not a longest known decision's origin: %s", addr, origin, strings.Join(ds, " "))
				}
			}
		}
		for addr := range protected {
			if _, has := mgr.addressOrigin[addr]; !has {
				bad = fmt.Sprintf("%s is protected but counts under no origin", addr)
			}
		}
		mgr.cacheMu.RUnlock()
		if bad != "" {
			t.Fatalf("%s: %s", step, bad)
		}
		gauge := metrics.GetActiveDecisionsByOrigin()
		for _, o := range origins {
			if gauge[o] != hist[o] {
				t.Fatalf("%s: gauge %s=%d, cache counts %d", step, o, gauge[o], hist[o])
			}
		}
		// An address can count with only a decision the stream has not
		// delivered yet left: it counted for one deleted since.
		anyActive := map[string]bool{}
		for _, d := range model {
			if d.end.After(now) {
				anyActive[d.addr] = true
			}
		}
		if ipv4, _ := metrics.GetActiveDecisionsByIPType(); ipv4 < int64(len(known)) || ipv4 > int64(len(anyActive)) {
			t.Fatalf("%s: active gauge %d, %d addresses with known decisions, %d with any", step, ipv4, len(known), len(anyActive))
		}
	}

	pass(false, new(string)) // as at start
	var late []*modelDecision
	for i := range 150 {
		var step string
		switch op := rng.Intn(20); {
		case op < 7:
			d := newDecision()
			step = fmt.Sprintf("%d ban %s %s %s", i, d.addr, d.origin, d.end.Sub(now))
			if rng.Intn(3) == 0 {
				step += " (late)"
				late = append(late, d)
			} else {
				deliver(d)
			}
		case op < 9:
			step = fmt.Sprintf("%d deliver %d late", i, len(late))
			for _, d := range late {
				if d.end.After(now) && slices.Contains(model, d) {
					deliver(d)
				}
			}
			late = nil
		case op < 13:
			dt := time.Duration(rng.Intn(5400)+1) * time.Second
			step = fmt.Sprintf("%d advance %s", i, dt)
			advance(dt)
		case op < 15:
			if len(model) == 0 {
				continue
			}
			k := rng.Intn(len(model))
			d := model[k]
			step = fmt.Sprintf("%d delete %s %s early", i, d.addr, d.origin)
			model = append(model[:k], model[k+1:]...)
			for _, m := range model {
				if m.addr == d.addr && m.end.After(now) {
					stale[d.addr] = true
				}
			}
			sendUnbans([]*modelDecision{d})
		case op < 16:
			listed, _ := router.ListAddresses(context.Background(), "ip", "l", "")
			if len(listed) == 0 {
				continue
			}
			e := listed[rng.Intn(len(listed))]
			step = fmt.Sprintf("%d router loses %s", i, e.Address)
			_ = router.RemoveAddress("ip", e.ID)
			lost[e.Address] = true
		default:
			step = fmt.Sprintf("%d pass", i)
			pass(rng.Intn(2) == 0, &step)
		}
		if testing.Verbose() {
			t.Log(step)
		}
		check(step)
	}
}
