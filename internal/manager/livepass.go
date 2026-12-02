package manager

import (
	"maps"
	"slices"

	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	"github.com/jmrplens/cs-routeros-bouncer/internal/metrics"
	rosClient "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// Live decisions during a reconciliation pass.
//
// A pass works from a snapshot of the active decisions and a listing of the
// router, both taken at its start, and can run for minutes while the router's
// CPU is busy. The decision loop applies live bans and unbans meanwhile, and
// notes each in a journal (passLive) that lives as long as the pass:
//
//   - the pass expects what each noted decision's last word says, and leaves
//     an address to the live path when the live path acted on it: it neither
//     adds nor removes it, and its cache refresh does not touch it
//     (reconcileDiff.leaveToLive). A decision that did nothing because the
//     cache answered it, which may be stale (the router rebooted, an entry
//     was removed by hand), leaves the address to the pass's repair;
//   - once the pass ends, settleLive brings each noted address to that last
//     word, since a decision noted after the pass planned can still meet the
//     pass's adds and removals, and sets the active-decision gauges from what
//     the pass expected and those last words.
//
// A decision is counted once: when it arrives, or, if it did nothing then,
// when settleLive applies it.

// liveDuringPass is the last live decision on one address while a
// reconciliation pass runs.
type liveDuringPass struct {
	d       *crowdsec.Decision
	ban     bool // a ban; false, an unban
	counted bool // its metrics were recorded when it arrived
	// settled: the live path settled the ban for good, since a foreign entry
	// holds the address or the router refused it; trying again would get the
	// same answer.
	settled bool
	// done: the live path has finished applying it. Until then its outcome,
	// and whether it counts, is not known.
	done bool
	// passDeferred: a pass added the address while the live path was still
	// applying it, and left the count to it (liveBanCounts). settleLive
	// counts it if the live path did not.
	passDeferred bool
	// self is the journal's record, for a copy (liveFor) to reach it after a
	// later decision has replaced it in the journal.
	self *liveDuringPass
}

// owned reports whether the live path acted on the router for e's address,
// adding or removing it, or settled it for good: the pass then leaves the
// address alone. counted is set exactly when the live path added or removed.
func (e liveDuringPass) owned() bool {
	return e.counted || e.settled
}

// beginPass opens the journal of the pass about to run.
func (m *Manager) beginPass() {
	m.passMu.Lock()
	defer m.passMu.Unlock()
	m.passLive = make(map[string]*liveDuringPass)
	m.passDesired = make(map[string]map[string]*crowdsec.Decision)
}

// noteLive records d as the last live decision on its address, and returns
// the record; nil when no pass runs.
func (m *Manager) noteLive(d *crowdsec.Decision, ban bool) *liveDuringPass {
	if d == nil {
		return nil
	}
	m.passMu.Lock()
	defer m.passMu.Unlock()
	if m.passLive == nil {
		return nil
	}
	key := rosClient.NormalizeAddress(d.Value, d.Proto)
	if prev := m.passLive[key]; prev != nil {
		// The decision loop applies one decision at a time: prev is done.
		recordDeferred(prev)
	}
	e := &liveDuringPass{d: d, ban: ban}
	e.self = e
	m.passLive[key] = e
	return e
}

// markCounted records that e's metrics were recorded.
func (m *Manager) markCounted(e *liveDuringPass) {
	if e == nil {
		return
	}
	m.passMu.Lock()
	defer m.passMu.Unlock()
	e.counted = true
}

// markSettled records that the live path settled e for good.
func (m *Manager) markSettled(e *liveDuringPass) {
	if e == nil {
		return
	}
	m.passMu.Lock()
	defer m.passMu.Unlock()
	e.settled = true
}

// liveBan is the decision loop's ban: noted for the running pass, if any,
// then applied as handleBan applies it.
func (m *Manager) liveBan(d *crowdsec.Decision) (reconcileOwed bool) {
	m.noteStreamed(d)
	e := m.noteLive(d, true)
	defer m.markDone(e)
	switch m.ban(d, true) {
	case banAdded:
		m.markCounted(e)
	case banLeftAlone:
		m.markSettled(e)
	case banFailed:
		return true
	case banIgnored, banCached:
	}
	return false
}

// markPassDeferred records that the pass left its count to rec, a live ban
// still being applied when the pass looked. If a later decision has replaced
// rec in the journal since, rec is done, as the decision loop applies one
// decision at a time, and settleLive will not see it: it is counted now if
// nothing counted it.
func (m *Manager) markPassDeferred(rec *liveDuringPass) {
	if rec == nil {
		return
	}
	m.passMu.Lock()
	defer m.passMu.Unlock()
	rec.passDeferred = true
	if rec.done && m.passLive[rosClient.NormalizeAddress(rec.d.Value, rec.d.Proto)] != rec {
		recordDeferred(rec)
	}
}

// markDone records that the live path finished applying e.
func (m *Manager) markDone(e *liveDuringPass) {
	if e == nil {
		return
	}
	m.passMu.Lock()
	defer m.passMu.Unlock()
	e.done = true
}

// liveUnban is the decision loop's unban: noted for the running pass, if any,
// then applied as handleUnban applies it.
func (m *Manager) liveUnban(d *crowdsec.Decision) {
	e := m.noteLive(d, false)
	if m.unban(d, true) {
		m.markCounted(e)
	}
}

// liveFor returns a copy of the journal's records for proto's addresses, nil
// when no pass runs.
func (m *Manager) liveFor(proto string) map[string]liveDuringPass {
	m.passMu.Lock()
	defer m.passMu.Unlock()
	if len(m.passLive) == 0 {
		return nil
	}
	live := make(map[string]liveDuringPass)
	for addr, e := range m.passLive {
		if e.d.Proto == proto {
			live[addr] = *e
		}
	}
	return live
}

// notePassDesired records what the running pass expects for proto.
func (m *Manager) notePassDesired(proto string, desired map[string]*crowdsec.Decision) {
	m.passMu.Lock()
	defer m.passMu.Unlock()
	if m.passDesired != nil {
		m.passDesired[proto] = maps.Clone(desired)
	}
}

// leaveToLive makes the pass expect what each live decision's last word says,
// and leaves the addresses the live path owns to it: the pass neither adds
// nor removes those.
func (diff *reconcileDiff) leaveToLive(proto string, live map[string]liveDuringPass, foreign map[string]struct{}, commentPrefix string) {
	if len(live) == 0 {
		return
	}
	for addr, e := range live {
		if e.ban {
			// The entry is still owed the longest decision on the address.
			if kept, ok := diff.shouldExist[addr]; !ok || !outlasts(kept, e.d) {
				diff.shouldExist[addr] = e.d
			}
		} else {
			delete(diff.shouldExist, addr)
		}
	}
	diff.toAdd = slices.DeleteFunc(missingAddressEntries(diff.shouldExist, diff.currentMap, foreign, commentPrefix), func(entry rosClient.BulkEntry) bool {
		e, noted := live[rosClient.NormalizeAddress(entry.Address, proto)]
		return noted && e.owned()
	})
	diff.toRemove = slices.DeleteFunc(staleAddressEntries(diff.shouldExist, diff.currentMap), func(entry rosClient.AddressEntry) bool {
		e, noted := live[entry.Address]
		return noted && e.owned()
	})
}

// settleLive closes the pass's journal and brings each address a live
// decision touched during the pass to that decision's last word, counting it
// only if it was not counted when it arrived. It then sets the
// active-decision gauges, and reports whether a ban it could not make owes a
// reconcile. It runs on the decision loop once the pass has ended.
func (m *Manager) settleLive() (reconcileOwed bool) {
	m.passMu.Lock()
	live, desired := m.passLive, m.passDesired
	m.passLive, m.passDesired = nil, nil
	m.passMu.Unlock()
	if len(live) == 0 {
		return false
	}
	for _, e := range live {
		if e.ban {
			outcome := banLeftAlone
			if !e.settled {
				outcome = m.ban(e.d, !e.counted)
			}
			if outcome == banFailed {
				reconcileOwed = true
			}
			if outcome != banAdded {
				recordDeferred(e)
			}
			continue
		}
		m.unban(e.d, !e.counted)
	}
	m.recountActive(live, desired)
	return reconcileOwed
}

// recordDeferred counts e, a finished live ban the pass left its count to,
// if nothing counted it: the pass added its address, so it took effect. It
// runs when settleLive is done with e, unless settleLive's own ban added and
// counted it, or when a later live decision replaces e in the journal.
func recordDeferred(e *liveDuringPass) {
	if e.ban && e.passDeferred && !e.counted {
		e.counted = true
		metrics.RecordDecision("ban", metricsProtoName(e.d.Proto), e.d.Origin)
	}
}

// recountActive sets the active-decision gauges from what the pass expected
// for each protocol it read and the last word of each live decision: what the
// gauges would show had the decisions waited for the pass to end. An address
// counts under its longest decision, as in the pass's plan (leaveToLive), and
// the cache records that origin for it (noteOrigins). Like
// reconcileAddresses, it sets the per-origin gauge only when the pass read
// every list.
func (m *Manager) recountActive(live map[string]*liveDuringPass, desired map[string]map[string]*crowdsec.Decision) {
	origins := map[string]int64{}
	for proto, expected := range desired {
		merged := maps.Clone(expected)
		touched := make(map[string]*crowdsec.Decision)
		for addr, e := range live {
			if e.d.Proto != proto {
				continue
			}
			if !e.ban {
				delete(merged, addr)
				continue
			}
			if kept, ok := merged[addr]; !ok || outlasts(e.d, kept) {
				merged[addr] = e.d
			}
			touched[addr] = merged[addr]
		}
		m.noteOrigins(touched, nil)
		metrics.SetActiveDecisions(metricsProtoName(proto), len(merged))
		mergeOriginCounts(origins, originCounts(merged))
	}
	if len(desired) == len(m.enabledProtos()) {
		metrics.ReplaceActiveDecisionsByOrigin(origins)
	}
}

// dropPassJournal closes the pass's journal without settling it: the pass was
// stopped on the way out.
func (m *Manager) dropPassJournal() {
	m.passMu.Lock()
	defer m.passMu.Unlock()
	m.passLive, m.passDesired = nil, nil
}

// noteStreamed records that the stream has handed d to the manager: no pass
// counts its id, or a lower one, as ahead of the stream any more.
func (m *Manager) noteStreamed(d *crowdsec.Decision) {
	if d == nil {
		return
	}
	for {
		seen := m.streamedID.Load()
		if d.ID <= seen || m.streamedID.CompareAndSwap(seen, d.ID) {
			return
		}
	}
}

// aheadOfStream returns the addresses of toAdd none of whose decisions in
// the pass's snapshot the stream had handed over at streamed: the pass adds
// them before their live ban, which then finds them cached. A decision
// without an id counts as handed over.
func aheadOfStream(proto string, decisions []*crowdsec.Decision, toAdd []rosClient.BulkEntry, streamed int64) map[string]bool {
	if len(toAdd) == 0 {
		return nil
	}
	ahead := make(map[string]bool, len(toAdd))
	for _, entry := range toAdd {
		ahead[rosClient.NormalizeAddress(entry.Address, proto)] = true
	}
	for _, d := range decisions {
		if d.Proto != proto || d.ID > streamed {
			continue
		}
		addr := rosClient.NormalizeAddress(d.Value, proto)
		if ahead[addr] {
			ahead[addr] = false
		}
	}
	return ahead
}

// liveBanCounts reports whether a live ban for addr, one the pass did not
// plan with as finished (before, the journal copy the pass planned with, had
// no record for it, another decision, or one still being applied), counts the
// decision instead of the pass: it counted it, or it is still being applied
// (the pass then marks it passDeferred). One that finished without counting,
// as the pass's adds had cached the address by then, leaves the count to the
// pass.
func liveBanCounts(before, now map[string]liveDuringPass, addr string) bool {
	e, ok := now[addr]
	if !ok || !e.ban {
		return false
	}
	if prev, had := before[addr]; had && prev.d == e.d && prev.done {
		return false
	}
	return e.counted || !e.done
}
