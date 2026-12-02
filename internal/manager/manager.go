package manager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/jmrplens/cs-routeros-bouncer/internal/config"
	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
	"github.com/jmrplens/cs-routeros-bouncer/internal/metrics"
	"github.com/jmrplens/cs-routeros-bouncer/internal/metrics/lapi"
	rosClient "github.com/jmrplens/cs-routeros-bouncer/internal/routeros"
)

// Manager-level constants define RouterOS comment signatures and channel sizing.
const (
	// defaultCommentPrefix is the fallback prefix for MikroTik resources when
	// no custom comment_prefix is set in the configuration.
	defaultCommentPrefix = "crowdsec-bouncer"

	// ruleSignature is a fixed, non-configurable identifier embedded in every
	// comment created by the bouncer (firewall rules and address list entries).
	// It allows reliable cleanup after a crash regardless of the configured
	// comment_prefix, since searching for this signature always finds all
	// bouncer-created resources.
	ruleSignature = "@cs-routeros-bouncer"

	// channelBuffer is the buffer size for decision channels.
	channelBuffer = 256
)

// Connection retry settings (vars so tests can override).
var (
	connectRetryInterval             = 10 * time.Second
	connectRetryTimeout              = 3 * time.Minute
	initialDecisionCollectionTimeout = 10 * time.Second
	initialDecisionIdleTimeout       = 3 * time.Second
	initialDecisionWaitLogInterval   = 30 * time.Second
)

// Manager orchestrates the CrowdSec stream and MikroTik firewall operations.
type Manager struct {
	cfg     config.Config
	ros     RouterOSClient
	pool    routerOSPool
	stream  CrowdSecStream
	logger  zerolog.Logger
	version string

	// Track created firewall rule IDs for cleanup
	ruleIDs map[string]string // comment -> .id
	ruleMu  sync.Mutex

	// addressCache tracks addresses known to be on the router (for fast-path unban).
	// Protected by cacheMu. Keys are normalized addresses (e.g., "1.2.3.4", "::1/128").
	// addressCache maps a normalised address to the RouterOS .id of its
	// address-list entry, or "" when the id is not known. Storing the id costs
	// nothing — refreshAddressCache already receives the full entries — and it
	// is what lets an unban delete by id instead of paying a full table
	// traversal to look one up. See unban for why a stale id is safe.
	addressCache map[string]string
	// addressEnds holds, for cached addresses whose entry's timeout is known,
	// when that entry ends; the zero time means it has no timeout. It comes
	// from the listing of a pass and from every add or extension the bouncer
	// makes, and lets a live ban see that its decision outlasts the entry
	// (see extendedTimeout). Same keys as addressCache, protected by cacheMu;
	// nil until the first end is known.
	addressEnds map[string]time.Time
	// extendMu serializes extensions of an entry's timeout, by a pass
	// (extendShortEntry) or a live ban (extendLive), from the check of the
	// cache to its update, so a shorter one never overwrites a longer one.
	extendMu sync.Mutex
	// mayLast holds, for an address whose timeout write failed, the end the
	// write asked for: it may have reached the router (mayLastUntil).
	// Protected by cacheMu, and cleared with the address's end.
	mayLast map[string]time.Time
	// addressOrigin is the origin each cached address counts under in the
	// per-origin active gauge, and originCount how many count under each:
	// the gauge is originCount, written whenever it changes (setOriginLocked,
	// dropOriginLocked), so the two cannot drift apart. A ban records its
	// decision's origin, a pass its expected decision's, and dropping the
	// address from the cache drops its origin. Protected by cacheMu.
	addressOrigin map[string]string
	originCount   map[string]int64
	// streamedID is the highest Local API decision id the stream has handed
	// to the manager. A pass's decision above it has not come through the
	// stream yet: the pass applies it first, and counts it as the stream
	// would, under its own origin.
	streamedID atomic.Int64
	// uncertain holds addresses whose add failed without the router refusing
	// it: the add may still have reached the router. They are not cached, so a
	// live ban adds them, and an unban looks them up instead of skipping them.
	// The next listing of their protocol settles them. Same keys as
	// addressCache, mapped to the protocol, protected by cacheMu.
	uncertain map[string]string
	cacheMu   sync.RWMutex

	// lastBoot is when the router booted, as of the last reboot check; zero
	// before the first. Written by Start before the watcher starts, then read
	// and written only by watchReboots.
	lastBoot time.Time
	// clock returns the current time; nil means time.Now.
	clock func() time.Time

	// retryDelay is the wait before the reconcile retry owed, 0 when none is.
	// Only Start and the decision loop, run one after the other, use it.
	retryDelay time.Duration
	// retryAt is when the reconcile retry owed runs. Like retryDelay, used by
	// Start and then only by processLiveDecisions.
	retryAt time.Time

	// pacer slows reconciliation bulk work down while the router's CPU is
	// busy (mikrotik.cpu_limit). nil, in tests that build a Manager by hand,
	// never waits: see pacing. routerPacer is the same pacer, for the
	// connection pool's clients; nil leaves the pool unpaced.
	pacer       bulkPacer
	routerPacer *rosClient.Pacer

	// passLive holds, while a reconciliation pass runs, the last live decision
	// on each address it touched, by normalized address; nil when no pass
	// runs. See livepass.go. passDesired is what that pass expected, per
	// protocol it read. Both protected by passMu.
	passLive    map[string]*liveDuringPass
	passDesired map[string]map[string]*crowdsec.Decision
	passMu      sync.Mutex
}

// rebootCheckInterval is how often watchReboots reads the router uptime to
// notice a reboot, which empties the router of every dynamic entry.
var rebootCheckInterval = time.Minute

// reconcileRetryInterval is how long the decision loop waits before it retries
// a failed reconcile, and before the reconcile a failed live ban owes. Each
// further failure doubles the wait, up to reconcileRetryMax, or
// snapshotRetryMax while the snapshot fails.
var reconcileRetryInterval = time.Minute

// reconcileRetryMax bounds the wait between reconcile retries, so an add the
// router refuses every time costs a full pass at most once an hour.
var reconcileRetryMax = time.Hour

// snapshotRetryMax bounds the wait while the active-decision snapshot fails:
// the router is not the problem, and its lists should be back soon after LAPI.
var snapshotRetryMax = 5 * time.Minute

// rebootSlack is how far the computed boot time may move forward without
// counting as a reboot: uptime has a resolution of a second, and the read
// takes its time.
const rebootSlack = 30 * time.Second

// reconcileCalmWaitMax bounds how long a periodic pass, or a retry, waits for
// the router's CPU to drop below mikrotik.cpu_limit before it starts anyway:
// live decisions wait meanwhile, as they do during a pass.
var reconcileCalmWaitMax = time.Minute

type firewallRuleRef struct {
	Comment string
	ID      string
}

type routerOSPool interface {
	Connect() error
	Close()
	RemoveAddresses(ctx context.Context, proto string, entries []rosClient.AddressEntry) []error
	AddAddresses(ctx context.Context, proto, list string, entries []rosClient.BulkEntry) (added int, failed []rosClient.BulkEntry, errs []error)
}

// bulkPacer is the part of routeros.Pacer the manager waits on.
type bulkPacer interface {
	Entry(ctx context.Context) (release func(), err error)
	WaitCalm(ctx context.Context, most time.Duration) error
	Waited() time.Duration
	Rest()
}

// noPacing never waits: the pacer of a Manager built without one.
type noPacing struct{}

func (noPacing) Entry(context.Context) (func(), error) {
	return func() {
		// Nothing to release: noPacing never takes a turn.
	}, nil
}

func (noPacing) WaitCalm(context.Context, time.Duration) error { return nil }
func (noPacing) Waited() time.Duration                         { return 0 }

func (noPacing) Rest() {
	// Nothing to end: noPacing never slows down.
}

// pacing returns the manager's pacer, or one that never waits.
func (m *Manager) pacing() bulkPacer {
	if m.pacer == nil {
		return noPacing{}
	}
	return m.pacer
}

// NewManager creates a new bouncer manager.
func NewManager(cfg config.Config, version string) *Manager {
	client := rosClient.NewClient(cfg.MikroTik)
	client.SetOwnerPrefix(commentPrefixOf(cfg))
	pacer := newRouterPacer(cfg, client)
	return &Manager{
		cfg:          cfg,
		ros:          client,
		stream:       crowdsec.NewStream(cfg.CrowdSec, version),
		logger:       log.With().Str("component", "manager").Logger(),
		version:      version,
		ruleIDs:      make(map[string]string),
		addressCache: make(map[string]string),
		pacer:        pacer,
		routerPacer:  pacer,
	}
}

// newRouterPacer returns the pacer of mikrotik.cpu_limit, reading the
// router's cpu-load through client and reporting to the metrics, and hands
// it to client.
func newRouterPacer(cfg config.Config, client *rosClient.Client) *rosClient.Pacer {
	pacer := rosClient.NewPacer(cfg.MikroTik.CPULimit, func(ctx context.Context) (int, error) {
		sr, err := client.GetSystemResourcesContext(ctx)
		if err != nil {
			return 0, err
		}
		return sr.CPULoad, nil
	})
	pacer.SetHooks(rosClient.PacerHooks{
		Load:      func(load int) { metrics.SetRouterOSCPULoad(float64(load)) },
		Throttled: metrics.SetRouterOSThrottled,
		Waited:    func(d time.Duration) { metrics.AddRouterOSThrottleSeconds(d.Seconds()) },
	})
	client.SetPacer(pacer)
	return pacer
}

// commentPrefix returns the effective comment prefix from config,
// falling back to defaultCommentPrefix if not set.
func (m *Manager) commentPrefix() string {
	return commentPrefixOf(m.cfg)
}

// commentPrefixOf is the comment prefix of cfg, or the default.
func commentPrefixOf(cfg config.Config) string {
	if cfg.Firewall.CommentPrefix != "" {
		return cfg.Firewall.CommentPrefix
	}
	return defaultCommentPrefix
}

// connectWithRetry attempts to connect to the MikroTik router, retrying every
// connectRetryInterval for up to connectRetryTimeout. If the context is
// canceled during the retry loop, it returns immediately.
func (m *Manager) connectWithRetry(ctx context.Context) error {
	maxAttempts := int(connectRetryTimeout/connectRetryInterval) + 1
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := m.ros.Connect(); err != nil {
			lastErr = err
			metrics.SetConnected(false)

			if attempt == maxAttempts {
				break
			}

			remaining := connectRetryTimeout - time.Duration(attempt)*connectRetryInterval
			m.logger.Warn().
				Err(err).
				Int("attempt", attempt).
				Int("max_attempts", maxAttempts).
				Dur("retry_in", connectRetryInterval).
				Dur("remaining", remaining).
				Msg("failed to connect to MikroTik, retrying...")

			timer := time.NewTimer(connectRetryInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("connecting to MikroTik: context canceled during retry: %w", ctx.Err())
			case <-timer.C:
			}
			continue
		}

		if attempt > 1 {
			m.logger.Info().Int("attempt", attempt).Msg("successfully connected to MikroTik after retry")
		}
		metrics.SetConnected(true)
		return nil
	}

	return fmt.Errorf("connecting to MikroTik: exhausted %d attempts over %v: %w",
		maxAttempts, connectRetryTimeout, lastErr)
}

// Start initializes all components and begins processing decisions.
func (m *Manager) Start(ctx context.Context) error {
	metrics.SetStartTime()
	if err := m.connectWithRetry(ctx); err != nil {
		return err
	}
	m.configureConnectionPool()
	m.recordRouterIdentity()
	m.recordConfigInfo()

	m.cleanupStaleRules()
	if err := m.createFirewallRules(); err != nil {
		return fmt.Errorf("creating firewall rules: %w", err)
	}
	if err := m.stream.Init(); err != nil {
		return fmt.Errorf("initializing CrowdSec stream: %w", err)
	}

	m.startLAPIMetrics(ctx)
	m.startRouterOSMetrics(ctx)

	decisions, errCh := m.startCrowdSecStream(ctx)
	initialBans, initialDeletes, err := m.collectInitialDecisions(ctx, decisions, nil, errCh, m.stream.Synced())
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}

	for _, d := range initialBans {
		m.noteStreamed(d)
	}
	m.logInitialDecisions(initialBans, initialDeletes)
	// The boot time the reboot checks compare against, read before the pass:
	// a reboot during it removes what it adds. Without a reading, the pass's
	// start.
	m.routerRebooted(ctx)
	if m.lastBoot.IsZero() {
		m.lastBoot = m.now()
	}

	// The first pass runs beside the decision loop. The periodic ticker and
	// the reboot watcher start once it has ended: the first tick comes an
	// interval after it, and the watcher's first read catches a reboot
	// during it.
	var stopReconcile func() // set once the first pass has ended
	defer func() {
		if stopReconcile != nil {
			stopReconcile()
		}
	}()
	var watcher sync.WaitGroup
	defer watcher.Wait() // after stopWatch: no reboot check outlives Start
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	rebootC := make(chan struct{}, 1)
	l := &decisionLoop{m: m, initial: m.filterInitialBans(initialBans, initialDeletes)}
	l.afterFirst = func() {
		l.reconcileC, stopReconcile = m.reconciliationChannel()
		watcher.Go(func() { m.watchReboots(watchCtx, rebootC) })
	}
	l.start(ctx, passFirst)
	m.logger.Info().Msg("first reconciliation started, live decisions are applied meanwhile")
	return l.run(ctx, decisions, nil, errCh, rebootC)
}

// configureConnectionPool creates the optional RouterOS connection pool used by
// reconciliation removals and, with bulk_add_method api, its adds.
func (m *Manager) configureConnectionPool() {
	poolSize := m.cfg.MikroTik.PoolSize
	if maxSessions := m.ros.GetAPIMaxSessions(); maxSessions > 0 {
		limit := max(maxSessions-2, 1)
		if poolSize > limit {
			m.logger.Info().
				Int("configured", m.cfg.MikroTik.PoolSize).
				Int("max_sessions", maxSessions).
				Int("effective", limit).
				Msg("pool size capped by router API max-sessions")
			poolSize = limit
		}
	}
	m.pool = m.newConnectionPool(poolSize)
	if err := m.pool.Connect(); err != nil {
		m.logger.Warn().Err(err).Msg("could not create connection pool, falling back to single connection")
		m.pool = nil
	}
}

// newConnectionPool returns an unconnected pool whose clients know the comment
// prefix.
func (m *Manager) newConnectionPool(size int) *rosClient.Pool {
	pool := rosClient.NewPool(m.cfg.MikroTik, size)
	pool.SetOwnerPrefix(m.commentPrefix())
	pool.SetPacer(m.routerPacer)
	return pool
}

// recordRouterIdentity stores RouterOS identity labels for Prometheus metrics.
func (m *Manager) recordRouterIdentity() {
	identity, identityErr := m.ros.GetIdentity()
	if identityErr != nil {
		m.logger.Warn().Err(identityErr).Msg("could not retrieve RouterOS identity")
		metrics.SetInfo(m.version, "unknown")
	} else {
		m.logger.Info().Str("identity", identity).Msg("connected to RouterOS")
		metrics.SetInfo(m.version, identity)
	}
}

// recordConfigInfo publishes static runtime configuration labels to metrics.
func (m *Manager) recordConfigInfo() {
	metrics.SetConfigInfo(metrics.ConfigParams{
		CrowdSecAPIURL:           m.cfg.CrowdSec.APIURL,
		CrowdSecUpdateFrequency:  m.cfg.CrowdSec.UpdateFrequency.String(),
		CrowdSecOrigins:          m.cfg.CrowdSec.Origins,
		CrowdSecScopes:           m.cfg.CrowdSec.Scopes,
		CrowdSecDecisionTypes:    m.cfg.CrowdSec.SupportedDecisionTypes,
		CrowdSecRetryInitConnect: m.cfg.CrowdSec.RetryInitialConnect,
		CrowdSecTLS:              m.cfg.CrowdSec.CertPath != "",
		MikroTikAddress:          m.cfg.MikroTik.Address,
		MikroTikTLS:              m.cfg.MikroTik.TLS,
		MikroTikPoolSize:         m.cfg.MikroTik.PoolSize,
		MikroTikConnTimeout:      m.cfg.MikroTik.ConnectionTimeout.String(),
		MikroTikCmdTimeout:       m.cfg.MikroTik.CommandTimeout.String(),
		FWIPv4Enabled:            m.cfg.Firewall.IPv4.Enabled,
		FWIPv4List:               m.cfg.Firewall.IPv4.AddressList,
		FWIPv6Enabled:            m.cfg.Firewall.IPv6.Enabled,
		FWIPv6List:               m.cfg.Firewall.IPv6.AddressList,
		FWFilterEnabled:          m.cfg.Firewall.Filter.Enabled,
		FWFilterChains:           m.cfg.Firewall.Filter.Chains,
		FWRawEnabled:             m.cfg.Firewall.Raw.Enabled,
		FWRawChains:              m.cfg.Firewall.Raw.Chains,
		FWDenyAction:             m.cfg.Firewall.DenyAction,
		FWBlockOutput:            m.cfg.Firewall.BlockOutput.Enabled,
		FWRulePlacement:          m.cfg.Firewall.RulePlacementString(),
		FWCommentPrefix:          m.cfg.Firewall.CommentPrefix,
		FWLog:                    m.cfg.Firewall.Log,
		LogLevel:                 m.cfg.Logging.Level,
		LogFormat:                m.cfg.Logging.Format,
		MetricsEnabled:           m.cfg.Metrics.Enabled,
		MetricsListenAddr:        m.cfg.Metrics.ListenAddr,
		MetricsListenPort:        m.cfg.Metrics.ListenPort,
		MetricsPollInterval:      m.cfg.Metrics.RouterOSPollInterval.String(),
		MetricsTrackProcessed:    m.cfg.Metrics.TrackProcessed,
	})
}

// startLAPIMetrics starts CrowdSec usage-metrics reporting when configured.
func (m *Manager) startLAPIMetrics(ctx context.Context) {
	if m.cfg.CrowdSec.LapiMetricsInterval <= 0 {
		m.logger.Info().Msg("LAPI usage metrics reporting disabled")
		return
	}

	apiClient := m.stream.APIClient()
	logrusAdapter := crowdsec.NewLogrusAdapter(m.logger)
	metricsLogger := log.With().Str("component", "lapi-metrics").Logger()
	lapiProvider, providerErr := lapi.NewProvider(apiClient, m.cfg.CrowdSec.LapiMetricsInterval, logrusAdapter, metricsLogger)
	if providerErr != nil {
		m.logger.Warn().Err(providerErr).Msg("failed to initialize LAPI metrics, continuing without metrics reporting")
		return
	}

	lapiProvider.SetCounterCollector(m.collectLAPIFirewallCounters)
	m.logger.Info().Dur("interval", m.cfg.CrowdSec.LapiMetricsInterval).Msg("LAPI usage metrics reporting enabled")
	go func() {
		if runErr := lapiProvider.Run(ctx); runErr != nil {
			m.logLAPIProviderStop(ctx, runErr)
		}
	}()
}

// logLAPIProviderStop logs why the LAPI metrics provider stopped: at debug
// when the shutdown (ctx) stopped it, as a warning otherwise.
func (m *Manager) logLAPIProviderStop(ctx context.Context, err error) {
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		m.logger.Debug().Msg("LAPI metrics provider stopped")
		return
	}
	m.logger.Warn().Err(err).Msg("LAPI metrics provider stopped")
}

// collectLAPIFirewallCounters refreshes RouterOS byte/packet counters for LAPI deltas.
func (m *Manager) collectLAPIFirewallCounters() {
	fc, countersErr := m.ros.GetFirewallCounters(m.commentPrefix() + ":")
	if countersErr != nil {
		m.logger.Debug().Err(countersErr).Msg("failed to collect firewall counters for LAPI metrics")
		return
	}
	metrics.SetDroppedCounters(fc.DroppedBytes, fc.DroppedPkts)
	metrics.SetDroppedCountersByIPType(
		fc.DroppedIPv4Bytes, fc.DroppedIPv4Pkts,
		fc.DroppedIPv6Bytes, fc.DroppedIPv6Pkts,
	)
	if m.cfg.Metrics.TrackProcessed {
		metrics.SetProcessedCounters(
			fc.ProcessedIPv4Bytes, fc.ProcessedIPv4Pkts,
			fc.ProcessedIPv6Bytes, fc.ProcessedIPv6Pkts,
		)
	}
}

// startRouterOSMetrics starts periodic RouterOS system polling when metrics are enabled.
func (m *Manager) startRouterOSMetrics(ctx context.Context) {
	if m.cfg.Metrics.Enabled && m.cfg.Metrics.RouterOSPollInterval > 0 {
		interval := m.cfg.Metrics.RouterOSPollInterval
		m.logger.Info().Dur("interval", interval).Msg("RouterOS system metrics polling enabled")
		go m.collectSystemMetrics(ctx, interval)
	}
}

// startCrowdSecStream starts the CrowdSec stream and returns decision/error channels.
// Bans and deletions share one channel, deletions marked Deleted, so the
// decision loop applies them in the stream's order: with a channel each, a
// select that picked a pull's ban before an earlier pull's deletion of the
// same address, still queued while the loop worked through a large batch,
// removed the entry the ban had just added.
func (m *Manager) startCrowdSecStream(ctx context.Context) (decisions chan *crowdsec.Decision, errCh chan error) {
	decisions = make(chan *crowdsec.Decision, 2*channelBuffer)
	errCh = make(chan error, 1)
	go func() {
		if streamErr := m.stream.Run(ctx, decisions, decisions); streamErr != nil {
			errCh <- streamErr
		}
	}()
	return decisions, errCh
}

// collectInitialDecisions drains the startup decision burst before reconciliation.
//
// The burst ends when no decision has arrived for a while, but only once the
// LAPI has answered (synced). Until then an empty set means "no answer", not
// "no decisions": with retry_initial_connect the stream retries an unreachable
// LAPI silently, and reconciling on that empty set would remove every entry the
// bouncer owns, leaving the router unprotected until the LAPI came back. So it
// waits, logs, and leaves the address lists as they are.
func (m *Manager) collectInitialDecisions(ctx context.Context, banCh, deleteCh <-chan *crowdsec.Decision, errCh <-chan error, synced <-chan struct{}) ([]*crowdsec.Decision, map[string]struct{}, error) {
	m.logger.Info().Msg("bouncer started, collecting initial decisions for reconciliation")
	start := time.Now()
	burst := initialBurst{deleted: make(map[string]int)}
	idleTimeout := time.NewTimer(initialDecisionCollectionTimeout)
	defer idleTimeout.Stop()
	// waitingSynced is non-nil only while waiting for a late first answer, so
	// the select below wakes on it then and ignores it otherwise.
	var waitingSynced <-chan struct{}

	resetIdleTimer := func() {
		if !idleTimeout.Stop() {
			select {
			case <-idleTimeout.C:
			default:
			}
		}
		idleTimeout.Reset(initialDecisionIdleTimeout)
	}

	for {
		select {
		case <-ctx.Done():
			return nil, nil, nil
		case streamErr := <-errCh:
			return nil, nil, fmt.Errorf("CrowdSec stream error: %w", streamErr)
		case d := <-banCh:
			burst.add(d)
			resetIdleTimer()
		case d := <-deleteCh:
			burst.unban(d)
			resetIdleTimer()
		case <-idleTimeout.C:
			if isClosed(synced) {
				// The stream closes synced after queueing the whole answer, so
				// whatever the timer won the race against is still buffered.
				burst.drain(banCh, deleteCh)
				bans, deletes := burst.result()
				return bans, deletes, nil
			}
			m.logger.Warn().
				Dur("waited", time.Since(start)).
				Msg("no first answer from the CrowdSec LAPI yet (unreachable, or refusing the API key or certificate: the go-cs-bouncer 'failed to connect to LAPI' error says which): the first reconciliation waits for it, and the address lists on the router are left as they are")
			waitingSynced = synced
			idleTimeout.Reset(initialDecisionWaitLogInterval)
		case <-waitingSynced:
			m.logger.Info().Dur("waited", time.Since(start)).Msg("the CrowdSec LAPI answered, collecting its decisions")
			waitingSynced = nil
			resetIdleTimer()
		}
	}
}

// initialBurst accumulates the startup decisions in the order they came.
type initialBurst struct {
	bans    []*crowdsec.Decision
	banAt   []int          // each ban's position
	deleted map[string]int // each address's last deletion's position
	at      int
}

// add takes d from the channel bans share with deletions: a deletion is
// marked Deleted.
func (b *initialBurst) add(d *crowdsec.Decision) {
	if d != nil && d.Deleted {
		b.unban(d)
		return
	}
	b.ban(d)
}

func (b *initialBurst) ban(d *crowdsec.Decision) {
	b.at++
	b.bans = append(b.bans, d)
	b.banAt = append(b.banAt, b.at)
}

func (b *initialBurst) unban(d *crowdsec.Decision) {
	if d != nil {
		b.at++
		b.deleted[rosClient.NormalizeAddress(d.Value, d.Proto)] = b.at
	}
}

// result returns the bans no later deletion of their address cancels, and
// the addresses whose last word was a deletion: a ban after a deletion
// stands.
func (b *initialBurst) result() (bans []*crowdsec.Decision, deletes map[string]struct{}) {
	bans = make([]*crowdsec.Decision, 0, len(b.bans))
	banned := make(map[string]struct{})
	for i, d := range b.bans {
		addr := rosClient.NormalizeAddress(d.Value, d.Proto)
		if at, deleted := b.deleted[addr]; !deleted || b.banAt[i] > at {
			bans = append(bans, d)
			banned[addr] = struct{}{}
		}
	}
	deletes = make(map[string]struct{}, len(b.deleted))
	for addr := range b.deleted {
		if _, ok := banned[addr]; !ok {
			deletes[addr] = struct{}{}
		}
	}
	return bans, deletes
}

// drain takes whatever is already queued on either channel, without waiting.
func (b *initialBurst) drain(banCh, deleteCh <-chan *crowdsec.Decision) {
	for {
		select {
		case d := <-banCh:
			b.add(d)
		case d := <-deleteCh:
			b.unban(d)
		default:
			return
		}
	}
}

// isClosed reports whether ch is closed, without blocking.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// logInitialDecisions records the startup reconciliation input sizes.
func (m *Manager) logInitialDecisions(initialBans []*crowdsec.Decision, initialDeletes map[string]struct{}) {
	m.logger.Info().
		Int("bans", len(initialBans)).
		Int("deletes", len(initialDeletes)).
		Msg("initial decisions collected, starting reconciliation")
}

// filterInitialBans removes startup bans that were superseded by startup deletions.
func (m *Manager) filterInitialBans(initialBans []*crowdsec.Decision, initialDeletes map[string]struct{}) []*crowdsec.Decision {
	filteredBans := make([]*crowdsec.Decision, 0, len(initialBans))
	skipped := 0
	for _, d := range initialBans {
		addr := rosClient.NormalizeAddress(d.Value, d.Proto)
		if _, deleted := initialDeletes[addr]; deleted {
			skipped++
			continue
		}
		filteredBans = append(filteredBans, d)
	}
	if skipped > 0 {
		m.logger.Info().Int("skipped", skipped).Msg("skipped decisions that were immediately deleted")
	}
	return filteredBans
}

// reconciliationChannel creates the optional periodic reconciliation ticker.
func (m *Manager) reconciliationChannel() (reconcileC <-chan time.Time, stop func()) {
	reconcileInterval := m.cfg.CrowdSec.ReconciliationInterval
	if reconcileInterval <= 0 {
		m.logger.Info().Msg("periodic reconciliation disabled")
		return nil, func() {
			// No ticker was created when reconciliation is disabled.
		}
	}
	reconcileTicker := time.NewTicker(reconcileInterval)
	m.logger.Info().Dur("interval", reconcileInterval).Msg("periodic reconciliation enabled")
	return reconcileTicker.C, reconcileTicker.Stop
}

// processLiveDecisions handles live ban/unban events, stream errors,
// reconciliation ticks and reboots (decisionLoop). Live decisions are applied
// as they arrive, also while a pass runs. A reboot reconciles at once, a live
// ban that may be missing on the router after reconcileRetryInterval. A
// reconcile owed runs again on retryC (scheduleReconcileRetry) until a pass
// succeeds, periodic ones included: active decisions send no live ban again,
// so with crowdsec.reconciliation_interval 0 no other pass adds what is
// missing.
func (m *Manager) processLiveDecisions(ctx context.Context, banCh, deleteCh <-chan *crowdsec.Decision, errCh <-chan error, reconcileC <-chan time.Time, rebootC <-chan struct{}, retryC <-chan time.Time) error {
	l := &decisionLoop{m: m, reconcileC: reconcileC, retryC: retryC}
	return l.run(ctx, banCh, deleteCh, errCh, rebootC)
}

// scheduleReconcileRetry logs the failed reconcile and returns the channel of
// its retry: after reconcileRetryInterval, and twice the last wait for each
// further failure, at most limit.
func (m *Manager) scheduleReconcileRetry(err error, limit time.Duration) <-chan time.Time {
	m.retryDelay = min(max(2*m.retryDelay, reconcileRetryInterval), limit)
	m.retryAt = time.Now().Add(m.retryDelay)
	m.logger.Warn().Err(err).Dur("retry_in", m.retryDelay).Msg("reconcile failed")
	return time.After(m.retryDelay)
}

// reconcileSoon returns the channel of the reconcile a failed live ban owes,
// after reconcileRetryInterval. The back-off of a failed reconcile stays: the
// next failure doubles it further.
func (m *Manager) reconcileSoon() <-chan time.Time {
	m.retryAt = time.Now().Add(reconcileRetryInterval)
	m.logger.Warn().Dur("retry_in", reconcileRetryInterval).Msg("a live ban may be missing on the router, reconciling")
	return time.After(reconcileRetryInterval)
}

// watchReboots reads the router uptime every rebootCheckInterval and reports a
// reboot on rebootC. The read shares the primary client with live bans and
// unbans, which wait while it runs.
func (m *Manager) watchReboots(ctx context.Context, rebootC chan<- struct{}) {
	ticker := time.NewTicker(rebootCheckInterval)
	defer ticker.Stop()
	for {
		if m.routerRebooted(ctx) {
			select {
			case rebootC <- struct{}{}:
			default: // a reboot is already pending
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// routerRebooted reads the router uptime and reports whether the router booted
// since the last read: its boot time, now minus uptime, moved forward by more
// than rebootSlack. Comparing boot times also catches a second reboot whose
// uptime is already past the last read's. The first read, one that fails, one
// that took longer than rebootSlack and one whose uptime does not parse report
// no reboot. ctx ends the read at once.
func (m *Manager) routerRebooted(ctx context.Context) bool {
	before := m.now()
	sr, err := m.ros.GetSystemResourcesContext(ctx)
	after := m.now()
	if err != nil || sr == nil {
		return false
	}
	// A read that took longer than the slack, most often one that waited for
	// the client behind a long address-list read, says too little about when
	// the router took its uptime: the router answers at the end of such a
	// call, so its boot time would come out early, and the next prompt read
	// would look like a reboot. The last reading stands.
	if after.Sub(before) > rebootSlack {
		return false
	}
	uptime := time.Duration(rosClient.ParseMikroTikUptime(sr.Uptime) * float64(time.Second))
	if uptime <= 0 {
		return false
	}
	// The router read its uptime during the call; its middle keeps a slow
	// reply from moving the boot time forward.
	boot := before.Add(after.Sub(before) / 2).Add(-uptime)
	previous := m.lastBoot
	m.lastBoot = boot
	return !previous.IsZero() && boot.Sub(previous) > rebootSlack
}

// now returns the current time, from clock when set.
func (m *Manager) now() time.Time {
	if m.clock != nil {
		return m.clock()
	}
	return time.Now()
}

// errSnapshotFailed marks a reconcile whose active-decision snapshot could not
// be fetched: no pass ran.
var errSnapshotFailed = errors.New("reconciliation snapshot failed")

// reconcileActiveDecisions fetches a fresh active-decision snapshot from
// CrowdSec and applies the normal address-list diff against RouterOS.
func (m *Manager) reconcileActiveDecisions(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	start := time.Now()
	decisions, err := m.stream.ActiveDecisions(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		metrics.RecordError("reconcile")
		return fmt.Errorf("%w: %w", errSnapshotFailed, err)
	}

	// The snapshot has its own timer because it is not part of the "reconcile"
	// one: that observation starts inside reconcileAddresses, after this fetch
	// has already finished. Every performance decomposition of this bouncer so
	// far has therefore measured the address half and been blind to this one,
	// which is a serial HTTP stage in front of it.
	metrics.ObserveOperationDuration("snapshot", time.Since(start))

	m.logger.Info().
		Int("decisions", len(decisions)).
		Dur("elapsed", time.Since(start)).
		Msg("reconciliation snapshot fetched")
	err = m.reconcileAddresses(ctx, decisions)
	if err != nil {
		return err
	}
	m.logger.Info().Dur("elapsed", time.Since(start)).Msg("reconciliation complete")
	return nil
}

// Shutdown removes all firewall rules created by this bouncer.
func (m *Manager) Shutdown() {
	m.logger.Info().Msg("cleaning up firewall rules")
	m.removeFirewallRules()
	if m.pool != nil {
		m.pool.Close()
	}
	m.ros.Close()
	metrics.SetConnected(false)
	m.logger.Info().Msg("shutdown complete")
}

// collectSystemMetrics periodically polls RouterOS for CPU, memory, and
// temperature metrics and updates the Prometheus gauges.
func (m *Manager) collectSystemMetrics(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Collect once immediately at startup.
	m.pollSystemMetrics()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pollSystemMetrics()
		}
	}
}

// pollSystemMetrics executes the RouterOS system resource and health queries.
func (m *Manager) pollSystemMetrics() {
	sr, err := m.ros.GetSystemResources()
	if err != nil {
		m.logger.Debug().Err(err).Msg("failed to collect system resources")
	} else {
		used := sr.TotalMemory - sr.FreeMemory
		metrics.SetRouterOSSystemMetrics(float64(sr.CPULoad), used, sr.TotalMemory)

		if sr.Uptime != "" {
			metrics.SetRouterOSUptime(rosClient.ParseMikroTikUptime(sr.Uptime))
		}
		if sr.Version != "" || sr.BoardName != "" {
			metrics.SetRouterOSInfo(sr.Version, sr.BoardName)
		}
	}

	sh, err := m.ros.GetSystemHealth()
	if err != nil {
		m.logger.Debug().Err(err).Msg("failed to collect system health")
	} else if sh.CPUTemperature >= 0 {
		metrics.SetRouterOSCPUTemperature(sh.CPUTemperature)
	}

	// Collect firewall dropped counters for Prometheus (independent of LAPI).
	fc, err := m.ros.GetFirewallCounters(m.commentPrefix() + ":")
	if err != nil {
		m.logger.Debug().Err(err).Msg("failed to collect firewall counters")
	} else {
		// Prometheus "dropped" gauges use only drop/reject rule counters.
		metrics.SetDroppedCounters(fc.DroppedBytes, fc.DroppedPkts)
		metrics.SetDroppedCountersByProto(fc.DroppedIPv4Bytes, fc.DroppedIPv4Pkts, fc.DroppedIPv6Bytes, fc.DroppedIPv6Pkts)
		// Prometheus "processed" gauges from passthrough counting rules.
		if m.cfg.Metrics.TrackProcessed {
			metrics.SetProcessedCountersPrometheus(fc.ProcessedIPv4Bytes, fc.ProcessedIPv4Pkts, fc.ProcessedIPv6Bytes, fc.ProcessedIPv6Pkts)
		}
	}
}

// handleBan processes a new ban decision.
// Uses optimistic add: tries to add first, handles "already exists" by updating timeout.
// This avoids the expensive FindAddress call (which scans entire address list).
// The decision loop applies live bans through liveBan, which notes them for a
// running pass and reports whether a reconcile is owed.
func (m *Manager) handleBan(d *crowdsec.Decision) {
	m.ban(d, true)
}

// banOutcome is what ban did with a decision.
type banOutcome int

const (
	banIgnored   banOutcome = iota // no decision, or its protocol is off
	banCached                      // the cache holds the address: nothing written
	banAdded                       // added, or refreshed on the router
	banLeftAlone                   // a foreign entry holds it, or the router refused it
	banFailed                      // may not have reached the router: a reconcile is owed
)

// ban is handleBan, reporting what it did. count records the decision's
// metrics when it adds the address: settleLive passes false for a decision
// whose metrics were recorded when it arrived.
func (m *Manager) ban(d *crowdsec.Decision, count bool) banOutcome {
	if d == nil {
		return banIgnored
	}

	start := time.Now()

	if m.protoDisabled(d.Proto) {
		return banIgnored
	}

	metricsProto := "ipv4"
	if d.Proto == "ipv6" {
		metricsProto = "ipv6"
	}

	listName := m.getAddressListName(d.Proto)
	addr := rosClient.NormalizeAddress(d.Value, d.Proto)

	now := m.now()
	c := m.cachedEntry(addr, now)
	inCache, end, endKnown := c.inCache, c.end, c.endKnown
	if inCache {
		// The cache is intentionally authoritative between reconciliation passes
		// to avoid repeating RouterOS writes for duplicate live decisions. If an
		// entry disappears from RouterOS between passes, reconcileAddresses will
		// purge the stale cache key and re-add it when the decision remains active.
		// The one write it allows is a longer timeout: an address can hold
		// several decisions, and its entry has to last as long as the longest.
		target, extend := extendedTimeout(now, end, decisionEnd(now, d))
		if !endKnown || !extend {
			m.countIfLastsAsLong(addr, d, now, end, endKnown)
			m.logger.Debug().
				Str("address", d.Value).
				Str("list", listName).
				Msg("address already in cache, skipping duplicate ban")
			return banCached
		}
		return m.extendLive(d, addr, listName, now, target, count)
	}

	timeout := ""
	if d.Duration > 0 {
		timeout = rosClient.DurationToMikroTik(d.Duration)
	}

	comment := buildAddressComment(m.commentPrefix(), d)

	// AddAddress handles duplicates internally: if the address already exists
	// on the router it finds the existing entry and updates its attributes,
	// returning the existing ID with nil error. An entry with a foreign comment
	// is left alone and not cached, so no unban removes it.
	entryID, err := m.ros.AddAddress(d.Proto, listName, d.Value, timeout, comment)
	kept, err := keptTimeout(err)
	if errors.Is(err, rosClient.ErrForeignEntry) {
		m.logger.Info().Str("address", d.Value).Str("list", listName).Msg("address already held by a foreign entry, left alone")
		return banLeftAlone
	}
	if err != nil {
		m.logger.Error().Err(err).Str("address", d.Value).Str("list", listName).Msg("error adding address to MikroTik")
		metrics.RecordError("add")
		// A refusal is about this add only: an earlier add that failed in
		// transit may still be on the router, so the address stays as it was.
		if errors.Is(err, rosClient.ErrAddRefused) {
			return banLeftAlone
		}
		m.markUncertain(d.Proto, []rosClient.BulkEntry{{Address: d.Value}})
		return banFailed
	}

	// Update address cache, keeping the id AddAddress just returned.
	// The end counts from the reply: the router set the timeout before it,
	// so the cached end is never earlier than the router's (ranOut).
	m.cacheAddressUntil(addr, entryID, keptEnd(kept, m.now(), decisionEnd(m.now(), d)))

	if count {
		metrics.RecordDecision("ban", metricsProto, d.Origin)
		// A cached address was already counted active: this add only gave
		// its entry a longer timeout, or put back one that had run out, whose
		// decision's expiry the Local API then never sends, as this decision
		// outlasts it.
		if !c.wasCached {
			metrics.IncrActiveDecisions(metricsProto)
		}
	}
	m.countUnderUnlessKept(addr, d.Origin, kept)
	metrics.ObserveOperationDuration("add", time.Since(start))

	m.logger.Info().
		Str("address", d.Value).
		Str("list", listName).
		Str("timeout", timeout).
		Str("origin", d.Origin).
		Str("scenario", d.Scenario).
		Msg("banned address")
	return banAdded
}

// cachedState is what the cache says of an address for a ban (cachedEntry).
type cachedState struct {
	inCache   bool      // its entry is there to hold the ban
	wasCached bool      // the cache held an entry: the address counts active
	end       time.Time // when the entry ends, if endKnown; zero: never
	endKnown  bool
}

// cachedEntry reports what the cache says of addr for a ban at now. An entry
// that has run out by now, or does within the second, is not there to hold
// the ban: cachedEntry forgets it, and AddAddress adds it again, or refreshes
// it if RouterOS still lists it.
func (m *Manager) cachedEntry(addr string, now time.Time) cachedState {
	m.cacheMu.RLock()
	id, inCache := m.addressCache[addr]
	end, endKnown := m.addressEnds[addr]
	m.cacheMu.RUnlock()
	if inCache && endKnown && !end.IsZero() && !end.After(now) {
		m.forgetEntry(addr, id)
		return cachedState{wasCached: true}
	}
	return cachedState{inCache: inCache, wasCached: inCache, end: end, endKnown: endKnown}
}

// extendLive gives the entry of a cached address the longer timeout of a live
// ban: by its cached id, or through AddAddress, which adds the address or
// refreshes the entry the router holds, when the id is unknown or the entry
// is gone. It holds extendMu, so a pass's extension cannot cut it.
func (m *Manager) extendLive(d *crowdsec.Decision, addr, listName string, now time.Time, target time.Duration, count bool) banOutcome {
	m.extendMu.Lock()
	defer m.extendMu.Unlock()
	// A pass may have extended the entry, or replaced it, since ban read the
	// cache.
	m.cacheMu.RLock()
	id, cached := m.addressCache[addr]
	end, endKnown := m.addressEnds[addr]
	m.cacheMu.RUnlock()
	if cached && endKnown {
		var extend bool
		if target, extend = extendedTimeout(now, end, decisionEnd(now, d)); !extend {
			m.countIfLastsAsLong(addr, d, now, end, true)
			return banCached
		}
	}

	start := time.Now()
	timeout := rosClient.DurationToMikroTik(target)
	err := rosClient.ErrNotFound
	var kept *rosClient.KeptTimeoutError
	if cached && id != "" {
		err = m.ros.UpdateAddressTimeout(d.Proto, id, timeout)
	}
	if errors.Is(err, rosClient.ErrNotFound) {
		// No id to set, or the entry is gone: AddAddress adds the address,
		// or finds the entry the router holds and refreshes its timeout.
		id, err = m.ros.AddAddress(d.Proto, listName, d.Value, timeout, buildAddressComment(m.commentPrefix(), d))
		kept, err = keptTimeout(err)
		switch {
		case errors.Is(err, rosClient.ErrForeignEntry):
			m.forgetAddress(addr)
			m.logger.Info().Str("address", d.Value).Str("list", listName).Msg("address already held by a foreign entry, left alone")
			return banLeftAlone
		case errors.Is(err, rosClient.ErrAddRefused):
			m.logger.Error().Err(err).Str("address", d.Value).Str("list", listName).Msg("error adding address to MikroTik")
			metrics.RecordError("add")
			return banLeftAlone
		case err != nil:
			m.logger.Error().Err(err).Str("address", d.Value).Str("list", listName).Msg("error adding address to MikroTik")
			metrics.RecordError("add")
			m.markUncertain(d.Proto, []rosClient.BulkEntry{{Address: d.Value}})
			return banFailed
		}
	} else if err != nil {
		// The set may have reached the router: the entry may last until the
		// new end, so an unban before it does not take it as run out.
		m.mayLastUntil(addr, m.now().Add(target))
		m.logger.Error().Err(err).Str("address", d.Value).Str("list", listName).Msg("error extending address timeout")
		metrics.RecordError("update")
		return banFailed
	}
	m.cacheAddressUntil(addr, id, keptEnd(kept, m.now(), m.now().Add(target))) // from the reply, as in ban
	// The entry now lasts for this decision: the address counts under its
	// origin.
	m.countUnderUnlessKept(addr, d.Origin, kept)
	if count {
		// The address was already counted active: only the decision counts.
		metrics.RecordDecision("ban", metricsProtoName(d.Proto), d.Origin)
	}
	metrics.ObserveOperationDuration("update", time.Since(start))
	m.logger.Info().
		Str("address", d.Value).
		Str("list", listName).
		Str("timeout", timeout).
		Str("origin", d.Origin).
		Str("scenario", d.Scenario).
		Msg("extended address timeout")
	return banAdded
}

// extendSlack is how much longer than its entry a decision has to last for
// the bouncer to extend the entry: less is the seconds a decision's duration
// moves while it travels. cappedExtendSlack is the same for a decision longer
// than RouterOS keeps (MaxTimeout), whose entry loses a pass interval to the
// cap every pass: it is refreshed once a day instead of on every pass.
const (
	extendSlack       = time.Minute
	cappedExtendSlack = 24 * time.Hour
)

// extendedTimeout returns the timeout that makes an entry ending at end last
// until want, and whether the entry needs it. A zero end or want means no
// timeout: an entry without one never needs extending, and a decision without
// one extends an entry to the longest timeout RouterOS keeps, which is then
// refreshed like any capped entry, as an entry's timeout is not removed.
func extendedTimeout(now, end, want time.Time) (time.Duration, bool) {
	if end.IsZero() {
		return 0, false
	}
	target := targetTimeout(now, want)
	slack := extendSlack
	if target == rosClient.MaxTimeout {
		slack = cappedExtendSlack
	}
	if target-end.Sub(now) <= slack {
		return 0, false
	}
	return target, true
}

// targetTimeout is the timeout that makes an entry written at now last until
// want, at most MaxTimeout; a zero want (no end) gets MaxTimeout.
func targetTimeout(now, want time.Time) time.Duration {
	if want.IsZero() {
		return rosClient.MaxTimeout
	}
	return min(want.Sub(now), rosClient.MaxTimeout)
}

// decisionEnd is when the entry of a decision added at now ends: the zero time
// for a decision without a duration, whose entry has no timeout.
func decisionEnd(now time.Time, d *crowdsec.Decision) time.Time {
	if d.Duration <= 0 {
		return time.Time{}
	}
	return now.Add(min(d.Duration, rosClient.MaxTimeout))
}

// entryEnd is when an entry listed at now with the RouterOS timeout ends: the
// zero time when it has none.
func entryEnd(now time.Time, timeout string) time.Time {
	if timeout == "" {
		return time.Time{}
	}
	return now.Add(time.Duration(rosClient.ParseMikroTikUptime(timeout) * float64(time.Second)))
}

// finishUnban records the cache eviction, metrics and log line shared by the
// unban paths — the fast delete-by-cached-id, the FindAddress fallback, and an
// entry that ran out (ranOut), which made no call: its start is zero.
// alreadyGone distinguishes "we deleted it" from "it had already expired",
// which changes the log line but not the accounting: either way the address is
// no longer enforced and the decision is settled. count records the decision's
// metrics, as in ban.
func (m *Manager) finishUnban(d *crowdsec.Decision, addr, metricsProto, listName string, start time.Time, alreadyGone, count bool) {
	m.forgetAddress(addr) // and its origin, off the per-origin gauge

	if count {
		metrics.RecordDecision("unban", metricsProto, d.Origin)
		metrics.DecrActiveDecisions(metricsProto)
	}
	if !start.IsZero() {
		metrics.ObserveOperationDuration("remove", time.Since(start))
	}

	event := m.logger.Info().
		Str("address", d.Value).
		Str("list", listName)
	if alreadyGone {
		event = event.Bool("already_expired", true)
	}
	event.Msg("unbanned address")
}

// handleUnban processes a decision deletion. The decision loop applies live
// unbans through liveUnban, which notes them for a running pass.
// Uses address cache to skip FindAddress for addresses not on the router.
func (m *Manager) handleUnban(d *crowdsec.Decision) {
	m.unban(d, true)
}

// unban is handleUnban, reporting whether it finished the unban (finishUnban):
// the entry is gone from the router, removed now or expired before. count is
// as in ban.
func (m *Manager) unban(d *crowdsec.Decision, count bool) (finished bool) {
	if d == nil {
		return false
	}

	start := time.Now()

	if m.protoDisabled(d.Proto) {
		return false
	}

	metricsProto := "ipv4"
	if d.Proto == "ipv6" {
		metricsProto = "ipv6"
	}

	listName := m.getAddressListName(d.Proto)
	addr := rosClient.NormalizeAddress(d.Value, d.Proto)

	// Fast-path: check address cache — skip API call if address is not on router
	cachedID, known := m.knownAddress(addr)
	if !known {
		m.logger.Debug().
			Str("address", d.Value).
			Msg("address not in cache, skipping unban (already expired or never added)")
		return false
	}

	// An entry whose timeout has run out is gone: RouterOS drops it itself,
	// so there is nothing to delete or look up. Most unbans are of these, as
	// an entry gets the timeout of its decision, and the decision's deletion
	// comes with the next stream pull after it expires.
	if m.ranOut(addr, m.now()) {
		m.logger.Debug().Str("address", d.Value).Msg("entry's timeout already ran out on the router, nothing to remove")
		m.finishUnban(d, addr, metricsProto, listName, time.Time{}, true, count)
		return true
	}

	// Delete by the cached id when there is one. This is the whole point of
	// caching it: FindAddress below costs a full address-list traversal —
	// measured at ~1.15 s against 22,000 entries on an RB5009, versus
	// milliseconds for a delete addressed by id.
	//
	// A stale id is safe, verified on RouterOS 7.24.1 rather than assumed:
	// ids are allocated monotonically and never reused (60 add/remove cycles
	// produced 60 distinct, increasing ids), and deleting a vanished id
	// returns "no such item", which the client maps to ErrNotFound. So the
	// worst case is the same outcome the unban wanted — the entry is gone.
	//
	// On exhaustion, which is the reasonable objection to any id cache: the
	// counter is per-menu (address-list sat at 1,287,151 while firewall/filter
	// was at 993), the device accepts ids up to at least 64 bits without a
	// range error, and this deployment consumes ~4,000 ids/day — centuries of
	// headroom even against a 32-bit ceiling.
	//
	// But the id space is not what bounds the risk, and that matters more than
	// the arithmetic: a cached id is replaced on every reconcile pass, so it is
	// at most one interval old. For a wrapped counter to delete the wrong entry
	// it would have to traverse the entire space and land back on that exact
	// value inside that window. The exposure is (cache lifetime / time to
	// wrap), not (1 / id space).
	if cachedID != "" {
		removeErr := m.ros.RemoveAddress(d.Proto, cachedID)
		switch {
		case removeErr == nil, errors.Is(removeErr, rosClient.ErrNotFound):
			m.finishUnban(d, addr, metricsProto, listName, start,
				errors.Is(removeErr, rosClient.ErrNotFound), count)
			return true
		default:
			// Anything else (transport, auth, an unexpected device error) is
			// not evidence about the id, so fall through to the slow path
			// rather than dropping the unban.
			m.logger.Debug().Err(removeErr).
				Str("address", d.Value).
				Str("id", cachedID).
				Msg("remove by cached id failed, falling back to lookup")
		}
	}

	// Find the address in MikroTik
	entry, err := m.ros.FindAddress(d.Proto, listName, d.Value)
	if errors.Is(err, rosClient.ErrNotFound) || (err == nil && entry == nil) {
		// entry == nil: a defensive guard for RouterOSClient implementations
		// that violate the FindAddress contract and return (nil, nil).
		m.logger.Debug().
			Str("address", d.Value).
			Msg("address not found in MikroTik (already expired?)")
		return m.unbanGone(d, addr, metricsProto, listName, start, count)
	}
	if err != nil {
		m.logger.Error().Err(err).
			Str("address", d.Value).
			Msg("error finding address for unban")
		metrics.RecordError("find")
		return false
	}

	if !rosClient.OwnedComment(entry.Comment, m.commentPrefix()) {
		// A foreign entry holds the address: not the bouncer's to remove.
		m.forgetAddress(addr)

		m.logger.Info().
			Str("address", d.Value).
			Msg("address held by a foreign entry, not removed")
		return false
	}

	// Remove the address
	if removeErr := m.ros.RemoveAddress(d.Proto, entry.ID); removeErr != nil {
		m.logger.Error().Err(removeErr).
			Str("address", d.Value).
			Str("id", entry.ID).
			Msg("error removing address from MikroTik")
		metrics.RecordError("remove")
		return false
	}

	m.finishUnban(d, addr, metricsProto, listName, start, false, count)
	return true
}

// unbanGone settles an unban whose entry the router no longer holds. An
// address the cache held, which an entry a bulk script added (no id) leaves
// to this lookup, was counted active: it is finished, like a removal by id
// that finds the entry gone. One only uncertain, whose add failed and was not
// counted, is just forgotten.
func (m *Manager) unbanGone(d *crowdsec.Decision, addr, metricsProto, listName string, start time.Time, count bool) bool {
	m.cacheMu.RLock()
	_, cached := m.addressCache[addr]
	m.cacheMu.RUnlock()
	if !cached {
		m.forgetAddress(addr)
		return false
	}
	m.finishUnban(d, addr, metricsProto, listName, start, true, count)
	return true
}

// resolveLogPrefix returns the effective log-prefix for a rule type.
// Per-type prefix takes precedence; falls back to global firewall.log_prefix.
func (m *Manager) resolveLogPrefix(ruleType string) string {
	switch ruleType {
	case "filter":
		if m.cfg.Firewall.Filter.LogPrefix != "" {
			return m.cfg.Firewall.Filter.LogPrefix
		}
	case "raw":
		if m.cfg.Firewall.Raw.LogPrefix != "" {
			return m.cfg.Firewall.Raw.LogPrefix
		}
	case "output":
		if m.cfg.Firewall.BlockOutput.LogPrefix != "" {
			return m.cfg.Firewall.BlockOutput.LogPrefix
		}
	}
	return m.cfg.Firewall.LogPrefix
}

// cleanupStaleRules removes firewall rules left from a previous run. It
// searches for the fixed ruleSignature embedded in every bouncer-created rule
// comment, which reliably identifies all bouncer rules regardless of the
// configured comment_prefix. Address-list entries are reconciled separately
// during startup and are not removed during shutdown. This handles:
//   - Crash recovery (Shutdown was not called)
//   - comment_prefix changes between restarts
//   - Any other orphaned bouncer resources
func (m *Manager) cleanupStaleRules() {
	modes := []string{"filter", "raw"}
	protos := m.enabledProtos()

	removed := 0
	for _, proto := range protos {
		for _, mode := range modes {
			rules, err := m.ros.ListFirewallRulesBySignature(proto, mode, ruleSignature)
			if err != nil {
				m.logger.Debug().Err(err).
					Str("proto", proto).Str("mode", mode).
					Msg("could not list firewall rules for cleanup")
				continue
			}
			for _, r := range rules {
				if removeErr := m.ros.RemoveFirewallRule(proto, mode, r.ID); removeErr != nil {
					m.logger.Warn().Err(removeErr).
						Str("comment", r.Comment).Str("id", r.ID).
						Msg("failed to remove stale firewall rule")
				} else {
					m.logger.Info().
						Str("comment", r.Comment).
						Msg("removed stale firewall rule from previous run")
					removed++
				}
			}
		}
	}
	if removed > 0 {
		m.logger.Info().Int("count", removed).Msg("stale bouncer resources cleanup complete")
	}
}

// createFirewallRules creates all necessary firewall rules in MikroTik.
func (m *Manager) createFirewallRules() error {
	m.logger.Info().Msg("creating firewall rules")

	for _, proto := range m.enabledProtos() {
		listName := m.getAddressListName(proto)
		if err := m.createFilterRules(proto, listName); err != nil {
			return err
		}
		if err := m.createRawRules(proto, listName); err != nil {
			return err
		}
	}

	m.logger.Info().
		Int("rules_created", len(m.ruleIDs)).
		Msg("firewall rules ready")

	return nil
}

// createFilterRules creates all configured filter-table rules for one protocol.
func (m *Manager) createFilterRules(proto, listName string) error {
	if !m.cfg.Firewall.Filter.Enabled {
		return nil
	}
	for _, chain := range m.cfg.Firewall.Filter.Chains {
		if err := m.createFilterChainRules(proto, listName, chain); err != nil {
			return err
		}
	}
	if m.cfg.Firewall.BlockOutput.Enabled {
		outRule := m.outputRule(proto, listName)
		return m.ensureFirewallBlock(proto, "filter", "output", []rosClient.FirewallRule{outRule})
	}
	return nil
}

// createFilterChainRules creates whitelist, deny, counting, and output filter rules for one chain.
func (m *Manager) createFilterChainRules(proto, listName, chain string) error {
	rules := make([]rosClient.FirewallRule, 0, 3)
	if whitelistRule, ok := m.inputWhitelistRule(proto, "filter", chain); ok {
		rules = append(rules, whitelistRule)
	}
	comment := buildRuleComment(m.commentPrefix(), "filter", chain, "input", proto)
	if countingRule, ok := m.processedCountingRule(proto, "filter", chain); ok {
		rules = append(rules, countingRule)
	}
	rules = append(rules, m.filterInputRule(proto, listName, chain, comment))
	return m.ensureFirewallBlock(proto, "filter", chain, rules)
}

// createRawRules creates all configured raw-table rules for one protocol.
func (m *Manager) createRawRules(proto, listName string) error {
	if !m.cfg.Firewall.Raw.Enabled {
		return nil
	}
	for _, chain := range m.cfg.Firewall.Raw.Chains {
		if err := m.createRawChainRules(proto, listName, chain); err != nil {
			return err
		}
	}
	return nil
}

// createRawChainRules creates whitelist, deny, and counting raw rules for one chain.
func (m *Manager) createRawChainRules(proto, listName, chain string) error {
	rules := make([]rosClient.FirewallRule, 0, 3)
	if whitelistRule, ok := m.inputWhitelistRule(proto, "raw", chain); ok {
		rules = append(rules, whitelistRule)
	}
	comment := buildRuleComment(m.commentPrefix(), "raw", chain, "input", proto)
	rule := rosClient.FirewallRule{
		Chain:          chain,
		Action:         m.rawDenyAction(),
		SrcAddressList: listName,
		Comment:        comment,
		Log:            m.cfg.Firewall.Log,
		LogPrefix:      m.resolveLogPrefix("raw"),
	}
	m.applyInputRuleOptions(&rule)
	if countingRule, ok := m.processedCountingRule(proto, "raw", chain); ok {
		rules = append(rules, countingRule)
	}
	rules = append(rules, rule)
	return m.ensureFirewallBlock(proto, "raw", chain, rules)
}

func (m *Manager) inputWhitelistRule(proto, mode, chain string) (rosClient.FirewallRule, bool) {
	if m.cfg.Firewall.BlockInput.Whitelist == "" {
		return rosClient.FirewallRule{}, false
	}
	comment := buildRuleComment(m.commentPrefix(), mode, chain, "whitelist", proto)
	rule := rosClient.FirewallRule{
		Chain:          chain,
		Action:         "accept",
		SrcAddressList: m.cfg.Firewall.BlockInput.Whitelist,
		Comment:        comment,
		Log:            m.cfg.Firewall.Log,
		LogPrefix:      m.resolveLogPrefix(mode),
	}
	m.applyInputRuleOptions(&rule)
	if mode == "filter" && m.cfg.Firewall.Filter.ConnectionState != "" {
		rule.ConnectionState = m.cfg.Firewall.Filter.ConnectionState
	}
	return rule, true
}

// filterInputRule builds the filter-table rule that blocks inbound source addresses.
func (m *Manager) filterInputRule(proto, listName, chain, comment string) rosClient.FirewallRule {
	rule := rosClient.FirewallRule{
		Chain:          chain,
		Action:         m.cfg.Firewall.DenyAction,
		SrcAddressList: listName,
		Comment:        comment,
		Log:            m.cfg.Firewall.Log,
		LogPrefix:      m.resolveLogPrefix("filter"),
	}
	if m.cfg.Firewall.Filter.ConnectionState != "" {
		rule.ConnectionState = m.cfg.Firewall.Filter.ConnectionState
	}
	m.applyRejectOptions(&rule, proto)
	m.applyInputRuleOptions(&rule)
	return rule
}

// outputRule builds the optional filter-table rule that blocks outbound destinations.
func (m *Manager) outputRule(proto, listName string) rosClient.FirewallRule {
	rule := rosClient.FirewallRule{
		Chain:          "output",
		Action:         m.cfg.Firewall.DenyAction,
		DstAddressList: listName,
		Comment:        buildRuleComment(m.commentPrefix(), "filter", "output", "output", proto),
		Log:            m.cfg.Firewall.Log,
		LogPrefix:      m.resolveLogPrefix("output"),
	}
	m.applyRejectOptions(&rule, proto)
	m.applyOutputPassthrough(&rule, proto)
	if m.cfg.Firewall.BlockOutput.Interface != "" {
		rule.OutInterface = m.cfg.Firewall.BlockOutput.Interface
	}
	if m.cfg.Firewall.BlockOutput.InterfaceList != "" {
		rule.OutInterfaceList = m.cfg.Firewall.BlockOutput.InterfaceList
	}
	return rule
}

// applyRejectOptions adds RouterOS reject-with settings when deny_action is
// reject, in the protocol family's own vocabulary: RouterOS refuses most IPv4
// values on an IPv6 rule ("does not match any value of reject-with").
func (m *Manager) applyRejectOptions(rule *rosClient.FirewallRule, proto string) {
	if m.cfg.Firewall.DenyAction == "reject" && m.cfg.Firewall.RejectWith != "" {
		rule.RejectWith = config.RejectWithFor(m.cfg.Firewall.RejectWith, proto)
	}
}

// applyOutputPassthrough adds negated source exceptions for output blocking rules.
func (m *Manager) applyOutputPassthrough(rule *rosClient.FirewallRule, proto string) {
	if proto == "ip" {
		setNegatedAddress(&rule.SrcAddressList, m.cfg.Firewall.BlockOutput.PassthroughV4List)
		if rule.SrcAddressList == "" {
			setNegatedAddress(&rule.SrcAddress, m.cfg.Firewall.BlockOutput.PassthroughV4)
		}
		return
	}
	setNegatedAddress(&rule.SrcAddressList, m.cfg.Firewall.BlockOutput.PassthroughV6List)
	if rule.SrcAddressList == "" {
		setNegatedAddress(&rule.SrcAddress, m.cfg.Firewall.BlockOutput.PassthroughV6)
	}
}

// setNegatedAddress writes a RouterOS negated address matcher when value is set.
func setNegatedAddress(target *string, value string) {
	if value != "" {
		*target = "!" + value
	}
}

// rawDenyAction maps reject to drop because RouterOS raw rules cannot reject.
func (m *Manager) rawDenyAction() string {
	if m.cfg.Firewall.DenyAction == "reject" {
		return "drop"
	}
	return m.cfg.Firewall.DenyAction
}

func (m *Manager) processedCountingRule(proto, mode, chain string) (rosClient.FirewallRule, bool) {
	if !m.cfg.Metrics.TrackProcessed {
		return rosClient.FirewallRule{}, false
	}
	comment := buildRuleComment(m.commentPrefix(), mode, chain, "counting", proto)
	rule := rosClient.FirewallRule{Chain: chain, Action: "passthrough", Comment: comment}
	m.applyInputRuleOptions(&rule)
	return rule, true
}

// applyInputRuleOptions sets inbound interface matchers on a firewall rule.
func (m *Manager) applyInputRuleOptions(rule *rosClient.FirewallRule) {
	if m.cfg.Firewall.BlockInput.Interface != "" {
		rule.InInterface = m.cfg.Firewall.BlockInput.Interface
	}
	if m.cfg.Firewall.BlockInput.InterfaceList != "" {
		rule.InInterfaceList = m.cfg.Firewall.BlockInput.InterfaceList
	}
}

func (m *Manager) ensureFirewallRuleRef(proto, mode string, rule rosClient.FirewallRule) (firewallRuleRef, error) {
	// Check if rule already exists
	existing, err := m.ros.FindFirewallRuleByComment(proto, mode, rule.Comment)
	if err != nil && !errors.Is(err, rosClient.ErrNotFound) {
		metrics.RecordError("firewall")
		return firewallRuleRef{}, fmt.Errorf("checking existing rule %q: %w", rule.Comment, err)
	}

	if err == nil && existing != nil {
		m.logger.Debug().
			Str("comment", rule.Comment).
			Str("id", existing.ID).
			Msg("firewall rule already exists")
		m.ruleMu.Lock()
		m.ruleIDs[rule.Comment] = existing.ID
		m.ruleMu.Unlock()
		return firewallRuleRef{Comment: rule.Comment, ID: existing.ID}, nil
	}

	id, err := m.ros.AddFirewallRule(proto, mode, rule)
	if err != nil {
		metrics.RecordError("firewall")
		return firewallRuleRef{}, fmt.Errorf("creating firewall rule %q: %w", rule.Comment, err)
	}

	m.ruleMu.Lock()
	m.ruleIDs[rule.Comment] = id
	m.ruleMu.Unlock()

	return firewallRuleRef{Comment: rule.Comment, ID: id}, nil
}

func (m *Manager) ensureFirewallBlock(proto, mode, chain string, rules []rosClient.FirewallRule) error {
	refs := make([]firewallRuleRef, 0, len(rules))
	for _, rule := range rules {
		ref, err := m.ensureFirewallRuleRef(proto, mode, rule)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	m.placeFirewallBlock(proto, mode, chain, refs)
	return nil
}

func (m *Manager) placeFirewallBlock(proto, mode, chain string, refs []firewallRuleRef) {
	if len(refs) == 0 {
		return
	}
	placement := m.cfg.Firewall.RulePlacementFor(proto, mode)
	strategy := placement.Strategy
	if strategy == "" {
		strategy = config.RulePlacementTop
	}
	if strategy == config.RulePlacementBottom {
		return
	}

	candidates, err := m.placementCandidates(proto, mode)
	if err != nil {
		m.logger.Warn().Err(err).
			Str("proto", proto).
			Str("mode", mode).
			Str("chain", chain).
			Msg("could not list firewall rules for placement; block left at bottom")
		return
	}

	switch strategy {
	case config.RulePlacementTop:
		m.placeFirewallBlockAtPosition(proto, mode, refs, candidates, 0)
	case config.RulePlacementPosition:
		position := 0
		if placement.Position != nil {
			position = *placement.Position
		}
		m.placeFirewallBlockAtPosition(proto, mode, refs, candidates, position)
	case config.RulePlacementBeforeComment:
		m.placeFirewallBlockBeforeComment(proto, mode, refs, candidates, placement)
	case config.RulePlacementAfterComment:
		m.placeFirewallBlockAfterComment(proto, mode, refs, candidates, placement)
	}
}

func (m *Manager) placementCandidates(proto, mode string) ([]rosClient.RuleEntry, error) {
	rules, err := m.ros.ListFirewallRules(proto, mode, "")
	if err != nil {
		return nil, err
	}
	candidates := make([]rosClient.RuleEntry, 0, len(rules))
	for _, rule := range rules {
		if hasRuleSignature(rule.Comment) {
			continue
		}
		candidates = append(candidates, rule)
	}
	return candidates, nil
}

func (m *Manager) placeFirewallBlockAtPosition(proto, mode string, refs []firewallRuleRef, candidates []rosClient.RuleEntry, position int) {
	if position >= len(candidates) {
		m.logger.Debug().
			Str("proto", proto).
			Str("mode", mode).
			Int("position", position).
			Int("rules", len(candidates)).
			Msg("configured firewall rule position is beyond existing rules; block left at bottom")
		return
	}
	for i := position; i < len(candidates); i++ {
		target := candidates[i]
		if err := m.moveFirewallBlockBefore(proto, mode, refs, target.ID); err != nil {
			m.logger.Debug().Err(err).
				Str("proto", proto).
				Str("mode", mode).
				Int("position", i).
				Str("target", target.ID).
				Msg("cannot move firewall block before target, trying next position")
			continue
		}
		m.logger.Info().
			Str("proto", proto).
			Str("mode", mode).
			Int("position", i).
			Msg("firewall rule block positioned")
		return
	}
	m.logger.Warn().
		Str("proto", proto).
		Str("mode", mode).
		Int("position", position).
		Msg("could not move firewall rule block to requested position; block left at bottom")
}

func (m *Manager) placeFirewallBlockBeforeComment(
	proto, mode string,
	refs []firewallRuleRef,
	candidates []rosClient.RuleEntry,
	placement config.RulePlacementConfig,
) {
	index, ok := findPlacementComment(candidates, placement)
	if !ok {
		m.logger.Warn().
			Str("proto", proto).
			Str("mode", mode).
			Str("comment", placement.Comment).
			Msg("firewall rule placement anchor not found; using fallback")
		m.placeFirewallBlockFallback(proto, mode, refs, candidates, placement)
		return
	}
	if err := m.moveFirewallBlockBefore(proto, mode, refs, candidates[index].ID); err != nil {
		m.logger.Warn().Err(err).
			Str("proto", proto).
			Str("mode", mode).
			Str("comment", placement.Comment).
			Msg("could not move firewall rule block before anchor; using fallback")
		m.placeFirewallBlockFallback(proto, mode, refs, candidates, placement)
	}
}

func (m *Manager) placeFirewallBlockAfterComment(
	proto, mode string,
	refs []firewallRuleRef,
	candidates []rosClient.RuleEntry,
	placement config.RulePlacementConfig,
) {
	index, ok := findPlacementComment(candidates, placement)
	if !ok {
		m.logger.Warn().
			Str("proto", proto).
			Str("mode", mode).
			Str("comment", placement.Comment).
			Msg("firewall rule placement anchor not found; using fallback")
		m.placeFirewallBlockFallback(proto, mode, refs, candidates, placement)
		return
	}
	if index+1 >= len(candidates) {
		m.logger.Info().
			Str("proto", proto).
			Str("mode", mode).
			Str("comment", placement.Comment).
			Msg("firewall rule placement anchor is last rule; block left at bottom")
		return
	}
	if err := m.moveFirewallBlockBefore(proto, mode, refs, candidates[index+1].ID); err != nil {
		m.logger.Warn().Err(err).
			Str("proto", proto).
			Str("mode", mode).
			Str("comment", placement.Comment).
			Msg("could not move firewall rule block after anchor; using fallback")
		m.placeFirewallBlockFallback(proto, mode, refs, candidates, placement)
	}
}

func findPlacementComment(candidates []rosClient.RuleEntry, placement config.RulePlacementConfig) (int, bool) {
	matchMode := placement.CommentMatch
	if matchMode == "" {
		matchMode = config.RulePlacementMatchExact
	}
	for i, candidate := range candidates {
		switch matchMode {
		case config.RulePlacementMatchContains:
			if strings.Contains(candidate.Comment, placement.Comment) {
				return i, true
			}
		default:
			if candidate.Comment == placement.Comment {
				return i, true
			}
		}
	}
	return 0, false
}

func (m *Manager) placeFirewallBlockFallback(
	proto, mode string,
	refs []firewallRuleRef,
	candidates []rosClient.RuleEntry,
	placement config.RulePlacementConfig,
) {
	fallback := placement.Fallback
	if fallback == "" {
		fallback = config.RulePlacementTop
	}
	if fallback == config.RulePlacementBottom {
		return
	}
	m.placeFirewallBlockAtPosition(proto, mode, refs, candidates, 0)
}

// moveFirewallBlockBefore moves refs one by one using m.ros.MoveFirewallRule.
// If a move fails after earlier refs were moved before beforeID, the block may
// be partially reordered; callers can retry placement later to complete ordering.
func (m *Manager) moveFirewallBlockBefore(proto, mode string, refs []firewallRuleRef, beforeID string) error {
	for _, ref := range refs {
		if err := m.ros.MoveFirewallRule(proto, mode, ref.ID, beforeID); err != nil {
			return fmt.Errorf("moving firewall rule %q before %q: %w", ref.Comment, beforeID, err)
		}
	}
	return nil
}

// removeFirewallRules removes all firewall rules created by this bouncer.
func (m *Manager) removeFirewallRules() {
	m.ruleMu.Lock()
	defer m.ruleMu.Unlock()

	for comment, id := range m.ruleIDs {
		// Determine proto and mode from comment
		proto, mode := parseRuleComment(m.commentPrefix(), comment)
		if proto == "" || mode == "" {
			m.logger.Warn().Str("comment", comment).Msg("could not parse rule comment for cleanup")
			continue
		}

		if err := m.ros.RemoveFirewallRule(proto, mode, id); err != nil {
			m.logger.Error().Err(err).
				Str("comment", comment).
				Str("id", id).
				Msg("error removing firewall rule")
		} else {
			m.logger.Info().
				Str("comment", comment).
				Msg("removed firewall rule")
		}
	}

	m.ruleIDs = make(map[string]string)
}

// reconcileAddresses performs initial state reconciliation on startup.
// Compares CrowdSec active decisions with MikroTik address lists
// and adds/removes entries as needed.
// Adds through mikrotik.bulk_add_method, removes through the pool.
// reconcileAddresses synchronizes RouterOS address lists with the active CrowdSec decisions.
// It reports ctx's error, or the protocols whose listing failed.
func (m *Manager) reconcileAddresses(ctx context.Context, decisions []*crowdsec.Decision) error {
	// However the pass ends, it ends the pacer's slowing down.
	defer m.pacing().Rest()
	if err := ctx.Err(); err != nil {
		return err
	}
	m.logger.Info().Int("decisions", len(decisions)).Msg("reconciling addresses with MikroTik")

	start := time.Now()

	var errs []error
	for _, proto := range m.enabledProtos() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.reconcileProtocolAddresses(ctx, proto, decisions, start); err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s: %w", proto, err))
		}
	}

	metrics.ObserveOperationDuration("reconcile", time.Since(start))
	// The per-origin gauge needs nothing here: it counts the cache's origins,
	// which each protocol's pass has set (noteOrigins).
	return errors.Join(errs...)
}

// reconcileDiff groups the desired, current, missing, and stale address state for one protocol.
type reconcileDiff struct {
	shouldExist map[string]*crowdsec.Decision
	currentMap  map[string]rosClient.AddressEntry
	toAdd       []rosClient.BulkEntry
	toRemove    []rosClient.AddressEntry
}

// reconcileProtocolAddresses applies the address-list diff for one RouterOS protocol.
func (m *Manager) reconcileProtocolAddresses(ctx context.Context, proto string, decisions []*crowdsec.Decision, start time.Time) error {
	waitedBefore := m.pacing().Waited()
	listName := m.getAddressListName(proto)
	listed, err := m.ros.ListAddresses(ctx, proto, listName, "")
	if err != nil {
		if ctx.Err() != nil {
			m.logger.Info().Str("proto", proto).Msg("shutdown stopped the address-list read of the reconciliation")
			return err
		}
		m.logger.Error().Err(err).Str("proto", proto).Msg("error listing current addresses")
		metrics.RecordError("find")
		return err
	}

	listedAt := m.now()

	existing, foreign := splitForeignAddresses(listed, m.commentPrefix())
	diff := buildReconcileDiff(proto, decisions, existing, foreign, m.commentPrefix())
	live := m.liveFor(proto)
	diff.leaveToLive(proto, live, foreign, m.commentPrefix())
	m.notePassDesired(proto, diff.shouldExist)
	m.refreshAddressCache(proto, diff.currentMap, live, listedAt)
	// The stale entries the pass leaves to run out (runningOut) are gone for
	// the cache: a ban for the address adds it again, and its decision's
	// expiry finds nothing to remove or to count, as the pass already left
	// it out of the active-decision gauges.
	for _, entry := range runningOutEntries(diff.shouldExist, diff.currentMap) {
		m.forgetEntry(entry.Address, entry.ID)
	}
	metricsProto := metricsProtoName(proto)
	ahead := aheadOfStream(proto, decisions, diff.toAdd, m.streamedID.Load())
	added, addErr := m.addMissingAddresses(ctx, proto, listName, metricsProto, diff.toAdd, passAdds{shouldExist: diff.shouldExist, ahead: ahead, live: live})
	removed := m.removeStaleAddresses(ctx, proto, listName, metricsProto, diff.toRemove)
	// The decisions' durations count from the snapshot, fetched just before
	// start; listedAt's clock (m.now) is the one the cache's ends use.
	snapshotAt := listedAt.Add(-time.Since(start))
	extended := m.extendShortEntries(ctx, proto, shortEntries(diff, live, snapshotAt, listedAt))
	// The journal as it is now: a live decision noted since the pass planned
	// has recorded its own origin, and recountActive fills in any it left.
	m.noteOrigins(diff.shouldExist, m.liveFor(proto))
	m.recordReconciliationMetrics(metricsProto, len(diff.shouldExist), added, removed)

	event := m.logger.Info().
		Str("proto", proto).
		Int("existing", len(existing)).
		Int("expected", len(diff.shouldExist)).
		Int("added", added).
		Int("removed", removed).
		Dur("elapsed", time.Since(start))
	if extended > 0 {
		event = event.Int("extended", extended)
	}
	if throttled := m.pacing().Waited() - waitedBefore; throttled > 0 {
		event = event.Dur("throttled", throttled)
	}
	event.Msg("address reconciliation complete")

	return addErr
}

// passAdds is what a pass knows about the addresses it adds, for their log
// lines and their count: the decision it expects each with, whether it is
// ahead of the stream (aheadOfStream), and the live journal it planned with
// (liveBanCounts).
type passAdds struct {
	shouldExist map[string]*crowdsec.Decision
	ahead       map[string]bool
	live        map[string]liveDuringPass
}

// maxLoggedChanges is how many addresses a pass logs at info for each kind of
// change (added, removed, extended) in each protocol. The rest go to debug,
// with their count at info: a first pass against an empty router may add
// tens of thousands.
const maxLoggedChanges = 20

// changeLog spreads one kind of a pass's per-address change lines between
// info and debug (maxLoggedChanges).
type changeLog struct{ logged int }

// event returns the level the next change line logs at.
func (c *changeLog) event(logger *zerolog.Logger) *zerolog.Event {
	c.logged++
	if c.logged > maxLoggedChanges {
		return logger.Debug()
	}
	return logger.Info()
}

// done logs at info how many change lines went to debug, if any.
func (c *changeLog) done(logger *zerolog.Logger, msg string) {
	if more := c.logged - maxLoggedChanges; more > 0 {
		logger.Info().Int("more", more).Msg(msg)
	}
}

// shortEntry is a listed entry whose timeout runs out before the longest
// active decision on its address, and when that decision ends.
type shortEntry struct {
	entry  rosClient.AddressEntry
	want   time.Time
	origin string // of the decision it is extended for
}

// shortEntries returns the entries of the pass's listing, taken at listedAt,
// that end before the decision the pass expects for them, whose durations
// count from snapshotAt. It skips the addresses the live path owns during the
// pass, as the listing may predate what it did.
func shortEntries(diff reconcileDiff, live map[string]liveDuringPass, snapshotAt, listedAt time.Time) []shortEntry {
	var short []shortEntry
	for addr, decision := range diff.shouldExist {
		entry, listed := diff.currentMap[addr]
		if !listed {
			continue
		}
		if e, noted := live[addr]; noted && e.owned() {
			continue
		}
		// Uncapped, unlike decisionEnd: extendedTimeout caps it, and needs to
		// see the cap.
		var want time.Time
		if decision.Duration > 0 {
			want = snapshotAt.Add(decision.Duration)
		}
		if _, extend := extendedTimeout(listedAt, entryEnd(listedAt, entry.Timeout), want); extend {
			short = append(short, shortEntry{entry: entry, want: want, origin: decision.Origin})
		}
	}
	return short
}

// extendShortEntries gives each short entry the timeout of its longest
// decision, by id, one at a time and paced like the removals, and returns how
// many it extended. An entry gone from the router leaves the cache, so a live
// ban adds it again; the next pass adds it if its decision is still active.
func (m *Manager) extendShortEntries(ctx context.Context, proto string, short []shortEntry) int {
	extended := 0
	var changes changeLog
	defer changes.done(&m.logger, "reconciliation extended more address timeouts")
	for _, s := range short {
		if ctx.Err() != nil {
			break
		}
		release, err := m.pacing().Entry(ctx)
		if err != nil {
			break
		}
		if timeout, ok := m.extendShortEntry(proto, s); ok {
			extended++
			changes.event(&m.logger).Str("address", s.entry.Address).Str("from", s.entry.Timeout).Str("timeout", timeout).Msg("reconciliation extended address timeout")
		}
		release()
	}
	return extended
}

// extendShortEntry extends one short entry, and reports the timeout it set and
// whether it did. It
// holds extendMu from its check of the cache to its update of it, so a live
// ban's extension (extendLive) is never cut by a shorter one from the pass.
func (m *Manager) extendShortEntry(proto string, s shortEntry) (string, bool) {
	m.extendMu.Lock()
	defer m.extendMu.Unlock()
	now := m.now()
	target := targetTimeout(now, s.want)
	if target <= 0 || !m.stillShort(s.entry.Address, s.entry.ID, now.Add(target)) {
		return "", false
	}
	timeout := rosClient.DurationToMikroTik(target)
	updateErr := m.ros.UpdateAddressTimeout(proto, s.entry.ID, timeout)
	switch {
	case updateErr == nil:
		m.noteExtended(s.entry.Address, s.entry.ID, m.now().Add(target), s.origin) // from the reply, as in ban
		return timeout, true
	case errors.Is(updateErr, rosClient.ErrNotFound):
		m.forgetEntry(s.entry.Address, s.entry.ID)
	default:
		// As in extendLive: the set may have reached the router.
		m.mayLastUntil(s.entry.Address, m.now().Add(target))
		m.logger.Warn().Err(updateErr).Str("address", s.entry.Address).Msg("reconcile: error extending address timeout")
		metrics.RecordError("update")
	}
	return "", false
}

// stillShort reports whether the pass should still extend addr's entry id to
// end: the live path may have acted on the address since the pass read the
// list, giving it another entry, or a longer timeout the pass must not cut.
func (m *Manager) stillShort(addr, id string, end time.Time) bool {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	if cached, ok := m.addressCache[addr]; !ok || cached != id {
		return false
	}
	known, ok := m.addressEnds[addr]
	return !ok || (!known.IsZero() && end.Sub(known) > extendSlack)
}

// forgetEntry forgets addr if the cache still names entry id: the live path
// may have added the address again under another id.
func (m *Manager) forgetEntry(addr, id string) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if cached, ok := m.addressCache[addr]; !ok || cached != id {
		return
	}
	delete(m.addressCache, addr)
	m.dropEndLocked(addr)
	delete(m.uncertain, addr)
}

// noteExtended records the new end of an entry a pass extended, and the
// origin of the decision it now lasts for, unless the live path has since
// given the address another entry or a later end.
func (m *Manager) noteExtended(addr, id string, end time.Time, origin string) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if cached, ok := m.addressCache[addr]; !ok || cached != id {
		return
	}
	if known, ok := m.addressEnds[addr]; ok && (known.IsZero() || known.After(end)) {
		return
	}
	m.setEndLocked(addr, end)
	m.setOriginLocked(addr, origin)
}

// buildReconcileDiff computes additions and removals from desired and current address state.
func buildReconcileDiff(proto string, decisions []*crowdsec.Decision, existing []rosClient.AddressEntry, foreign map[string]struct{}, commentPrefix string) reconcileDiff {
	shouldExist := desiredAddressMap(proto, decisions)
	currentMap := currentAddressMap(existing)
	return reconcileDiff{
		shouldExist: shouldExist,
		currentMap:  currentMap,
		toAdd:       missingAddressEntries(shouldExist, currentMap, foreign, commentPrefix),
		toRemove:    staleAddressEntries(shouldExist, currentMap),
	}
}

// splitForeignAddresses separates the bouncer's entries, whose comment carries
// the prefix (rosClient.OwnedComment), from foreign ones in the same list. A foreign entry is never
// compared, removed or cached, and its address is not added again: the router
// refuses the duplicate, and AddAddress leaves a foreign entry as it is
// (ErrForeignEntry). Whether the address is blocked is then up to that entry.
func splitForeignAddresses(listed []rosClient.AddressEntry, commentPrefix string) (owned []rosClient.AddressEntry, foreign map[string]struct{}) {
	owned = make([]rosClient.AddressEntry, 0, len(listed))
	foreign = make(map[string]struct{})
	for _, entry := range listed {
		if rosClient.OwnedComment(entry.Comment, commentPrefix) {
			owned = append(owned, entry)
			continue
		}
		foreign[entry.Address] = struct{}{}
	}
	return owned, foreign
}

// desiredAddressMap indexes active decisions by normalized RouterOS address.
// An address with several decisions is indexed by the one that lasts longest:
// its entry's timeout comes from it.
func desiredAddressMap(proto string, decisions []*crowdsec.Decision) map[string]*crowdsec.Decision {
	shouldExist := make(map[string]*crowdsec.Decision)
	for _, decision := range decisions {
		if decision.Proto != proto {
			continue
		}
		addr := rosClient.NormalizeAddress(decision.Value, proto)
		if kept, ok := shouldExist[addr]; ok && !outlasts(decision, kept) {
			continue
		}
		shouldExist[addr] = decision
	}
	return shouldExist
}

// outlasts reports whether decision a lasts longer than b. A decision without
// a duration lasts for ever.
func outlasts(a, b *crowdsec.Decision) bool {
	switch {
	case b.Duration <= 0:
		return false
	case a.Duration <= 0:
		return true
	default:
		return a.Duration > b.Duration
	}
}

// currentAddressMap indexes RouterOS address-list entries by normalized address.
func currentAddressMap(existing []rosClient.AddressEntry) map[string]rosClient.AddressEntry {
	currentMap := make(map[string]rosClient.AddressEntry)
	for _, entry := range existing {
		currentMap[entry.Address] = entry
	}
	return currentMap
}

// missingAddressEntries builds RouterOS bulk-add entries for decisions not yet present.
func missingAddressEntries(shouldExist map[string]*crowdsec.Decision, currentMap map[string]rosClient.AddressEntry, foreign map[string]struct{}, commentPrefix string) []rosClient.BulkEntry {
	var toAdd []rosClient.BulkEntry
	for addr, decision := range shouldExist {
		if _, exists := currentMap[addr]; exists {
			continue
		}
		if _, isForeign := foreign[addr]; isForeign {
			continue
		}
		toAdd = append(toAdd, rosClient.BulkEntry{
			Address: decision.Value,
			Timeout: decisionTimeout(decision),
			Comment: buildAddressComment(commentPrefix, decision),
		})
	}
	return toAdd
}

// decisionTimeout converts CrowdSec duration to RouterOS timeout syntax.
func decisionTimeout(decision *crowdsec.Decision) string {
	if decision.Duration <= 0 {
		return ""
	}
	return rosClient.DurationToMikroTik(decision.Duration)
}

// staleAddressEntries returns RouterOS entries that no active decision still
// requires, but those about to run out (runningOut): RouterOS drops them
// itself within a second or two, and their decision's expiry, which the
// stream sends next, settles them without a call (ranOut).
func staleAddressEntries(shouldExist map[string]*crowdsec.Decision, currentMap map[string]rosClient.AddressEntry) []rosClient.AddressEntry {
	var toRemove []rosClient.AddressEntry
	for addr, entry := range currentMap {
		if _, ok := shouldExist[addr]; !ok && !runningOut(entry.Timeout) {
			toRemove = append(toRemove, entry)
		}
	}
	return toRemove
}

// runningOutEntries returns the stale entries staleAddressEntries leaves to
// run out.
func runningOutEntries(shouldExist map[string]*crowdsec.Decision, currentMap map[string]rosClient.AddressEntry) []rosClient.AddressEntry {
	var out []rosClient.AddressEntry
	for addr, entry := range currentMap {
		if _, ok := shouldExist[addr]; !ok && runningOut(entry.Timeout) {
			out = append(out, entry)
		}
	}
	return out
}

// runningOut reports whether an entry listed with the RouterOS timeout has
// less than ranOutSlack left. On a production RB5009 both entries the passes
// removed in 16 minutes were listed with "0s": the decision had just expired,
// the pass read the snapshot before the stream's pull, and the entry had not
// yet run out on the router.
func runningOut(timeout string) bool {
	return timeout != "" && rosClient.ParseMikroTikUptime(timeout) < ranOutSlack.Seconds()
}

// refreshAddressCache replaces the cache contents for one protocol after
// reconciliation. It leaves the addresses the live path owns during the pass
// (liveDuringPass.owned) as the live path left them: the listing may predate
// what it did.
func (m *Manager) refreshAddressCache(proto string, currentMap map[string]rosClient.AddressEntry, live map[string]liveDuringPass, listedAt time.Time) {
	// Hold cacheMu through the full replacement for this protocol so concurrent
	// live bans and unbans never observe a partially refreshed cache.
	// Large reconciliations may briefly block live handlers, but correctness wins
	// over lower-latency cache updates here.
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	liveOwns := func(addr string) bool {
		e, noted := live[addr]
		return noted && e.owned()
	}
	for addr := range m.addressCache {
		_, listed := currentMap[addr]
		if strings.Contains(addr, ":") == (proto == "ipv6") && !listed && !liveOwns(addr) {
			delete(m.addressCache, addr)
			m.dropEndLocked(addr)
		}
	}
	// The listing is the router's state: no address of this protocol is
	// uncertain any more.
	for addr, addrProto := range m.uncertain {
		if addrProto == proto && !liveOwns(addr) {
			delete(m.uncertain, addr)
		}
	}
	for addr, entry := range currentMap {
		// The id comes free here: currentMap is the print this reconcile pass
		// already paid for. Throwing it away is what forced an unban to
		// re-discover it with a full traversal.
		if !liveOwns(addr) {
			m.addressCache[addr] = entry.ID
			m.setEndLocked(addr, entryEnd(listedAt, entry.Timeout))
		}
	}
}

// addMissingAddresses bulk-adds missing entries and records reconciliation
// metrics. An address ahead of the stream (aheadOfStream) counts under its
// decision's origin, as its live ban will find it cached and count nothing;
// any other is one the router lost, and counts under "reconcile". It returns
// the add error unless ctx is done.
func (m *Manager) addMissingAddresses(ctx context.Context, proto, listName, metricsProto string, toAdd []rosClient.BulkEntry, why passAdds) (int, error) {
	if len(toAdd) == 0 {
		return 0, nil
	}
	addStart := time.Now()
	added, failed, addErr := m.bulkAdd(ctx, proto, listName, toAdd)
	switch {
	case ctx.Err() != nil:
		m.logger.Info().Str("proto", proto).Int("added", added).Int("left", len(failed)).Msg("shutdown stopped the adds of the reconciliation")
	case addErr != nil:
		m.logger.Warn().Err(addErr).Str("proto", proto).Str("list", listName).Int("unconfirmed", len(failed)).Msg("some addresses failed to add during reconciliation")
	}
	confirmed := confirmedEntries(toAdd, failed)
	m.addEntriesToCache(proto, confirmed, why.shouldExist)
	m.markUncertain(proto, failed)
	liveNow := m.liveFor(proto)
	var changes changeLog
	for _, entry := range confirmed {
		addr := rosClient.NormalizeAddress(entry.Address, proto)
		origin := "reconcile"
		countedLive := liveBanCounts(why.live, liveNow, addr)
		if countedLive && !liveNow[addr].counted {
			// Still being applied: it counts if it adds, and settleLive
			// counts it if it finds the address cached by these adds.
			m.markPassDeferred(liveNow[addr].self)
		}
		event := changes.event(&m.logger).Str("address", entry.Address).Str("list", listName).Str("timeout", entry.Timeout)
		if d := why.shouldExist[addr]; d != nil {
			if why.ahead[addr] {
				origin = d.Origin
			}
			event = event.Str("origin", d.Origin).Str("scenario", d.Scenario)
		}
		event.Bool("ahead_of_stream", why.ahead[addr]).Bool("live_ban_during_add", countedLive).Msg("reconciliation added address")
		if !countedLive {
			metrics.RecordDecision("ban", metricsProto, origin)
		}
	}
	changes.done(&m.logger, "reconciliation added more addresses")
	metrics.ObserveOperationDuration("bulk_add", time.Since(addStart))
	m.logger.Info().Str("method", m.bulkAddMethod()).Int("added", added).Dur("elapsed", time.Since(addStart)).Msg("bulk add complete")
	if addErr != nil && ctx.Err() == nil {
		return added, addErr
	}
	return added, nil
}

// bulkAdd adds the missing entries with mikrotik.bulk_add_method: one
// RouterOS script per chunk ("script"), or one API call per entry ("api"),
// spread over the connection pool when there is one. failed holds the entries
// whose add failed; once ctx is done the adds stop and the entries left count
// as failed.
func (m *Manager) bulkAdd(ctx context.Context, proto, listName string, toAdd []rosClient.BulkEntry) (added int, failed []rosClient.BulkEntry, err error) {
	if m.bulkAddMethod() != config.BulkAddAPI {
		return m.ros.BulkAddAddresses(ctx, proto, listName, toAdd)
	}
	if m.pool == nil {
		return m.ros.AddAddressesEach(ctx, proto, listName, toAdd)
	}
	added, failed, errs := m.pool.AddAddresses(ctx, proto, listName, toAdd)
	if len(errs) > 0 {
		return added, failed, fmt.Errorf("%d add errors (last: %w)", len(errs), errs[len(errs)-1])
	}
	return added, nil, nil
}

// confirmedEntries is toAdd without the entries reported failed, and those go
// into the address cache. A cached address is skipped by a live ban and an
// uncached one by a live unban; with crowdsec.reconciliation_interval 0 no
// later pass corrects either.
func confirmedEntries(toAdd, failed []rosClient.BulkEntry) []rosClient.BulkEntry {
	if len(failed) == 0 {
		return toAdd
	}
	skip := make(map[string]struct{}, len(failed))
	for _, entry := range failed {
		skip[entry.Address] = struct{}{}
	}
	confirmed := make([]rosClient.BulkEntry, 0, len(toAdd)-len(failed))
	for _, entry := range toAdd {
		if _, isFailed := skip[entry.Address]; !isFailed {
			confirmed = append(confirmed, entry)
		}
	}
	return confirmed
}

// bulkAddMethod is the method bulkAdd uses: "api" when configured, "script"
// otherwise.
func (m *Manager) bulkAddMethod() string {
	if m.cfg.MikroTik.BulkAddMethod == config.BulkAddAPI {
		return config.BulkAddAPI
	}
	return config.BulkAddScript
}

// addEntriesToCache records newly added address-list entries in the fast-path
// cache, and, for an entry that lasts for the decision of decisions it was
// added for, that decision's origin.
func (m *Manager) addEntriesToCache(proto string, entries []rosClient.BulkEntry, decisions map[string]*crowdsec.Decision) {
	now := m.now()
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	for _, entry := range entries {
		addr := rosClient.NormalizeAddress(entry.Address, proto)
		// The per-entry adds of "api" set ID. The bulk script reports a count,
		// not per-entry ids, so its keys carry none until the next reconcile
		// pass fills them in; an empty id means an unban looks it up.
		// A live ban may have added the address during the bulk add, and
		// lengthened the entry the pass added (a refresh never shortens
		// one): the later end, and the id, stand, so the cached end stays an
		// upper bound on the router's (ranOut).
		end := entryEnd(now, entry.Timeout)
		// An entry that kept a longer timeout lasts for another decision.
		lastsForIt, keptKnown := !entry.Kept, false
		if known, had := m.addressEnds[addr]; had && (known.IsZero() || known.After(end)) {
			end, lastsForIt, keptKnown = known, false, true
		}
		// The cached id is the same entry only while its end stands: an
		// entry the live ban added that ran out before the pass's add is
		// gone, and an unban by its id would leave the pass's entry.
		if cachedID := m.addressCache[addr]; entry.ID == "" && keptKnown {
			entry.ID = cachedID
		}
		m.addressCache[addr] = entry.ID
		m.setEndLocked(addr, end)
		// An entry kept or lengthened by a live ban lasts for that ban, whose
		// origin it took (countUnder).
		if d := decisions[addr]; d != nil && lastsForIt {
			m.setOriginLocked(addr, d.Origin)
		}
	}
}

// markUncertain records entries whose add failed and that may still be on the
// router (see the uncertain field).
func (m *Manager) markUncertain(proto string, entries []rosClient.BulkEntry) {
	if len(entries) == 0 {
		return
	}
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if m.uncertain == nil {
		m.uncertain = make(map[string]string)
	}
	for _, entry := range entries {
		m.uncertain[rosClient.NormalizeAddress(entry.Address, proto)] = proto
	}
}

// knownAddress returns the cached id of addr, and whether an unban has to act
// on it: the address is cached, or uncertain.
func (m *Manager) knownAddress(addr string) (id string, known bool) {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	id, cached := m.addressCache[addr]
	_, uncertain := m.uncertain[addr]
	return id, cached || uncertain
}

// mayLastUntil records that addr's entry may last until end: a write of that
// timeout failed, maybe after reaching the router. The cached end stays, for
// ban to see the entry run out and add it again; ranOut takes the later one.
func (m *Manager) mayLastUntil(addr string, end time.Time) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if m.mayLast == nil {
		m.mayLast = make(map[string]time.Time)
	}
	m.mayLast[addr] = end
}

// dropEndLocked forgets when addr's entry ends. cacheMu must be held.
func (m *Manager) dropEndLocked(addr string) {
	delete(m.addressEnds, addr)
	delete(m.mayLast, addr)
	m.dropOriginLocked(addr)
}

// countIfLastsAsLong moves addr to d's origin when its entry, which needs no
// longer timeout for d, ends within extendSlack of d: the entry lasts for d as
// much as for the decision it was written for, which may be gone with no
// deletion sent (deleted early, while d's address still had others).
func (m *Manager) countIfLastsAsLong(addr string, d *crowdsec.Decision, now, end time.Time, endKnown bool) {
	if endKnown && !end.IsZero() && d.Duration > 0 && !decisionEnd(now, d).Before(end.Add(-extendSlack)) {
		m.countUnder(addr, d.Origin)
	}
}

// keptTimeout splits AddAddress's KeptTimeoutError, which reports a success,
// from err.
func keptTimeout(err error) (*rosClient.KeptTimeoutError, error) {
	if kept, ok := errors.AsType[*rosClient.KeptTimeoutError](err); ok {
		return kept, nil
	}
	return nil, err
}

// countUnderUnlessKept is countUnder for an add, unless the entry kept a
// longer timeout (kept): it lasts for another decision, whose origin stays,
// and takes origin only if it had none.
func (m *Manager) countUnderUnlessKept(addr, origin string, kept *rosClient.KeptTimeoutError) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if _, known := m.addressOrigin[addr]; kept == nil || !known {
		m.setOriginLocked(addr, origin)
	}
}

// countUnder records origin as the one addr counts under in the per-origin
// active gauge, moving it from the one it counted under: a ban's entry now
// lasts for its decision. The decision it held before ends with no expiry of
// its own, as the Local API sends only the longest decision's.
func (m *Manager) countUnder(addr, origin string) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	m.setOriginLocked(addr, origin)
}

// noteOrigins records, for each address of shouldExist the cache holds, the
// origin of the decision the pass expects for it, but for the addresses with
// a decision in live, which recorded their own (countUnder) and which
// recountActive completes after the pass.
func (m *Manager) noteOrigins(shouldExist map[string]*crowdsec.Decision, live map[string]liveDuringPass) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	for addr, d := range shouldExist {
		if _, noted := live[addr]; !noted {
			m.setOriginLocked(addr, d.Origin)
		}
	}
}

// noteMissingOrigins records, for each address of counted the cache holds
// and has no origin for, its decision's origin.
func (m *Manager) noteMissingOrigins(counted map[string]*crowdsec.Decision) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	for addr, d := range counted {
		if _, known := m.addressOrigin[addr]; !known {
			m.setOriginLocked(addr, d.Origin)
		}
	}
}

// setOriginLocked makes origin the one addr counts under, if the cache holds
// addr, and writes the gauge of each origin whose count changed. cacheMu must
// be held for writing.
func (m *Manager) setOriginLocked(addr, origin string) {
	if _, cached := m.addressCache[addr]; !cached {
		return
	}
	if origin == "" {
		origin = "unknown" // as metrics labels an empty origin
	}
	if old, had := m.addressOrigin[addr]; had {
		if old == origin {
			return
		}
		m.addOriginLocked(old, -1)
	}
	if m.addressOrigin == nil {
		m.addressOrigin = make(map[string]string)
	}
	m.addressOrigin[addr] = origin
	m.addOriginLocked(origin, 1)
}

// dropOriginLocked takes addr off the per-origin gauge. cacheMu must be held
// for writing.
func (m *Manager) dropOriginLocked(addr string) {
	if old, had := m.addressOrigin[addr]; had {
		delete(m.addressOrigin, addr)
		m.addOriginLocked(old, -1)
	}
}

// addOriginLocked adds delta to origin's count and writes its gauge.
func (m *Manager) addOriginLocked(origin string, delta int64) {
	if m.originCount == nil {
		m.originCount = make(map[string]int64)
	}
	m.originCount[origin] += delta
	n := m.originCount[origin]
	if n <= 0 {
		delete(m.originCount, origin)
	}
	metrics.SetActiveDecisionsByOrigin(origin, n)
}

// ranOutSlack is how long after its cached end an entry is surely gone. The
// cached end can come before the router's by the round trip of the add, and
// by under a second when it comes from a listing, which prints whole seconds.
const ranOutSlack = 2 * time.Second

// ranOut reports whether the cached entry of addr has run out by now, so
// RouterOS has dropped it. An address whose add is uncertain, whose end is
// unknown or whose entry has no timeout has not.
func (m *Manager) ranOut(addr string, now time.Time) bool {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	if _, uncertain := m.uncertain[addr]; uncertain {
		return false
	}
	if _, cached := m.addressCache[addr]; !cached {
		return false
	}
	end, known := m.addressEnds[addr]
	if later, ok := m.mayLast[addr]; ok && later.After(end) {
		end = later
	}
	return known && !end.IsZero() && now.After(end.Add(ranOutSlack))
}

// cacheAddressUntil records addr as on the router under the entry id, ending
// at end (the zero time: no timeout).
func (m *Manager) cacheAddressUntil(addr, id string, end time.Time) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	m.addressCache[addr] = id
	m.setEndLocked(addr, end)
	delete(m.uncertain, addr)
}

// setEndLocked records when addr's entry ends. cacheMu must be held.
func (m *Manager) setEndLocked(addr string, end time.Time) {
	if m.addressEnds == nil {
		m.addressEnds = make(map[string]time.Time)
	}
	m.addressEnds[addr] = end
	if later, ok := m.mayLast[addr]; ok && (end.IsZero() || !later.After(end)) {
		delete(m.mayLast, addr)
	}
}

// forgetAddress records addr as not on the router.
func (m *Manager) forgetAddress(addr string) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	delete(m.addressCache, addr)
	m.dropEndLocked(addr)
	delete(m.uncertain, addr)
}

// removeStaleAddresses removes obsolete RouterOS entries and records reconciliation metrics.
func (m *Manager) removeStaleAddresses(ctx context.Context, proto, listName, metricsProto string, toRemove []rosClient.AddressEntry) int {
	if len(toRemove) == 0 || ctx.Err() != nil {
		return 0
	}
	var changes changeLog
	for _, entry := range toRemove {
		// timeout is what the entry had left when the pass listed it.
		changes.event(&m.logger).Str("address", entry.Address).Str("list", listName).Str("timeout", entry.Timeout).Msg("reconciliation removing address")
	}
	changes.done(&m.logger, "reconciliation removing more addresses")
	removeStart := time.Now()
	removed := m.removeAddresses(ctx, proto, toRemove)
	m.removeEntriesFromCache(toRemove)
	for range removed {
		metrics.RecordDecision("unban", metricsProto, "reconcile")
	}
	metrics.ObserveOperationDuration("bulk_remove", time.Since(removeStart))
	m.logger.Info().Int("removed", removed).Dur("elapsed", time.Since(removeStart)).Msg("bulk remove complete")
	return removed
}

// removeAddresses selects parallel or sequential removal depending on pool
// availability. Once ctx is done no further entry is removed.
func (m *Manager) removeAddresses(ctx context.Context, proto string, entries []rosClient.AddressEntry) int {
	if m.pool != nil {
		return m.removeAddressesParallel(ctx, proto, entries)
	}
	return m.removeAddressesSequential(ctx, proto, entries)
}

// removeAddressesParallel removes address-list entries through the RouterOS connection pool.
func (m *Manager) removeAddressesParallel(ctx context.Context, proto string, entries []rosClient.AddressEntry) int {
	errs := m.pool.RemoveAddresses(ctx, proto, entries)
	removed := len(entries) - len(errs)
	for _, err := range errs {
		if errors.Is(err, rosClient.ErrNotFound) {
			removed++
			continue
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			continue
		}
		m.logger.Error().Err(err).Msg("reconcile: error removing address")
		metrics.RecordError("remove")
	}
	return removed
}

// removeAddressesSequential removes address-list entries through the primary RouterOS client.
func (m *Manager) removeAddressesSequential(ctx context.Context, proto string, entries []rosClient.AddressEntry) int {
	removed := 0
	for _, entry := range entries {
		if ctx.Err() != nil {
			break
		}
		release, err := m.pacing().Entry(ctx)
		if err != nil {
			break
		}
		removeErr := m.ros.RemoveAddress(proto, entry.ID)
		release()
		switch {
		case removeErr == nil:
			removed++
		case errors.Is(removeErr, rosClient.ErrNotFound):
			removed++
		default:
			m.logger.Error().Err(removeErr).Str("address", entry.Address).Msg("reconcile: error removing address")
			metrics.RecordError("remove")
		}
	}
	return removed
}

// removeEntriesFromCache deletes removed RouterOS entries from the fast-path cache.
func (m *Manager) removeEntriesFromCache(entries []rosClient.AddressEntry) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	for _, entry := range entries {
		delete(m.addressCache, entry.Address)
		m.dropEndLocked(entry.Address)
	}
}

// recordReconciliationMetrics updates Prometheus gauges and counters for one protocol.
func (m *Manager) recordReconciliationMetrics(metricsProto string, expected, added, removed int) {
	unchanged := max(expected-added, 0)
	metrics.RecordReconciliation("added", added)
	metrics.RecordReconciliation("removed", removed)
	metrics.RecordReconciliation("unchanged", unchanged)
	metrics.SetActiveDecisions(metricsProto, expected)
}

// metricsProtoName converts RouterOS protocol names to metric label values.
func metricsProtoName(proto string) string {
	if proto == "ipv6" {
		return "ipv6"
	}
	return "ipv4"
}

// enabledProtos returns the list of enabled protocol strings ("ip" and/or "ipv6").
func (m *Manager) enabledProtos() []string {
	var protos []string
	if m.cfg.Firewall.IPv4.Enabled {
		protos = append(protos, "ip")
	}
	if m.cfg.Firewall.IPv6.Enabled {
		protos = append(protos, "ipv6")
	}
	return protos
}

// protoDisabled reports whether the bouncer leaves decisions of proto alone:
// its firewall family is turned off. Any other proto is not disabled.
func (m *Manager) protoDisabled(proto string) bool {
	switch proto {
	case "ip":
		return !m.cfg.Firewall.IPv4.Enabled
	case "ipv6":
		return !m.cfg.Firewall.IPv6.Enabled
	default:
		return false
	}
}

// getAddressListName returns the address list name for the given protocol.
func (m *Manager) getAddressListName(proto string) string {
	if proto == "ipv6" {
		return m.cfg.Firewall.IPv6.AddressList
	}
	return m.cfg.Firewall.IPv4.AddressList
}

// buildRuleComment creates a deterministic comment for a firewall rule.
// Format: <prefix>:<mode>-<chain>-<direction>-<proto> @cs-routeros-bouncer
// The fixed ruleSignature suffix allows reliable identification of all
// bouncer-created rules regardless of the configured prefix.
func buildRuleComment(prefix, mode, chain, direction, proto string) string {
	protoSuffix := "v4"
	if proto == "ipv6" {
		protoSuffix = "v6"
	}
	return fmt.Sprintf("%s:%s-%s-%s-%s %s", prefix, mode, chain, direction, protoSuffix, ruleSignature)
}

// parseRuleComment extracts proto and mode from a rule comment.
func parseRuleComment(prefix, comment string) (proto, mode string) {
	// Strip the signature suffix before parsing
	comment = strings.TrimSuffix(comment, " "+ruleSignature)

	// Format: <prefix>:<mode>-<chain>-<direction>-<proto>
	if !strings.HasPrefix(comment, prefix+":") {
		return "", ""
	}
	parts := strings.SplitN(comment[len(prefix)+1:], "-", 2)
	if len(parts) < 2 {
		return "", ""
	}
	mode = parts[0]

	if strings.HasSuffix(comment, "-v6") {
		proto = "ipv6"
	} else {
		proto = "ip"
	}

	return proto, mode
}

// hasRuleSignature checks whether a comment contains the bouncer's fixed
// signature, identifying it as a bouncer-created resource.
func hasRuleSignature(comment string) bool {
	return strings.Contains(comment, ruleSignature)
}

// buildAddressComment creates a comment for an address list entry.
// Format: <prefix>|origin|scenario|timestamp @cs-routeros-bouncer
func buildAddressComment(prefix string, d *crowdsec.Decision) string {
	parts := []string{prefix}
	if d.Origin != "" {
		parts = append(parts, d.Origin)
	}
	if d.Scenario != "" {
		parts = append(parts, d.Scenario)
	}
	parts = append(parts, time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	return strings.Join(parts, "|") + " " + ruleSignature
}

// keptEnd returns when the entry a KeptTimeoutError reports ends, read at
// now, which is after the lookup, so never earlier than the router's: the
// zero time for no timeout. Without one (k nil) it is otherwise.
func keptEnd(k *rosClient.KeptTimeoutError, now, otherwise time.Time) time.Time {
	if k == nil {
		return otherwise
	}
	return entryEnd(now, k.Timeout)
}
