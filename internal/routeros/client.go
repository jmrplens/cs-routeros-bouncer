package routeros

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/jmrplens/cs-routeros-bouncer/internal/config"
	routeros "github.com/jmrplens/cs-routeros-bouncer/internal/rosapi"
)

// Client wraps the RouterOS API connection with reconnection logic.
type Client struct {
	cfg    config.MikroTikConfig
	conn   RouterConn
	mu     sync.Mutex
	logger zerolog.Logger

	// dialFunc is the factory that creates new connections. Defaults to the
	// real routeros.Dial / routeros.DialTLS. Tests can replace it to inject
	// a mock RouterConn without touching the network.
	dialFunc func(cfg config.MikroTikConfig) (RouterConn, error)

	// ownerPrefix is the comment prefix of the bouncer's own address-list
	// entries; empty means every entry counts as its own.
	ownerPrefix string

	// pacer slows reconciliation bulk work down while the router's CPU is
	// busy (SetPacer); nil never waits. Live adds and removals never use it.
	pacer *Pacer

	// runnerMu guards how bulk-add scripts run (see runChunk): runnerKnown is
	// set once the router's version has been read, useExecute when that
	// version takes /execute with as-string and the router has not refused it.
	runnerMu    sync.Mutex
	runnerKnown bool
	useExecute  bool
}

// ErrNotFound reports that a RouterOS query completed successfully but did not
// return any matching resource.
var ErrNotFound = errors.New("routeros resource not found")

// ErrDuplicateReportedButNotFound reports that RouterOS rejected a create as a
// duplicate, but the follow-up lookup could not find the existing resource.
var ErrDuplicateReportedButNotFound = errors.New("routeros reported duplicate entry but lookup returned not found")

// ErrAddressDuplicate reports that RouterOS rejected an address-list add
// because the address already exists.
var ErrAddressDuplicate = errors.New("routeros address already exists")

// ErrAddRefused reports that RouterOS refused an address-list add with a trap
// other than a duplicate: the entry is not on the router. A transport error or
// a !fatal leaves that open and does not carry it.
var ErrAddRefused = errors.New("routeros refused the address-list add")

// ErrForeignEntry reports that an address-list add hit an existing entry whose
// comment lacks the owner prefix: the entry is left as it is.
var ErrForeignEntry = errors.New("routeros address held by a foreign entry")

// SetOwnerPrefix sets the comment prefix that marks the bouncer's own
// address-list entries (OwnedComment). AddAddress refreshes a duplicate only
// when its comment carries it. Call it before the client is used.
func (c *Client) SetOwnerPrefix(prefix string) {
	c.ownerPrefix = prefix
}

// OwnerPrefix returns the prefix set with SetOwnerPrefix.
func (c *Client) OwnerPrefix() string {
	return c.ownerPrefix
}

// SetPacer sets the pacer the client's bulk work waits on: BulkAddAddresses,
// AddAddressesEach and the duplicate lookups. Live adds and removals never wait.
func (c *Client) SetPacer(p *Pacer) {
	c.pacer = p
}

// NewClient creates a new RouterOS API client.
func NewClient(cfg config.MikroTikConfig) *Client {
	return &Client{
		cfg:      cfg,
		logger:   log.With().Str("component", "routeros").Logger(),
		dialFunc: defaultDial,
	}
}

// defaultDial creates a real RouterOS connection using the vendored client.
func defaultDial(cfg config.MikroTikConfig) (RouterConn, error) {
	conn, err := dialRaw(cfg)
	if err != nil {
		return nil, err
	}
	// mikrotik.command_timeout was parsed, defaulted and documented since the
	// beginning — and read by nothing, so a router that accepted the TCP
	// connection and then stalled held a command forever. Wire it where the
	// deadline can actually live: on the connection, around each command.
	conn.SetCommandTimeout(cfg.CommandTimeout)
	return conn, nil
}

// dialRaw connects and logs in. mikrotik.connection_timeout bounds both, so a
// router that accepts the connection and never answers fails the dial instead
// of holding it; 0 means no bound.
func dialRaw(cfg config.MikroTikConfig) (*routeros.Client, error) {
	if cfg.TLS {
		tlsConfig := &tls.Config{
			// #nosec G402 -- user-configurable option; RouterOS ships a self-signed cert by default.
			InsecureSkipVerify: cfg.TLSInsecure,
		}
		if cfg.ConnectionTimeout > 0 {
			return routeros.DialTLSTimeout(cfg.Address, cfg.Username, cfg.Password, tlsConfig, cfg.ConnectionTimeout)
		}
		return routeros.DialTLS(cfg.Address, cfg.Username, cfg.Password, tlsConfig)
	}
	if cfg.ConnectionTimeout > 0 {
		return routeros.DialTimeout(cfg.Address, cfg.Username, cfg.Password, cfg.ConnectionTimeout)
	}
	return routeros.Dial(cfg.Address, cfg.Username, cfg.Password)
}

// Connect establishes a connection to the RouterOS device.
func (c *Client) Connect() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectLocked()
}

// connectLocked does the actual connection work. Caller must hold c.mu.
func (c *Client) connectLocked() error {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}

	c.logger.Info().
		Str("address", c.cfg.Address).
		Bool("tls", c.cfg.TLS).
		Msg("connecting to RouterOS")

	conn, err := c.dialFunc(c.cfg)
	if err != nil {
		return fmt.Errorf("connecting to RouterOS at %s: %w", c.cfg.Address, err)
	}

	c.conn = conn
	c.logger.Info().Msg("connected to RouterOS")
	return nil
}

// Close closes the RouterOS API connection.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.logger.Info().Msg("RouterOS connection closed")
	}
}

// IsConnected returns true if a connection is active.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Reconnect closes the current connection and establishes a new one.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	return c.connectLocked()
}

// ensureConnected checks if connected and reconnects if needed.
// Caller must hold c.mu.
func (c *Client) ensureConnected() error {
	if c.conn == nil {
		return c.connectLocked()
	}
	return nil
}

// isDeviceError returns true when the error originated from the RouterOS
// device itself (a !trap or !fatal sentence). These errors indicate that the
// command was received and understood but rejected (e.g. "already have such
// entry"), so the underlying connection is still healthy and a reconnect
// would only make the problem worse.
func isDeviceError(err error) bool {
	var de *routeros.DeviceError
	return errors.As(err, &de)
}

// errNoConnection marks a command Run could not send, or not send again,
// because connecting to the router failed. A !trap inside it is the login's.
var errNoConnection = errors.New("no RouterOS connection")

// isTrapError reports whether the router refused the command with a !trap. A
// !fatal ends the session, and a !trap from the login of a reconnect refused
// the login, so neither says anything about the command.
func isTrapError(err error) bool {
	var de *routeros.DeviceError
	return errors.As(err, &de) && de.Sentence != nil && de.Sentence.Word == "!trap" &&
		!errors.Is(err, errNoConnection)
}

// isNoSuchItemError reports whether RouterOS returned its missing-item trap text.
func isNoSuchItemError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "no such item")
}

// Run executes a RouterOS API command and returns the reply.
// Automatically reconnects on connection failure. Device-level errors
// (e.g. "already have such entry") are returned immediately without
// triggering a reconnection, since the connection is still valid.
func (c *Client) Run(args ...string) (*routeros.Reply, error) {
	return c.run(nil, func(conn RouterConn) (*routeros.Reply, error) {
		return conn.RunArgs(args)
	})
}

// RunContext is Run ended at once when ctx is done. The command is then not
// sent again: its connection, left mid-reply, is closed, and the next command
// connects anew. A ctx already done sends nothing.
func (c *Client) RunContext(ctx context.Context, args ...string) (*routeros.Reply, error) {
	return c.run(ctx.Err, func(conn RouterConn) (*routeros.Reply, error) {
		return conn.RunArgsContext(ctx, args)
	})
}

// run sends one command through exec, with Run's reconnect and retry.
// canceled, nil for a command nothing can end, reports why it must stop.
func (c *Client) run(canceled func() error, exec func(RouterConn) (*routeros.Reply, error)) (*routeros.Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if canceled != nil {
		if err := canceled(); err != nil {
			return nil, err
		}
	}
	if err := c.ensureConnected(); err != nil {
		return nil, fmt.Errorf("%w: %w", errNoConnection, err)
	}

	reply, err := exec(c.conn)
	switch {
	case err == nil:
		return reply, nil
	case isDeviceError(err):
		// The router understood the command but rejected it. The
		// connection is fine — return the error without reconnecting.
		return reply, err
	case canceled != nil && canceled() != nil:
		// Cut short mid-reply: sending it again would hold up whatever
		// ended it.
		c.dropConnLocked()
		return nil, err
	}

	// For connection/transport errors, try reconnect once.
	c.logger.Warn().Err(err).Msg("RouterOS command failed, attempting reconnect")
	c.dropConnLocked()
	if reconnectErr := c.ensureConnected(); reconnectErr != nil {
		return nil, fmt.Errorf("reconnect failed: %w: %w", errNoConnection, reconnectErr)
	}

	reply, err = exec(c.conn)
	if err != nil {
		// Unless the router refused it, the retry failed on the transport
		// too and may have left its reply half read: the next command
		// would take the rest of it for its own.
		if !isDeviceError(err) {
			c.dropConnLocked()
		}
		return nil, fmt.Errorf("command failed after reconnect: %w", err)
	}
	return reply, nil
}

// dropConnLocked closes the connection; the next command connects anew.
// Caller must hold c.mu.
func (c *Client) dropConnLocked() {
	_ = c.conn.Close()
	c.conn = nil
}

// Add creates a new resource at the given path with the specified attributes.
// Returns the `.id` of the created resource.
func (c *Client) Add(path string, attrs map[string]string) (string, error) {
	args := make([]string, 0, 1+len(attrs))
	args = append(args, path+"/add")
	for k, v := range attrs {
		args = append(args, "="+k+"="+v)
	}

	reply, err := c.Run(args...)
	if err != nil {
		return "", fmt.Errorf("add %s: %w", path, err)
	}

	// The .id is returned in the Done message
	if id, ok := reply.Done.Map["ret"]; ok {
		return id, nil
	}

	return "", nil
}

// Set modifies an existing resource identified by its `.id`.
func (c *Client) Set(path, id string, attrs map[string]string) error {
	args := make([]string, 0, 2+len(attrs))
	args = append(args, path+"/set", "=numbers="+id)
	for k, v := range attrs {
		args = append(args, "="+k+"="+v)
	}

	_, err := c.Run(args...)
	if err != nil {
		if isNoSuchItemError(err) {
			return fmt.Errorf("set %s %s: %w", path, id, errors.Join(ErrNotFound, err))
		}
		return fmt.Errorf("set %s %s: %w", path, id, err)
	}

	return nil
}

// Remove deletes a resource identified by its `.id`.
func (c *Client) Remove(path, id string) error {
	_, err := c.Run(path+"/remove", "=numbers="+id)
	if err != nil {
		if isNoSuchItemError(err) {
			return fmt.Errorf("remove %s %s: %w", path, id, errors.Join(ErrNotFound, err))
		}
		return fmt.Errorf("remove %s %s: %w", path, id, err)
	}

	return nil
}

// Print lists resources at the given path with optional query filters and property selection.
func (c *Client) Print(path string, query, proplist []string) ([]map[string]string, error) {
	return printWith(c.Run, path, query, proplist)
}

// PrintContext is Print ended at once when ctx is done, as RunContext.
func (c *Client) PrintContext(ctx context.Context, path string, query, proplist []string) ([]map[string]string, error) {
	return printWith(func(args ...string) (*routeros.Reply, error) {
		return c.RunContext(ctx, args...)
	}, path, query, proplist)
}

// printWith builds the print command and runs it through run.
func printWith(run func(args ...string) (*routeros.Reply, error), path string, query, proplist []string) ([]map[string]string, error) {
	args := []string{path + "/print"}

	// Add property list
	if len(proplist) > 0 {
		args = append(args, "=.proplist="+strings.Join(proplist, ","))
	}

	// Add query filters
	args = append(args, query...)

	reply, err := run(args...)
	if err != nil {
		return nil, fmt.Errorf("print %s: %w", path, err)
	}

	results := make([]map[string]string, 0, len(reply.Re))
	for _, re := range reply.Re {
		results = append(results, re.Map)
	}

	return results, nil
}

// Find returns the first resource matching the query.
func (c *Client) Find(path string, query, proplist []string) (map[string]string, error) {
	results, err := c.Print(path, query, proplist)
	if err != nil {
		return nil, err
	}

	if len(results) == 0 {
		return nil, ErrNotFound
	}

	return results[0], nil
}

// Ping sends a simple command to verify the connection is alive.
func (c *Client) Ping() error {
	_, err := c.Run("/system/identity/print")
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}
	return nil
}

// GetIdentity returns the router identity name.
func (c *Client) GetIdentity() (string, error) {
	result, err := c.Find("/system/identity", nil, []string{"name"})
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("no identity found: %w", err)
	}
	if err != nil {
		return "", err
	}
	return result["name"], nil
}

// GetAPIMaxSessions queries the router for the API service max-sessions limit.
// Returns 0 if the value cannot be determined (non-fatal).
func (c *Client) GetAPIMaxSessions() int {
	serviceName := "api"
	if c.cfg.TLS {
		serviceName = "api-ssl"
	}
	result, err := c.Find("/ip/service", []string{"?name=" + serviceName}, []string{"max-sessions"})
	if errors.Is(err, ErrNotFound) {
		c.logger.Debug().Str("service", serviceName).Msg("API service max-sessions not found")
		return 0
	}
	if err != nil {
		c.logger.Warn().Err(err).Msg("could not query API max-sessions")
		return 0
	}
	val, ok := result["max-sessions"]
	if !ok || val == "" {
		return 0
	}
	maxSessions, parseErr := strconv.Atoi(val)
	if parseErr != nil {
		return 0
	}
	return maxSessions
}

// SystemResources holds CPU and memory information from RouterOS.
type SystemResources struct {
	CPULoad     int    // CPU load percentage (0-100)
	FreeMemory  uint64 // Free memory in bytes
	TotalMemory uint64 // Total memory in bytes
	Uptime      string // Uptime string (e.g. "1w2d3h4m5s")
	Version     string // RouterOS version (e.g. "7.16.2")
	BoardName   string // Board name (e.g. "RB4011iGS+")
}

// GetSystemResources queries /system/resource for CPU, memory, uptime, and version info.
func (c *Client) GetSystemResources() (*SystemResources, error) {
	return systemResources(c.Print)
}

// GetSystemResourcesContext is GetSystemResources ended at once when ctx is
// done, as RunContext.
func (c *Client) GetSystemResourcesContext(ctx context.Context) (*SystemResources, error) {
	return systemResources(func(path string, query, proplist []string) ([]map[string]string, error) {
		return c.PrintContext(ctx, path, query, proplist)
	})
}

// systemResources reads /system/resource through printFn.
func systemResources(printFn func(path string, query, proplist []string) ([]map[string]string, error)) (*SystemResources, error) {
	results, err := printFn("/system/resource", nil, []string{
		"cpu-load", "free-memory", "total-memory",
		"uptime", "version", "board-name",
	})
	if err == nil && len(results) == 0 {
		err = ErrNotFound
	}
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("empty response from /system/resource/print: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("querying system resources: %w", err)
	}
	result := results[0]

	sr := &SystemResources{}
	if v, ok := result["cpu-load"]; ok {
		_, _ = fmt.Sscanf(v, "%d", &sr.CPULoad)
	}
	if v, ok := result["free-memory"]; ok {
		_, _ = fmt.Sscanf(v, "%d", &sr.FreeMemory)
	}
	if v, ok := result["total-memory"]; ok {
		_, _ = fmt.Sscanf(v, "%d", &sr.TotalMemory)
	}
	sr.Uptime = result["uptime"]
	sr.Version = result["version"]
	sr.BoardName = result["board-name"]
	return sr, nil
}

// ParseMikroTikUptime parses a RouterOS duration such as an uptime
// ("1w2d3h4m5s") or an address-list timeout, which can end in milliseconds
// ("59m59s960ms", "940ms"), to seconds.
func ParseMikroTikUptime(uptime string) float64 {
	var total float64
	var num string
	for i := 0; i < len(uptime); i++ {
		ch := uptime[i]
		if ch >= '0' && ch <= '9' {
			num += string(ch)
			continue
		}
		if num == "" {
			continue
		}
		val, _ := strconv.ParseFloat(num, 64)
		num = ""
		switch ch {
		case 'w':
			total += val * 7 * 24 * 3600
		case 'd':
			total += val * 24 * 3600
		case 'h':
			total += val * 3600
		case 'm':
			if i+1 < len(uptime) && uptime[i+1] == 's' {
				total += val / 1000
				i++
				continue
			}
			total += val * 60
		case 's':
			total += val
		}
	}
	return total
}

// SystemHealth holds health information from RouterOS.
type SystemHealth struct {
	CPUTemperature float64 // CPU temperature in Celsius
}

// GetSystemHealth queries /system/health for temperature metrics.
func (c *Client) GetSystemHealth() (*SystemHealth, error) {
	results, err := c.Print("/system/health", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("querying system health: %w", err)
	}

	sh := &SystemHealth{CPUTemperature: -1} // -1 = not available
	for _, r := range results {
		name := r["name"]
		value := r["value"]
		if name == "cpu-temperature" {
			_, _ = fmt.Sscanf(value, "%f", &sh.CPUTemperature)
		}
	}
	return sh, nil
}

// MaxTimeout is the longest address-list timeout RouterOS keeps: it refuses a
// longer one on /ip and wraps it on /ipv6, where 365d becomes 0s (verified on
// RouterOS 7.24.5).
const MaxTimeout = 248*24*time.Hour + 13*time.Hour + 13*time.Minute + 56*time.Second

// DurationToMikroTik converts a Go duration to MikroTik timeout format, at
// most MaxTimeout.
// MikroTik format: "1d2h3m4s" or "2h30m" etc.
func DurationToMikroTik(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	d = min(d, MaxTimeout)

	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	result := ""
	if days > 0 {
		result += fmt.Sprintf("%dd", days)
	}
	if hours > 0 {
		result += fmt.Sprintf("%dh", hours)
	}
	if minutes > 0 {
		result += fmt.Sprintf("%dm", minutes)
	}
	if seconds > 0 || result == "" {
		result += fmt.Sprintf("%ds", seconds)
	}

	return result
}
