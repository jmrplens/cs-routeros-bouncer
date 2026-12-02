package manager

import (
	"context"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"

	"github.com/jmrplens/cs-routeros-bouncer/internal/crowdsec"
)

// CrowdSecStream abstracts the CrowdSec streaming operations that Manager
// depends on. It follows the same consumer-side interface pattern as
// RouterOSClient — the concrete *crowdsec.Stream implicitly satisfies it.
// Test code provides a mock implementation (mockStream) to exercise the
// Start/Shutdown lifecycle without a real CrowdSec LAPI.
type CrowdSecStream interface {
	// Init registers the bouncer with the CrowdSec LAPI.
	Init() error

	// Run starts the decision stream. It sends new bans to banCh and
	// deleted decisions, marked Deleted, to deleteCh, in the order the Local
	// API gave them: one channel for both keeps that order. It blocks until
	// ctx is canceled.
	Run(ctx context.Context, banCh, deleteCh chan<- *crowdsec.Decision) error

	// Synced is closed once the first LAPI answer, empty or not, has been
	// forwarded in full: the point from which an empty startup set means "no
	// decisions" rather than "no answer yet".
	Synced() <-chan struct{}

	// ActiveDecisions fetches the current active decisions snapshot from LAPI.
	ActiveDecisions(ctx context.Context) ([]*crowdsec.Decision, error)

	// APIClient returns the underlying LAPI client for metrics reporting.
	// Must be called after Init().
	APIClient() *apiclient.ApiClient
}
