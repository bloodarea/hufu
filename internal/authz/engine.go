// The evaluator is deliberately stateless across requests. Keep source errors
// and untrusted headers out of authorization facts and returned audit reasons.
package authz

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

// ReasonCode is a stable, non-sensitive authorization outcome.
type ReasonCode string

const (
	Allow            ReasonCode = "ALLOW"
	GlobalKillSwitch ReasonCode = "GLOBAL_KILL_SWITCH"
	DeviceInactive   ReasonCode = "DEVICE_INACTIVE"
	ProviderInactive ReasonCode = "PROVIDER_INACTIVE"
	InvalidResource  ReasonCode = "INVALID_RESOURCE"
	NoMatchingPolicy ReasonCode = "NO_MATCHING_POLICY"
	InvalidPolicy    ReasonCode = "INVALID_POLICY"
	AmbiguousPolicy  ReasonCode = "AMBIGUOUS_POLICY"
	SourceError      ReasonCode = "SOURCE_ERROR"
)

// ErrNotFound lets adapters distinguish missing rows from source failures.
var ErrNotFound = errors.New("authorization record not found")

// MetaSource returns the current global kill switch, never a cached allow.
type MetaSource interface {
	KillSwitch(ctx context.Context) (bool, error)
}

// DeviceSource reads the current TLS-bound device identity.
type DeviceSource interface {
	Device(ctx context.Context, id string) (Device, error)
}

// ProviderSource reads server-controlled kind and current provider status.
type ProviderSource interface {
	Provider(ctx context.Context, id string) (Provider, error)
}

// PolicySource returns current rules scoped to the requested device/provider.
// The evaluator also checks scope and Enabled, defending against faulty adapters.
type PolicySource interface {
	Policies(ctx context.Context, deviceID, providerID string) ([]Policy, error)
}

// Device is the minimum authoritative device projection. ExpiresAt is Unix time.
type Device struct {
	ID        string
	Status    string
	ExpiresAt int64
}

// Provider contains no credentials, only authoritative routing/authz metadata.
type Provider struct {
	ID     string
	Kind   string
	Status string
	// Driver is server-selected registry metadata (npm/pypi/cargo/oci). It is
	// never client input; it selects the path grammar and verb set used to
	// resolve the request, so one `registry` provider cannot borrow another
	// ecosystem's authorization rules.
	Driver string
}

// Policy projects the non-secret fields of one explicit allow-list rule.
type Policy struct {
	ID              string
	DeviceID        string
	ProviderID      string
	ResourcePattern string
	ActionsJSON     string
	RouteMode       string
	MaxTTLSec       int64
	Enabled         bool
}

// Request contains verified identity/routing plus the actual HTTP request target.
// Headers may contain client hints and are intentionally ignored for authorization.
type Request struct {
	DeviceID   string
	ProviderID string
	Method     string
	RawPath    string
	RawQuery   string
	Headers    http.Header
	// CorrelationID ties one request to its audit trail. It is server-generated
	// metadata only: it never participates in authorization and clients cannot
	// supply it, so it must not be read when deciding allow/deny.
	CorrelationID string

	// LeaseRole and LeaseAction describe a dynamic-engine lease request. They are
	// server-derived (the role comes from provider metadata, the action from the
	// caller's requested verb) and are ignored for every other provider kind.
	LeaseRole   string
	LeaseAction string
}

// Decision is denied unless Allowed is true. Routing data is set only on allow.
type Decision struct {
	Allowed   bool
	Reason    ReasonCode
	Resource  resource.Resource
	Action    resource.Action
	PolicyID  string
	RouteMode string
	MaxTTLSec int64
}

// Engine holds only data sources, with no per-request or cross-request cache.
// Configure sources before concurrent use; source concurrency safety belongs to
// their adapters. Now, if set, is a server-controlled clock for deterministic tests.
type Engine struct {
	Meta      MetaSource
	Devices   DeviceSource
	Providers ProviderSource
	Policies  PolicySource
	Now       func() time.Time
}

// NewEngine creates an evaluator with injectable, narrow authoritative sources.
func NewEngine(meta MetaSource, devices DeviceSource, providers ProviderSource, policies PolicySource) *Engine {
	return &Engine{Meta: meta, Devices: devices, Providers: providers, Policies: policies}
}

// Evaluate implements contract §5.2's seven steps. It always starts from current
// source data and never trusts a client-supplied resource or action declaration.
func (e *Engine) Evaluate(ctx context.Context, req Request) Decision {
	deny := Decision{Reason: SourceError}
	if e == nil || e.Meta == nil || ctx == nil {
		return deny
	}
	kill, err := e.Meta.KillSwitch(ctx)
	if err != nil {
		return deny
	}
	if kill {
		deny.Reason = GlobalKillSwitch
		return deny
	}
	if e.Devices == nil {
		return deny
	}
	device, err := e.Devices.Device(ctx, req.DeviceID)
	if errors.Is(err, ErrNotFound) {
		deny.Reason = DeviceInactive
		return deny
	}
	if err != nil {
		return deny
	}
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	if req.DeviceID == "" || device.ID != req.DeviceID || device.Status != "active" || device.ExpiresAt < 0 || device.ExpiresAt > 0 && now().Unix() >= device.ExpiresAt {
		deny.Reason = DeviceInactive
		return deny
	}
	if e.Providers == nil {
		return deny
	}
	provider, err := e.Providers.Provider(ctx, req.ProviderID)
	if errors.Is(err, ErrNotFound) {
		deny.Reason = ProviderInactive
		return deny
	}
	if err != nil {
		return deny
	}
	if req.ProviderID == "" || provider.ID != req.ProviderID || provider.Status != "active" {
		deny.Reason = ProviderInactive
		return deny
	}
	var resolved resource.Resource
	var action resource.Action
	var resolveErr error
	if provider.Kind == "vaultdyn" {
		// A dynamic engine issues credentials, not HTTP requests, so the caller
		// supplies the requested lease verb and the bound role is the resource.
		resolved, action, resolveErr = resource.ResolveVaultLease(req.LeaseRole, resource.Action(req.LeaseAction))
	} else {
		resolved, action, resolveErr = resource.ResolveDriver(provider.Kind, provider.Driver, req.Method, req.RawPath, req.RawQuery)
	}
	if resolveErr != nil {
		deny.Reason = InvalidResource
		return deny
	}
	deny.Resource, deny.Action = resolved, action
	if e.Policies == nil {
		return deny
	}
	policies, err := e.Policies.Policies(ctx, req.DeviceID, req.ProviderID)
	if err != nil {
		return deny
	}
	return evaluatePoliciesDriver(req, provider.Kind, provider.Driver, resolved, action, policies)
}
