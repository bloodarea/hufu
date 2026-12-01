// Package authz evaluates default-deny ACLs against fresh server-side sources.
// 注意事项：熔断最先检查；每次请求重读源；读权限绝不隐含写权限，提示头不能授权。
//
// The stable C7 entry point is:
//
//	func (e *Engine) Evaluate(ctx context.Context, req Request) Decision
//
// Construct an engine with NewEngine(meta MetaSource, devices DeviceSource,
// providers ProviderSource, policies PolicySource). No SQLite implementation is
// imported: adapters map storage rows onto these narrow interfaces. Every call
// reads kill switch, device, provider and policies in that order, stopping at the
// first denial; no allow decisions or source rows are cached. Sources themselves
// must expose current authoritative state. DeviceID must come from the verified
// TLS identity, and ProviderID from validated server routing, never hint headers.
// Provider kind is read from ProviderSource, not the request. Request.Headers is
// untrusted routing context and is never inspected by the evaluator.
//
// Device.ExpiresAt uses Unix seconds; zero means no automatic expiry. The device
// must be exactly active and must not have reached its expiry. Missing device or
// provider rows should return ErrNotFound. Other source failures deny with
// SOURCE_ERROR without copying potentially sensitive source errors into results.
//
// Policies are explicit allow lists. Enabled must be true (storage enabled=1),
// DeviceID and ProviderID must match the request, and ResourcePattern must already
// be canonical. Exact matches take precedence over the only supported prefix
// form: a terminal, single-segment /*, e.g. @scope/* or owner/*. The prefix is a
// complete scope/owner plus slash; pkg*, owner/, **, regex and multi-segment
// wildcards are unsupported. Same-priority matching rules that disagree on the
// complete action set, route mode or TTL deny with AMBIGUOUS_POLICY. Action array
// order and duplicates do not change its set. Lower-priority rules never rescue
// an exact rule that omits an action. Conflicting source ordering cannot change
// the result. Malformed enabled rules fail closed with INVALID_POLICY.
//
// ActionsJSON is a JSON string array, e.g. ["npm:install"] or
// ["git:pull","git:push"]. Only npm:install, npm:publish, git:pull and git:push
// are valid strings; unknown values, aliases such as read/write, non-string
// arrays and malformed JSON deny with INVALID_POLICY. An action must occur
// verbatim in the array: no case folding, wildcards, or permission implication.
//
// Decision.Allowed is true only with reason ALLOW. ReasonCode values are ALLOW,
// GLOBAL_KILL_SWITCH, DEVICE_INACTIVE, PROVIDER_INACTIVE, INVALID_RESOURCE,
// NO_MATCHING_POLICY, INVALID_POLICY, AMBIGUOUS_POLICY and SOURCE_ERROR. A zero
// Decision is denied. Resource/action in a result are populated only after
// successful server parsing; policy routing/TTL are returned only on ALLOW.
package authz
