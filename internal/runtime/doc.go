// Package runtime composes the Hufu service's storage, credentials, security boundary,
// audit bus, HTTPS UI, and fail-closed business tunnel listener.
//
// Tray kill-switch actions are navigation intents only: the tray has no authenticated
// administrator session or five-minute step-up proof, so state changes must go through
// the Admin C9 route and its durable audit transaction.
package runtime
