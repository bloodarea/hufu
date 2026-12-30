// 注意事项：遵循 AGENTS.md；未审批设备不能因为 mTLS 成功而获得资源权限。
// Package tunnel implements the separate business listener's TLS 1.3 mTLS,
// explicit out-of-band SPKI trust and independently admitted yamux planes.
// It never serves Admin HTTP or multiplexes the administrator listener.
//
// Enroll public pins using TrustStore.Add before DialTLS. The first pin remains
// primary and later additions are transition pins. Pins persist through an
// injected PinStorage; FilePinStorage is available for public pin records.
// Device private keys remain behind identity.Device's crypto.Signer interface.
//
// ServerTLSConfig requires an explicit device CA/approved-leaf pool. AcceptTLS
// completes certificate verification before application bytes are processed.
// Device approval, per-request ACLs and revocation subscriptions belong to the
// caller. On device revocation/suspension call Session.Close to break all its
// active streams immediately. No authentication result implies authorization.
//
// Session uses separate control/proxy semaphores for inbound and outbound
// streams. Inbound excess streams are closed without waiting for admission.
// One TLS transport still shares physical bandwidth; no hard latency guarantee
// is claimed under transport congestion. Protocol C4 lives in internal/protocol.
package tunnel
