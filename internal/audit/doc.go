// Package audit provides redacted append-only persistence and an SSE replay bus.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；关键操作只有审计持久化成功
// 才能返回成功；禁止记录凭据明文、破坏审计链或提供批量删除能力。
//
// Use NewWriter(SQLiteSink{}, bus).Transact with a database opened by
// internal/store/sqlite.Open. The callback writes business state in the supplied
// transaction; audit failure rolls everything back. Only successful Commit
// triggers automatic SSE publication. AppendTx supports caller-owned transactions
// and actively rolls back on audit failure, but never publishes an uncommitted
// event. Raw Bus.Publish is a low-level post-commit delivery API.
//
// SSE replay is bounded and process-local. Last-Event-ID is an opaque boot-epoch
// cursor, separate from the durable Event.ID. Invalid cursors get HTTP 400;
// expired, future, and previous-boot cursors get HTTP 409 replay_unavailable.
// Clients must reload durable history on a replay gap, then subscribe live.
// Native EventSource handles reconnect with the retry hint and Last-Event-ID.
//
// Each queue is bounded by max(subscriberCapacity, replay-count), which cannot
// exceed max(subscriberCapacity, historyCapacity). On overflow, the incoming
// message is dropped for that subscriber and its channel is closed with
// ErrSlowConsumer; the publisher never waits for consumer I/O. SSE sends a gap
// event without advancing the cursor when the connection permits it. Reconnect
// from the last received cursor replays all retained messages, or explicitly
// reports a gap if history was evicted. These in-memory drops never remove or
// modify durable audit records. Mount SSE behind admin authorization.
package audit
