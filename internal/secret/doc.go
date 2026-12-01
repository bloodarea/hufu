// Package secret implements server-side KEK sources and per-record envelope encryption.
//
// C5 AAD contract: construct AAD only with NewAAD; its canonical form is
// hufu/v1|<table>|<record_id>|<provider_or_device_id>|<purpose>|kek_v<N>.
// The key version binds both wrapped DEK and record ciphertext. Rotation
// re-encrypts both layers before callers persist and commit the transaction.
//
// C6 KeyProvider contract: KeyProvider.Key(ctx, version) returns exactly one
// 256-bit KEK for the requested version or an error; callers must not log key
// material. The environment provider is development/CI-only and emits a
// security warning without printing the configured value.
//
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；DEK 与两组 96-bit nonce
// 必须独立随机生成，AAD 必须绑定记录及用途，事务成功提交后方可退役旧 KEK。
package secret
