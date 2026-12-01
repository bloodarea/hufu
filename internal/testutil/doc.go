// Package testutil reserves offline, isolated test fixtures for Hufu packages.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；临时 Ed25519 CA/设备证书、
// KEK/DEK 和伪造 GitHub App RSA 密钥必须在测试时动态生成，不得硬编码真实凭据。
// Git Smart HTTP 与 npm Registry 桩只能走本地环回，测试不得依赖外网。
// 本文件只建立包边界；夹具实现归后续 M0-04 独占。
package testutil
