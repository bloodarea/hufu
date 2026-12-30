// Package identity provides Ed25519 device identities, self-signed client certificates,
// SPKI fingerprints, OS keyring storage and explicitly confirmed encrypted-file storage.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；首次信任必须带外核对，
// 私钥不得明文落盘，系统钥匙串不可用时必须显式提示，禁止静默退化。
package identity
