// Package crypto provides cryptographic primitives used by both client and server.
//
// ## 文件头注意事项
// - 必须：使用标准库 crypto 包或经过审计的第三方库，不自行实现加密算法。
// - 必须：密钥生成使用 crypto/rand，不使用 math/rand。
// - 绝对不要：在错误消息或日志中输出密钥材料、明文或中间加密状态。
package crypto
