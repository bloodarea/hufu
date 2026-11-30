// Package device manages device identity, enrollment, and local key storage.
//
// ## 文件头注意事项
// - 必须：设备密钥对生成后立即存入系统安全存储，不落盘为明文文件。
// - 必须：无安全存储时向用户明确提示风险，获得确认后才可使用受限文件权限(0600)方式。
// - 绝对不要：将设备私钥写入日志、环境变量或临时文件。
package device
