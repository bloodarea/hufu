// Package credentials reserves credential lifecycle records and revocation workers.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；动态凭据必须有到期、
// 主动回收和异常清理路径；设备撤销须唤醒回收，撤销句柄必须加密保存。
package credentials
