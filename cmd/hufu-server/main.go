// Package main is the entrypoint for hufu-server.
//
// ## 文件头注意事项
// - 必须：启动时检查所有必需配置项（数据库路径、监听地址、TLS 证书），缺失时 fatal 退出并给出明确提示。
// - 必须：启动时加载未完成的动态凭据回收任务，继续执行清理。
// - 绝对不要：在启动日志中打印任何凭据值、数据库密码或 TLS 私钥路径内容。
package main
