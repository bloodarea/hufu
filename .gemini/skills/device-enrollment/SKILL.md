---
name: device-enrollment
description: 设备接入与身份管理——新设备如何注册、审批、暂停和撤销。
---

# 设备接入与身份管理

## 遇到什么事

需要实现或修改设备注册、审批、身份验证、状态变更（暂停 / 恢复 / 撤销）相关功能时。

## 该怎么做

### 注册流程
1. 客户端生成本地设备密钥对（非对称），私钥存储在系统安全存储中。
2. 客户端向服务端发起注册请求，携带设备名称、主机名、操作系统、公钥指纹。
3. 服务端创建 pending 状态的设备记录，等待管理员审批。
4. 管理员在 Web 控制台核对信息后 approve / reject。
5. approve 后，服务端签发设备证书或绑定公钥，设备进入 active 状态。

### 状态机
```
pending → active → suspended → active   (恢复)
                 → revoked              (终态)
pending → rejected                      (终态)
```

### 撤销处理
- 设备状态变为 revoked 后：
  - 立即拒绝新的 API 请求。
  - 通知代理层断开该设备的所有活跃连接。
  - 触发该设备关联的所有动态凭据回收。

### 安全存储
- Windows: Windows Credential Manager / DPAPI
- macOS: Keychain
- Linux (桌面): Secret Service (libsecret)
- Linux (无桌面/容器): 受限文件权限 (0600) + 明确提示用户
