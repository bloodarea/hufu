// Package model defines shared domain types used by both client and server.
//
// ## 文件头注意事项
// - 必须：敏感字段（如凭据值）的 JSON tag 设为 `json:"-"`，防止意外序列化。
// - 必须：枚举类型使用 iota + String() 方法，不使用魔法字符串。
package model
