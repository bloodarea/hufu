# 模型仓库真机验收

同一台已接入且已批准的设备执行。公开直连不需要在虎符中添加凭据；私有测试则必须在控制台为 Hugging Face / ModelScope 各配置测试账号令牌，并为设备仅添加一个精确 `owner/repo` 的「下载模型文件」策略。「平台管理 → 检查平台网络」不验证令牌。

## 公开直连

```bash
./hufu model download --public-direct --driver huggingface \
  --repo google-bert/bert-base-uncased --file config.json --out hf-public-config.json
./hufu model download --public-direct --driver modelscope \
  --repo google-bert/bert-base-chinese --file config.json --out ms-public-config.json
```

## 私有代理、内容一致性和拒绝检查

每家选一个测试仓库中固定版本的小文件，先从可信的源取得实际文件字节数与 SHA‑256。然后换一个较大的测试文件重复这条命令。文件已存在不会覆盖。

```bash
./hufu model download --provider '填平台编号' --driver huggingface \
  --repo owner/private-model --revision '填固定提交或标签' --file test.bin \
  --size 1048576 --sha256 '填真实的64位十六进制摘要' --out private-test.bin
```

ModelScope 的测试命令把 `--driver` 换成 `modelscope`。命令需继承第一次配对使用的客户端数据目录和身份；无人值守 Ubuntu 用 `HUFU_SERVER` 或前置全局参数，以及同一加密身份文件。

通过条件：许可文件能下载、长度和哈希匹配、没有目录外临时文件；换成其他未授权仓库或错误哈希应失败且不留下输出。**不要把这一项标成私有直连通过**：公开直连与私有代理是两条独立路径。没有证据表明两家都能提供范围与期限可强制收窄的私有单文件短票，所以本版没有把持久令牌或有签名的网址发给设备。
