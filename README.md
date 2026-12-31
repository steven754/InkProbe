# 墨探 · InkProbe

飞牛 fnOS 原生探针应用：探页面、探接口、探 TCP 端口、探证书，定时巡检，异常第一时间提醒。手机与电脑同一完整界面。

## 功能

- **页面探针**：HTTP/HTTPS GET，查状态码与页面关键词
- **接口探针**：GET/POST/PUT/DELETE，自定义 Header/Body，状态码、内容包含/不包含、正则、JSONPath 断言
- **TCP/端口探针**：主机:端口连通性，判定连通/超时/拒绝与连接耗时阈值
- **证书探针**：HTTPS 证书剩余天数，低于阈值告警
- **判定规则**：期望状态码（单值或区间）、响应时间阈值、内容与 JSON 断言，任一不满足即异常
- **定时巡检**：每探针独立间隔（30 秒–24 小时），失败自动重试再告警，防抖动误报
- **异常提醒**：告警中心 + Webhook（企业微信/钉钉/飞书/通用 JSON）+ 邮件（SMTP）+ Telegram + Bark + Server酱 + PushPlus + ntfy + 阿里云短信 + 腾讯云短信，异常与恢复双通知；填了哪种发哪种，每种可发送测试，Token/密钥只存 NAS 本地并掩码显示
  - Telegram：BotFather 的 Bot Token + Chat ID（API 地址可改自建反代）
  - Bark：Device Key（服务器可改自建）；Server酱：SendKey；PushPlus：Token + 渠道；ntfy：Topic（服务器/令牌可选）
  - 阿里云短信：RAM 子用户 AccessKey + 已审核签名/模板 CODE + 手机号，模板参数 JSON 支持 `{title}`/`{text}` 占位
  - 腾讯云短信：CAM 子用户 SecretId/Key + SdkAppId + 已审核签名/模板 ID + 手机号，模板参数每行一个支持 `{title}`/`{text}`
- **历史统计**：响应时间趋势、24 小时/7 天可用率、巡检记录、最近告警
- **管理**：分组、启停、立即巡检、复制、导入导出 JSON

## 技术形态

- Go 标准库单二进制，双入口：统一网关（飞牛桌面打开，管理员免密）+ 独立端口（默认 38476 可配置，安装向导设密码，密码 PBKDF2 哈希保存，默认仅监听 IPv4（0.0.0.0），IPv6 向导显式 opt-in、默认关闭）
- 网关入口仅飞牛管理员可用；直连入口不信任网关身份头，必须密码登录；数据存应用数据目录，卸载保留/删除可选
- 双架构 FPK（x86/ARM），maintainer steven754，MIT

## 版本

- **0.1.2**：修复独立端口默认监听——IPv6 关闭时改用 tcp4 仅监听 IPv4（0.0.0.0），不再因 Go 通配地址双栈监听 [::]；IPv6 需向导显式开启（默认关闭，含风险提示）；升级后默认恢复 IPv4-only。

## 构建

```bash
packaging/fnos/build.sh   # 未签名双架构 FPK 到 dist/
```

签名构建：`FNPACK_KEY=/path/developer.key FNPACK_CRT=/path/developer.crt packaging/fnos/build.sh`
