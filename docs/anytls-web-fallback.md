# AnyTLS Web 回落说明

v2node 的 AnyTLS 入站在 **TCP + TLS** 模式下支持 Web 回落：当非 AnyTLS 客户端访问节点端口时，不再直接认证失败断开，而是表现为一个 nginx 风格的 HTTPS 站点/错误页。

## 适用范围

启用条件：

- 节点协议：`anytls`
- 传输网络：`tcp`
- 安全层：`tls`

以下情况不会启用 Web 回落，保持原有 AnyTLS 行为：

- `reality`
- `ws` / `grpc` / `httpupgrade` / `xhttp`
- 非 TLS 的 AnyTLS 入站

合法 AnyTLS 客户端连接不受影响，仍按原有 AnyTLS 流程认证和转发。

## 配置方式

配置位于 `/etc/v2node/config.json` 的 `Nodes` 条目下。

### 默认配置

新生成的节点配置默认自带：

```json
"AnyTLSFallback": {
  "Enabled": true,
  "Mode": "static",
  "StaticDir": "/var/www/anytls-fallback",
  "Index": "index.html"
}
```

如果旧节点没有写 `AnyTLSFallback` 配置块，AnyTLS TCP+TLS 节点运行时会按上面的默认配置启用回落。
非 AnyTLS 节点会忽略该配置块，不会因此报错。

安装脚本会自动创建 `/var/www/anytls-fallback/index.html`，内容为 nginx 默认欢迎页的模仿页面。
即使该文件缺失，访问根路径 `/` 或 `/index.html` 时也会返回内置的默认页面。

### 静态文件模式

```json
"AnyTLSFallback": {
  "Enabled": true,
  "Mode": "static",
  "StaticDir": "/var/www/anytls-fallback",
  "Index": "index.html"
}
```

- `StaticDir`：静态文件根目录。为空时使用内置默认页；未配置目录但根路径 index 文件不存在时也会回退到内置默认页。
- `Index`：目录/根路径默认文件名，默认 `index.html`，不能包含 `/`、`\`、`..`。
- 仅支持 `GET` / `HEAD`，其他方法返回 nginx `405 Not Allowed`。
- 支持常见 nginx 风格错误页：400、403、404、405、414、431、500。
- 禁止路径穿越；`..`、NUL、逃逸出 `StaticDir` 的路径返回 403。
- 不使用目录列表；目录不存在对应 index 时返回 404。

### 本地端口代理模式

```json
"AnyTLSFallback": {
  "Enabled": true,
  "Mode": "proxy",
  "LocalAddr": "127.0.0.1:8080"
}
```

- v2node 完成 TLS 解密后，将合法 HTTP 请求反向代理到 `LocalAddr`。
- 本地端口收到的是明文 HTTP/1.1 请求，不重新建立 TLS。
- HTTP/1.1 请求按原始字节转发，支持 WebSocket Upgrade 等基于 HTTP/1.1 的升级行为。
- HTTP/2 请求由回落层解析后转换为本地 HTTP/1.1 请求转发，并保留请求/响应状态与主要头部。
- 本地端口不可达返回 nginx `502 Bad Gateway`；连接超时返回 `504 Gateway Time-out`。
- `LocalAddr` 必填，格式为 `host:port`，端口不能等于当前节点监听端口（避免自环）。

### 关闭回落

```json
"AnyTLSFallback": {
  "Enabled": false
}
```

关闭后，AnyTLS 端口对所有连接保持旧行为，不进行预 TLS 嗅探，也不处理非 AnyTLS 连接。

### 配置校验

`Mode=static` 与 `Mode=proxy` 的目标字段互斥：

- `Mode=static`：只允许 `StaticDir`、`Index`；填写非空 `LocalAddr` 会报错。
- `Mode=proxy`：只允许 `LocalAddr`；填写非空 `StaticDir` 或 `Index` 会报错。
- `Mode` 可省略，默认 `static`；只填写 `LocalAddr` 而未设置 `Mode=proxy` 会报错。
- `Enabled=false` 时忽略其余字段。

## 连接行为

### 非 AnyTLS 的 HTTPS 访问

TLS 握手完成后，v2node 判断连接不是 AnyTLS 认证头（支持 HTTP/1.1 与 HTTP/2）：

- 合法 HTTP/1.1 请求 → 按 `Mode` 进入静态文件或本地端口代理；
- 合法 HTTP/2 请求（`PRI * HTTP/2.0` 前言，包括 TLS ALPN 协商为 `h2`）→ 按 `Mode` 进入静态文件或本地端口代理；
- 其他未知应用数据 → 返回 nginx `400 Bad Request` 页面并关闭。

启用回落时，AnyTLS TLS 入站的 ALPN 配置为 `h2`、`http/1.1`；静态回落在两种协议下均返回 nginx 风格页面，代理模式兼容 HTTP/1.1 与 HTTP/2 访问。AnyTLS 客户端即使协商 h2/http1.1 也不影响 AnyTLS 协议本身。

### 明文 HTTP 访问 TLS 端口

在 TLS 握手前检测到明文 HTTP 请求时，直接返回：

```http
HTTP/1.1 400 Bad Request
Server: nginx
Content-Type: text/html
Connection: close
```

页面标题和正文包含：

```text
400 The plain HTTP request was sent to HTTPS port
```

### 未知访问

- 明文非 TLS、非 HTTP 数据（例如 SSH、随机字节）：直接关闭连接，不返回任何内容；
- TLS 握手失败：直接关闭连接，不返回 HTTP 内容；
- TLS 握手成功但应用数据既不是 AnyTLS 也不是 HTTP：返回 nginx `400 Bad Request` 页面。

## 响应格式

所有 fallback 生成的 nginx 风格响应包含：

- `Server: nginx`
- `Date`
- `Content-Type`
- `Content-Length`
- `Connection: close`

错误页模板模仿 nginx 默认页：

```html
<html>
<head><title>{status} {title}</title></head>
<body>
<center><h1>{status} {heading}</h1></center>
<hr><center>nginx</center>
</body>
</html>
```

内置默认页面模仿 nginx 默认欢迎页，标题为 `Welcome to nginx!`。

## 验证示例

假设节点端口为 `443`：

```bash
# HTTPS 默认页 / 静态文件
curl -vk https://NODE:443/
curl -vk https://NODE:443/some-file.txt

# 明文 HTTP 打到 TLS 端口
curl -v http://NODE:443/

# 未知明文访问应被关闭
printf 'SSH-2.0-test\r\n' | nc NODE 443

# 合法 AnyTLS 客户端连接与流量
```

## 实现位置

- `xray-core/proxy/anytls/fallback.go`：TLS 后分类、HTTP 解析、静态文件/代理、错误页、预 TLS 嗅探；
- `xray-core/proxy/anytls/fallback_index.html`：内置默认静态页；
- `xray-core/proxy/anytls/inbound.go`：AnyTLS 入站接入回落；
- `xray-core/transport/internet/rawconn.go`、`xray-core/transport/internet/tcp/hub.go`、`xray-core/app/proxyman/inbound/worker.go`：预 TLS 嗅探钩子；
- `xray-core/infra/conf/anytls.go`、`xray-core/proxy/anytls/config.proto`：回落下发配置；
- `conf/conf.go`、`api/v2board/node.go`、`node/node.go`、`core/inbound.go`：v2node 本地配置、默认值、校验与 ALPN 设置；
- `script/install.sh`、`script/v2node.sh`：默认配置与默认静态页生成。
