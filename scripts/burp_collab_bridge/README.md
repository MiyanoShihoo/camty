# Burp Collaborator 桥接扩展（供 camty 的 `collaborator` 适配器使用）

`collaborator` 适配器通过本机 Burp Suite Professional 的 Collaborator 客户端生成载荷与轮询交互。
本目录包含把 Collaborator 暴露为本地 HTTP 接口的小扩展（Montoya API，单文件）。

## 编译与启动

1. 编译（需要 JDK 21+ 与 Burp jar）：
   ```bash
   javac -cp "/path/to/burpsuite_pro.jar" -d classes CollaboratorBridge.java
   ```
2. 启动 Burp 时通过 `--developer-extension-class-name=CollaboratorBridge` 加载，
   并把 `classes` 目录放进 classpath；也可把编译后的 class 打成 jar 从 Extender 添加。
   环境变量：
   - `CAMTY_COLLAB_PORT`：监听端口（默认 8777）
   - `CAMTY_COLLAB_LOG`：日志文件路径（默认 `collab_bridge.log`）
   - `CAMTY_COLLAB_BRIDGE`（适配器侧）：桥接地址，默认 `http://127.0.0.1:8777`

## 接口

- `GET /health` → `{"ok":true,"collaborator":true|false,"error":""}`
- `GET /new` → `{"payload":"<id>.oastify.com","id":"<id>","server":"oastify.com","secret_key":"..."}`
- `GET /interactions` → `{"interactions":[{id,type,client_ip,client_port,timestamp,custom_data,dns?,http?,smtp?}]}`
  其中 `http.request_body` / `http.response_body` 为原始请求/响应体（窃取 cookie/密码场景用）。
