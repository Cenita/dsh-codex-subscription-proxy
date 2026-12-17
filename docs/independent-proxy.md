# 独立代理

## 中文

独立代理用于让 Codex 订阅插件的指定出站请求经过你配置的代理。在 DSH 的 **设置 → Codex → 手机与更多 → 网络代理** 中配置，**默认关闭**。

- 仅支持 HTTP(S) CONNECT 代理，不支持在代理地址中携带用户名、密码等凭据。地址示例：`http://127.0.0.1:10809`。
- 开启后，可按类别选择走独立代理的请求：
  - 模型 SSE 请求；
  - 额度与余额请求；
  - OAuth 后台请求，不包括外部浏览器；
  - 模型 WebSocket 请求；
  - 图片请求。
- 未选择的类别保持原有网络行为；DeepSeek 等其他厂商的请求不受此设置影响，保持原有行为。
- 外部浏览器自身的网络请求不由此设置控制。
- 已选择的类别无法通过代理连接时会报错，**不会主动回退为直连**。
- 代理连接测试通过只说明测试时能够建立代理连接，不代表账号鉴权通过，也不保证后续请求成功。

<a id="english"></a>

## English

The independent proxy routes selected outbound requests from the Codex subscription plugin through a proxy you configure. Set it up in DSH under **Settings → Codex → Phone & more → Network proxy**. It is **off by default**.

- Only HTTP(S) CONNECT proxies are supported. Credentials in the proxy address, such as a username or password, are not supported. Example address: `http://127.0.0.1:10809`.
- When enabled, select the request categories that use the independent proxy:
  - model SSE requests;
  - quota and balance requests;
  - OAuth background requests, not the external browser;
  - model WebSocket requests;
  - image requests.
- Unselected categories keep their existing behavior. Requests for other providers, such as DeepSeek, are not affected by this setting and keep their existing behavior.
- The external browser's own network traffic is not controlled by this setting.
- A selected category that cannot connect through the proxy reports an error and does **not** actively fall back to a direct connection.
- A passing proxy connection test only shows that a proxy connection could be established at test time. It does not mean the account has passed authentication and does not guarantee that later requests will succeed.
