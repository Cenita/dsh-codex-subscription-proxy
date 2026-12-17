# 独立代理

## 中文

独立代理用于让 Codex 订阅插件的指定出站请求经过你配置的代理。在 DSH 的 **设置 → Codex → 手机与更多 → 网络代理** 中配置，**默认关闭**。

- 支持 HTTP(S) CONNECT 以及 `socks5://`、`socks5h://` 代理。使用 `socks5://` 或 `socks5h://` 时，目标域名均由代理解析，不在本地解析。代理地址中不能携带用户名、密码等凭据，也不能包含路径、查询或片段。地址示例：`http://127.0.0.1:10809`、`socks5://127.0.0.1:1080`、`socks5h://127.0.0.1:1080`。
- 开启后，可按类别选择走独立代理的请求：
  - 模型 SSE 请求；
  - 额度与余额请求；
  - OAuth 后台请求，不包括外部浏览器；
  - 模型 WebSocket 请求；
  - 图片请求。
- 未选择的类别保持原有网络行为；DeepSeek 等其他厂商的请求不受此设置影响，保持原有行为。
- **模型 SSE 请求**的优先级：独立代理已启用并勾选“模型 SSE 请求”时，模型 SSE 使用下方配置的代理，优先于环境变量 `DSH_CODEX_SSE_PROXY`。未启用独立代理，或未勾选“模型 SSE 请求”时，模型 SSE 仍保留原有行为：设置了 `DSH_CODEX_SSE_PROXY` 就继续使用该变量指定的代理。独立代理设置只影响插件自身的路由，不会修改进程环境变量。
- **模型 WebSocket 请求**的独立代理回退跟随 WebSocket 通道：已启用独立代理并勾选“模型 WebSocket 请求”时，WebSocket 会话及其回退到 SSE 的请求都使用 WebSocket 通道配置的代理，不切换到“模型 SSE 请求”的开关或 `DSH_CODEX_SSE_PROXY`；未勾选时，WebSocket 及其回退保持原有行为。
- 外部浏览器自身的网络请求不由此设置控制。
- 已选择的类别无法通过代理连接时会报错，**不会主动回退为直连**。
- 代理连接测试通过只说明测试时能够建立代理连接，不代表账号鉴权通过，也不保证后续请求成功。

<a id="english"></a>

## English

The independent proxy routes selected outbound requests from the Codex subscription plugin through a proxy you configure. Set it up in DSH under **Settings → Codex → Phone & more → Network proxy**. It is **off by default**.

- HTTP(S) CONNECT and `socks5://` or `socks5h://` proxies are supported. With either `socks5://` or `socks5h://`, the proxy resolves target domain names; they are not resolved locally. Credentials in the proxy address, such as a username or password, are not supported, and neither are paths, queries or fragments. Example addresses: `http://127.0.0.1:10809`, `socks5://127.0.0.1:1080`, `socks5h://127.0.0.1:1080`.
- When enabled, select the request categories that use the independent proxy:
  - model SSE requests;
  - quota and balance requests;
  - OAuth background requests, not the external browser;
  - model WebSocket requests;
  - image requests.
- Unselected categories keep their existing behavior. Requests for other providers, such as DeepSeek, are not affected by this setting and keep their existing behavior.
- **Model SSE requests** take precedence: when the independent proxy is enabled and **Model SSE requests** is checked, model SSE requests use the proxy configured below, overriding the `DSH_CODEX_SSE_PROXY` environment variable. If the independent proxy is disabled, or **Model SSE requests** is unchecked, model SSE requests keep their existing behavior: when `DSH_CODEX_SSE_PROXY` is set, they still use the proxy named by that variable. Independent proxy settings only affect the plugin's own routing and never modify process environment variables.
- Fallback for an independently proxied **Model WebSocket requests** channel follows the WebSocket switch: when the independent proxy is enabled and **Model WebSocket requests** is checked, the WebSocket session and any fallback from it to SSE use the proxy configured for the WebSocket channel, without switching to the **Model SSE requests** switch or `DSH_CODEX_SSE_PROXY`; when it is unchecked, WebSocket and its fallback keep their existing behavior.
- The external browser's own network traffic is not controlled by this setting.
- A selected category that cannot connect through the proxy reports an error and does **not** actively fall back to a direct connection.
- A passing proxy connection test only shows that a proxy connection could be established at test time. It does not mean the account has passed authentication and does not guarantee that later requests will succeed.
