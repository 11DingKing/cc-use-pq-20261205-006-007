# 联院密文交接站

实验室把已经形成的结果交给有权复核的协作单位。交接站保存密文和交接证据，记录何时接受提交、授权下载以及最终由谁确认。报告正文由发送方在本地封装、由收件方在本地开封。项目用不透明二进制文件表示报告。

## 运行

运行环境使用 Node.js 22.23.4 和 npm 10.9.9，无第三方包。测试与验收使用 OpenSSL 生成短期合成证书。服务与请求工具在回环地址运行，双方都校验证书，传输使用 TLS 1.3。服务端证书需包含 IP 地址 `127.0.0.1` 的主体备用名。CA、证书和私钥从参数指定的本地文件读取。将服务器数据库、收件日记和私钥保存在各自受限的目录中。

```sh
npm start -- serve --database relay.sqlite --port 8443 --cert server.pem --key server.key --ca ca.pem
npm test
npm run build
npm run acceptance
```

`serve` 可加 `--transport-ceiling <档位>`，取值为 `4 KiB`、`16 KiB`、`64 KiB` 或 `256 KiB`，默认 `256 KiB`，表示当前链路可承载的最大密文档。通道登记的密文保护档不得超过该上限。

验收启动实际服务和收件程序，在独立临时目录验证不可信证书失败、密文重复提交、接收站重启后的交接、未领取完的对象停止可用、同档不同原文长度对外只见同一档位与同一封装大小，以及既有收讫记录的复核。

## 登记与发件

先用 `fingerprint --cert <文件>` 计算证书 SHA-256 指纹。通过 `admin enrol --database <库> --input <JSON>` 登记 `operator`、`institution`、`role` 和 `fingerprint`。角色为 `sender` 或 `recipient`。同一经办人可登记多个证书。登记不改变证书本身的链验证，撤销指定登记后既有 TLS 连接也不能再使用该证书办理请求。撤销命令是 `admin disable`，输入含 `fingerprint`。

使用 `admin create` 建立跨机构通道。输入含 `route`、`sender`、`recipient`、`purpose`、`sealingKey`、`maxLifetimeMs`、`enabled`，可加 `sizeProtection`。用途为 `review` 或 `verification`。收件人将标准 base64 编码的 X25519 SPKI DER 公钥交给管理员，私钥由收件方保管。使用 `admin revise` 传入通道编号、`expectedRevision` 及更新后的用途、公钥、最长有效期、可用性和 `sizeProtection`。通道两端的身份始终由创建记录确定。修订要求当前版本匹配，生效后旧版本中尚无正式收讫的包不能再领取。

### 密文大小保护约定

`sizeProtection` 为 `{"buckets": n, "required": bool, "enabled": bool}`，`n` 取 `1` 到 `4`，对应 `4 KiB`、`16 KiB`、`64 KiB`、`256 KiB` 四档。登记后该通道版本接受带保护头（版本 2）的密文：原文装入能容纳“4 字节长度前缀 + 正文”的最小档，填充到该档整档，观察者只能看到档位与整档大小，看不到填充前长度。每个文件用哪一档由登记上限和正文大小决定，发送方不能为单个文件改选更宽的档。`enabled` 为假时不再接受新的保护提交。`required` 为真时该版本拒绝版本 1 的紧凑密文；为假时为过渡版本，仍接受旧格式在途报告，便于切换当天旧通道不失效。未登记 `sizeProtection` 的旧通道继续接受版本 1 密文。已登记且 `required` 为真的版本拒绝旧格式，旧格式不能绕过保护。

`seal` 从通道描述读取约定。`seal --route <描述文件> --input <报告> --out <密文文件> --expires <UTC毫秒>` 生成待发件，可传入 32 位小写十六进制 `--request`（默认随机）。`--range <档位>` 只是核对：声明的档位必须在登记范围内，且必须与该文件实际落入的档一致，不能放宽或改写；`--max-envelope <字节>` 在整套封装超过当前传输上限时失败；`--assess-only` 只报告判定不发件。`assess --route <描述文件> --input <报告>`（或配合 `--address` 查询服务端 `/v1/routes/:route/assess`）报告该文件属于哪个档、能否直接发送，或须等待合适的通道或传输。判定只返回档位名称，不回显具体字节数。

原文上限 256 KiB；带保护档时正文最多为档上限减 4 字节，最大档为 262140 字节。包头的 `protection` 字段是登记约定的完整声明（不按档位标签推断），`padded` 标明是否整档填充，两者都不含原文长度。密文封装使用临时 X25519 密钥、HKDF-SHA-256 与 AES-256-GCM，明文先放 4 字节长度前缀再连同零填充一并加密到整档。接收端先认证整档密文，再核对档位与长度合法后恢复原文。服务端在未知正文的条件下核对包结构、摘要、当前通道、提交身份，以及封皮声明的约定是否与登记项完全一致，并按登记约定拒绝更宽或未登记的档。

## HTTPS 请求

`call` 可发起协议请求，指定 `--address`、`--cert`、`--key`、`--ca`、`--path`，写入时另加 `--method POST --input <JSON>`。可通过 `--out` 保存成功响应。读取和写入都按证书查经办人权限，所有响应禁止缓存。写操作使用 UTF-8 `application/json`，请求体上限维持 360 KiB。API 的操作编号为正整数，错误响应带 `error` 和 `message`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /v1/routes` | 查询当前经办人可见通道，支持 `after` 和 `limit`。 |
| `GET /v1/routes/:route` | 取得当前通道用途、收件公钥、最长有效期、版本、密文保护约定与传输上限。 |
| `GET /v1/routes/:route/assess?length=...` | 按原文字节数预判该文件能否在当前约定下直接发送，返回 `decision`、`reason` 和档位。 |
| `GET /v1/routes/:route/backlog` | 按版本查询等待、领取中、历史授权下载和终态数量，并列出可见的档位。 |
| `POST /v1/deliveries` | 上传整个密文包。同身份同原件重试返回原交接编号，改包复用提交号失败。 |
| `GET /v1/deliveries` | 按编号倒序分页，`after` 为上一页的 `next`，`limit` 至多 100。条目只给出档位标签，不给字节数。 |
| `GET /v1/deliveries/:id` | 读取当前交接状态、摘要与档位标签。 |
| `GET /v1/deliveries/:id/history` | 按事件编号正序查询，继续查询时把 `next` 传给 `after`。 |
| `POST /v1/deliveries/:id/claim` | 指定 32 位小写十六进制 `claim`，开启至多 30 秒的领取票。 |
| `GET /v1/deliveries/:id/content?lease=...` | 使用前一步领取票下载密文和摘要。 |
| `POST /v1/deliveries/:id/receipt` | 提交 `lease`、`envelopeDigest` 和 `outcome`。已核对取得为 `accepted`，无法开封可明确记为 `unreadable`。 |
| `POST /v1/deliveries/:id/withdraw` | 发件方撤回尚未终结的交接，提交 `reason`，取值 `superseded-copy`、`wrong-context` 或 `sender-request`。 |

领取票绑定证书和交接编号。过期或撤销后，另一个合格证书可以重新领取，此前的授权记录保留。下载日志证明服务批准释放，并不证明远端已保存文件。收讫和撤回是互斥的提交状态。已经发出的文件可能位于收件设备，撤回操作限制后续服务端领取。已签收结果支持原证书、原票据、原摘要和同一结果重试。

## 收件、恢复与对账

可用 `collect --address <服务地址> --cert <证书> --key <TLS私钥> --ca <CA> --opening-key <解封私钥> --journal <本地日记库> --delivery <交接编号> --out <目标文件>` 一次完成领取、核验、保存与收讫。目标文件以仅当前系统用户可读写的权限创建。收件日记不会存入正文或密钥。出现请求中断，用同一证书、地址、库和输出位置再次执行。若文件已核验且已持久保存，工具按原领取票补办收讫。旧票失效而交接仍可用时，重新领取并确认原内容。如果本地已有无关文件，收件停止并保护已有文件。

收件端先认证整档密文，再按包头声明的档位确认长度合法，然后读取前缀恢复原文；格式不符的包报 `invalid_payload`。已经持久接收的原包仍按首次确认的格式重试和查证：同一提交号原样重发只会命中原交接，服务端记录保留首次版本的约定与档位标签，后续修订不改写已有记录。

也可以手工下载后使用 `open --input <下载响应文件> --key <解封私钥> --out <目标文件>`。核验及保存成功后再提交收讫。管理员可执行 `admin history` 查登记和交接操作，使用 `admin reconcile --database <库> --delivery <交接编号>` 核对存储摘要、历史通道、领取票、事件、终态，以及存储的约定与档位标签是否与持久密文一致。对账只读取当前库里的持久证据，发现不一致时报告异常且以非零状态退出。
