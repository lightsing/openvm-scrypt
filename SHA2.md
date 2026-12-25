# OpenVM 2.1 已有 SHA2 guest，为什么还要接压缩电路

**这里的共享指同一份 SHA-256 压缩电路接收两路请求。** 一路来自原有 SHA2 guest，另一路来自完整 scrypt 指令内的两次 PBKDF2。两边都要证明真实计算。普通 guest 的 API 保持不变。

[请求流向与实测时间](results/joint/report.html) · [同程序计时](results/paired/summary.csv) · [构建记录](results/paired/build.json) · [双入口设计](JOINT.md) · [原型目录](README.md)

**给 rdoge 的建议**是把固定参数的 `SCRYPT_1024_1_1_256` 作为主要入口，内部复用已注册的 SHA-256 压缩电路。其他普通哈希继续调用已有的 SHA2 guest。若短期只做单块验证，优先减少自定义电路和接入改动，也可以先暴露 ROMix，在 guest 中用现有 SHA2 接口实现 PBKDF2。每个头只需一条 ROMIX 和 17 条 SHA-256 指令，避免了 4,096 次单独的 Salsa 调用。

[rdoge 的 VM 配置](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/src/backend.rs#L63)本来就注册 SHA2。[guest 依赖](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/guest/Cargo.toml)启用了 doge-utreexo-core 的 OpenVM 功能，后者会调用 `openvm_sha2::Sha256`。同时，[rdoge 的 scrypt 实现](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/guest/src/crypto.rs#L38)仍委托给 [SoftwareCrypto](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/software.rs#L104)，两次 PBKDF2 用 RustCrypto 的 `sha2::Sha256`。启用扩展不会自动把任意同名 Rust 函数转成 OpenVM 指令。

普通 guest 调用的路径是 [`openvm_sha2::Sha256`](https://github.com/openvm-org/openvm/blob/v2.1.0/guest-libs/sha2/src/zkvm_impl.rs#L89-L102) → [SHA2 guest](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/guest/src/lib.rs#L34) → SHA256 指令 → [Sha2MainAir](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/sha2_chips/main_chip/air.rs#L142-L190) → 压缩电路。`Sha2MainAir` 负责约束指令执行和 guest 访存。完整 scrypt 自己已经持有消息和状态，控制器直接向[压缩电路](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/sha2_chips/block_hasher_chip/air.rs#L49-L138)发送请求。内部见证生成用主机代码计算中间值，约束检查各次压缩与消息、状态、ROMix 结果的对应关系。

OpenVM 2.1 在同一个 [SHA2 扩展](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/extension/mod.rs#L164-L181)中分别注册指令电路 `Sha2MainAir<Sha256Config>` 和压缩电路 `Sha2BlockHasherVmAir<Sha256Config>`。前一版完整指令复用了上游压缩实现，但为 scrypt 注册了另一个实例和通信总线。[`unified` 方案](extension/src/romix/full/unified.rs)把两边的原始请求记录合并，普通 SHA 指令继续走 SDK，内部调用不需要返回 guest。控制器和 SHA2 guest 的请求编号分开，防止某次压缩的状态与另一条请求的消息混在一起。具体编号和适用范围见[双入口设计](JOINT.md)。

具体接入时，[实验 VM 的配置](src/main.rs#L85-L93)将原有 SHA2 扩展移到 scrypt 旁边注册，保留相同的 guest 指令。[控制器接到已有总线](extension/src/romix/full/mod.rs#L165-L177)，[CPU 证明器](extension/src/romix/full/unified.rs#L45-L90)把两路记录合在一起后交给上游 SHA-256 生成器。只需在原型的 VM 组合和记录生成处做这些改动，上游 SHA-256 的约束、guest 库和 SHA-512 均可保留。新 VM 的应用验证密钥需要重新生成并固定。

## 同一份压缩代码可以注册一次或两次

以下统计只覆盖进入 OpenVM SHA2 扩展的压缩。仍由软件在 RV32 上计算的哈希会计入整段程序的指令和时间。[rdoge 的普通 SHA 方法](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/guest/src/crypto.rs#L14-L24)也有委托给软件的路径。以高度 1,025 为例，区块中的其他工作有 117 条 SHA-256 压缩指令。每次压缩占 17 行。这个实现为一次 scrypt 安排了 17 次压缩，这两个 17 含义不同。

| 方案 | guest 的 SHA-256 指令 | scrypt 内部压缩 | SHA-256 压缩 AIR 有效行 | 补齐后的行数 |
|---|---:|---:|---:|---:|
| [ROMix 指令，guest 组合 PBKDF2，`romix`](results/romix-block.jsonl) | 134 | 0 | 2,278 | 4,096 |
| [完整指令，独立压缩实例，`fused`](results/joint/fused-block.jsonl) | 117 | 17 | 1,989 加 289 | 2,560 |
| [完整指令，共用压缩实例，`unified`](results/joint/unified-block.jsonl) | 117 | 17 | 2,278 | 4,096 |

完整指令节省了从 guest 调用这 17 次压缩所需的指令与访存。把 `fused` 换成 `unified` 则减少了一个注册的 SHA-256 压缩实例，两者的 guest 指令和压缩次数相同。[补齐](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/sha2_chips/block_hasher_chip/trace.rs#L31-L43)取决于每个分段中每个 AIR 的有效行数。例如高度 1,025–1,026 的两块任务，单独补齐要 5,120 行，共用只要 4,096 行。连续 8 块从 16,384 行降到 12,288 行，64 块却从 59,392 行升到 65,536 行。详见 [12 组区块的实测行数](results/joint/sha.csv)。这些行数只覆盖 SHA-256 压缩电路，不能单独决定端到端时间。

如果优先让 PBKDF2 留在 guest 中，也可以用[已有的 ROMix 对照](guest/src/pow.rs#L67)。这样一次 PoW 的核心调用是 1 条 ROMix 和 17 条 SHA-256，仍然避开了 4,096 次独立 Salsa 调用。完整指令还能把消息构造、HMAC 和外层 SHA 调度移入控制器。早期版本中两种方式在高度 1,025 分别执行 [266,477](results/romix-block.jsonl) 和 [257,116](results/full-block.jsonl) 条 guest 指令，相差 9,361 条。该对照使用不同的程序和电路。下文通过同程序实验隔离了放置 PBKDF2 的影响。

## 为什么一次 PoW 需要 17 次 SHA-256 压缩

密码和盐都是同一个 80 字节头。HMAC 先对超长密钥做 SHA-256，两次 PBKDF2 复用这把密钥对应的内外状态。每个输出块只做一次 HMAC。[固定调度](extension/src/romix/full/schedule.rs#L35-L71)和 [guest 版本](guest/src/pow.rs#L8-L44)使用相同的复用方式。

| 计算 | 压缩次数 |
|---|---:|
| 对 80 字节头求哈希，得到 HMAC 密钥 | 2 |
| 各处理一个 ipad 和 opad 块 | 2 |
| 第一轮 PBKDF2 的四个输出共用盐的前 64 字节 | 1 |
| 四个输出各处理带编号的尾部和外层摘要 | 4 × 2 |
| ROMix 完成后，处理 128 字节盐、编号及填充、外层摘要 | 2 + 1 + 1 |
| **合计** | **17** |

## 隔离 PBKDF2 放置位置的影响

第一轮的 ROMix 指令在每个状态转换行上都保留访存列，共 3,672 列。双入口中的状态转换只有 3,207 列。直接比较两组时间会同时测到列宽、程序、验证密钥和 SHA 调用方式的差异。

[同程序对照](guest/examples/paired.rs)使用一台额外的实验 VM，同时提供完整 `SCRYPT`、`ROMIX_1024_R1`、`SALSA8_XOR` 和上游 SHA2 指令。对于同一个区块样本，程序、验证密钥、原始请求、公开输出都相同，只有输入末尾的一字节私有选择值不同。区块程序只接受 0 或 1。两个分支都执行完整的 rdoge 验证。

| 私有选择 | PoW 计算由谁发起 | 每个头经过 guest 的相关指令 | 每个头的压缩次数 |
|---|---|---:|---:|
| 0 · `internal` | 指令内的控制器调用 ROMix 和 SHA-256 | 1 条 SCRYPT | 17 |
| 1 · `guestsha` | guest 用 `openvm_sha2::Sha256` 完成两次 PBKDF2 | 1 条 ROMIX 和 17 条 SHA-256 | 17 |

[独立 ROMix 的访存电路](extension/src/romix/full/paired.rs)只读写 128 字节的初始和最终状态。它与 scrypt 控制器使用同一份 [ROMix 步骤电路](extension/src/romix/full/steps.rs)，两条路径对每个头都执行 2,048 行，每行验证两个 Salsa20/8。直接请求从编号 2²⁴ 开始，控制器请求从 0 开始，状态链和 V 表都使用该编号。编号上下界与共享 SHA-256 的方案相同，使用各自的通信总线。

独立探针还接受选择值 2。它依次执行 guest 组合、独立 Salsa 和完整指令，再核对两个摘要。区块程序没有这个探针分支。这个选择字节仅用于控制变量，rdoge 可以在编译时选定一个入口。

### 证明时间

以下是同机 CPU 4 线程的测量，使用同一套程序及验证密钥。每格为证明秒数，括号内是 VM 分段数。普通单块和连续区间从主网高度 1,025 开始。三次测量取中位数，切换执行顺序。时间包含应用证明和程序内部的递归聚合，不含初始化、证明验证或后续的证明树合并。早期区间为条件证明。

| 输入 | 完整 SCRYPT | ROMix 与 SHA2 guest | 每条路径的次数 |
|---|---:|---:|---:|
| 普通单块 | 45.05（1） | 44.89（1） | 3 |
| 连续 8 块 | 79.88（2） | 80.54（2） | 3 |
| 连续 64 块 | 312.77（10） | 331.11（11） | 3 |
| AuxPoW 高度 1,034,384 | 346.61（11） | 348.44（11） | 1 |

- **短任务**的两组总时间范围重叠。单块分别为 45.01–45.24 秒与 44.88–45.21 秒，8 块分别为 79.62–80.84 秒与 79.86–80.65 秒。仅凭这三次样本无法判定稳定优势。
- **64 块**的范围分别为 312.32–315.23 秒和 330.26–332.11 秒。中位数相差 18.34 秒，完整指令少用 5.54%。应用证明的中位数从 232.24 秒降至 215.30 秒。两组 SHA-256 有效行都是 41,939 行，分段后完整指令反而补至 65,536 行，guest 组合补至 51,200 行。整段程序的计算与分段决定了这次收益。
- **真实 AuxPoW 单块**需要检查 6,235 个回溯头，只有一个父头调用 scrypt。其他逻辑已经有 19,267 条 SHA-256 指令。两种路径都验证 19,284 次压缩，分段相同。此处仅各测一次。
- **证明与回执**由[未改动的 rdoge CLI 验证](results/paired/cli-verification.json)。两种选择共用同一个区块程序验证密钥。各自包装已验证的前缀，再与该区块证明合并，两份回执都与原版 rdoge 的结果逐字节一致。错误端点、错误密钥指纹、原版程序的密钥均被拒绝。独立探针使用自己的程序密钥。
- [同程序验证记录](results/paired/summary.json)覆盖 23 份应用证明和两棵递归证明树。[扩展单测](results/paired/tests.txt)通过 29 项，包含 119 次修改见证后的拒绝检查。另有 41 组输入与 OpenSSL 的独立核对。测试覆盖了指令注册和数据流，仍需独立审计才能用于生产。

### 每个头减少了哪些指令

[39 组区块计量](results/paired/cost.csv)都得到相同的每头差额。以高度 1,025 为例，guest 组合需要 266,538 条指令，完整指令需要 257,268 条。两个分支的 SHA-256 压缩电路都是 2,278 个有效行，补齐后 4,096 行。控制器代替了外层 HMAC、填充、消息组装、状态复制和端序处理等 guest 工作。[逐项计数](results/paired/instructions.csv)来自 SDK 记录的各类指令行数，以下取 guest 组合减去完整指令。

| 指令 | 条数差 / 头 | SDK 计量的单元差 / 头 |
|---|---:|---:|
| 普通读写 | 4,003 | 164,123 |
| 基础算术与逻辑 | 2,954 | 106,344 |
| 其他 RV32 指令 | 2,296 | 77,513 |
| SHA-256 指令 | 17 | 4,828 |
| 一条 ROMIX 替换一条 SCRYPT | 0 | −356 |
| **合计** | **9,270** | **352,452** |

读写与基础算术逻辑占指令差额的 75%。17 次 SHA-256 压缩都在两条路径中执行，压缩电路本身的有效行差额为零。计量单元按活跃行数乘基础列宽计，不能直接换算成秒。

独立父头探针只差 9,008 条指令。它使用单独编译的程序，区块重放的每头数字应取上表。39 组区块中有 8 组减少了分段，其余持平。长度 16、22、23、29、30、64、128、256 的连续任务都有减少，64 块由 11 段变为 10 段，256 块由 42 段变为 39 段。这里的前缀都从高度 1,025 起算，采用 4 GiB 的分段预算。

计量器按执行器与指令电路的注册顺序对应高度。实验曾在新增 ROMix 入口时把它与独立 Salsa 的执行器对调，导致原始计量错误。这批数据已排除。[修正后的顺序](extension/src/romix/full/mod.rs#L134-L149)与电路注册相同。[对照脚本](scripts/paired.py)逐一检查被调用的电路、每个分段的压缩行数、独立指令和控制器行数，并核对 SHA-512 工作量与原始重放一致。

## 复现同程序对照

在 [METHOD.md](METHOD.md) 的同一环境中，准备好参考回执和锁定依赖。实验脚本按顺序执行，每次只运行一个计时进程。

```bash
export RAYON_NUM_THREADS=4
export OUT=local/rerun/paired
export SAVE_PROOFS="$OUT/proofs"
scripts/build-guests.sh paired
nice -n 19 cargo build --release --locked -j2 -p scrypt-lab
nice -n 19 cargo test --release --locked -j2 -p openvm-scrypt -- --test-threads=1 --show-output
nice -n 19 cargo test --release --locked -j2 -p scrypt-lab -- --test-threads=1
scripts/paired.sh meter
scripts/paired.sh kernels
scripts/paired.sh blocks
scripts/paired.sh large
scripts/paired.sh anchor
scripts/paired.sh verify
python3 -B scripts/joint-chart.py local/rerun/joint --paired "$OUT"
```

最后一行把两轮结果放入同一张交互图，需要先按 [JOINT.md](JOINT.md) 准备布局对照。复现时也可将已保存的 `results/joint` 复制到单独目录供脚本读取。回执和参考验证密钥可以分别通过 `BASE_RECEIPT` 与 `RDOGE_REFERENCE_VK` 指定。

实验按现有标准算法验证公开的 PoW 输入。只在 CPU 上测量，尚未经过独立电路审计。当前没有改动 rdoge 或 dogeos-core。
