# OpenVM 2.1 的 SCRYPT 与 SALSA8_XOR 双入口

在这个原型中，rdoge 每验证一个 PoW 头只需要一条 `SCRYPT_1024_1_1_256`。其他 guest 可以直接调用 `SALSA8_XOR`，也可以把右操作数置零，得到标准的 Salsa20/8 核。两条指令可以在同一个程序中交错使用。

[为什么已有 SHA2 guest 还要接压缩电路](SHA2.md) · [交互图](results/joint/report.html) · [每个分段补齐后的行数](results/joint/sha.csv)

## 怎么选择复用方式

- **rdoge 的 PoW 占主导。** 建议以 `unified` 的结构作为接入目标。每个头只进入一次指令，内部每行完成两个相关的 Salsa20/8。独立 Salsa 也可以用这一行，普通哈希和指令内的请求共用 SHA-256 压缩电路。
- **需要尽早接入。** 如果暂时不改 SHA-256 的 CPU 记录生成器，`fused` 保持相同的 guest 指令，压缩电路分别注册。短任务的实测时间与 `unified` 接近。还有一个更小的接入范围是[直接复用原有 SHA2 guest](SHA2.md)，只新增 ROMix 指令。
- **同一 VM 还有大量独立 Salsa 调用。** 融合的宽行需要为每次独立请求再计算一个未使用的结果。只使用独立入口做 4,096 次 Salsa 的探针里，`dual` 的应用证明为 12.22 秒，`shared` 为 12.20 秒，`fused` 为 14.62 秒，`unified` 为 14.80 秒。若需要兼顾大量独立调用和批量 PoW，可以考虑分别注册 `dual`。它复用运算代码，对两个入口使用不同的物理电路。
- **固定部署前要看业务输入。** 在[33 种连续批次](results/joint/sweep.csv)中，`unified`、`fused` 和 `dual` 的分段数全部与单入口 `full` 一致。`shared` 只在其中 13 组持平。64、128、256 块时，前三者分别为 10、20、39 段，`shared` 为 13、27、56 段。128 与 256 块只做了计量。其他交易密度、历史回溯和分段预算可能改变结果。

## 真实区块的证明时间

Apple M3 Pro，4 个 Rayon 线程，4 GiB 分段预算。每格为**证明秒数 / VM 分段数**。父头列只验证一个头的 scrypt。普通区块从主网高度 1,025 开始，AuxPoW 是高度 1,034,384 的单块。普通 1 块和 8 块各测三次，列出中位数。其余各测一次。计时包含应用证明和任务内递归聚合，不含初始化、验证或后续把证明树与前缀连接的时间。早期区间只做条件证明。[原始汇总](results/joint/summary.csv)列出了分项时间、范围和内存。

| 方案 | 父头 | 1 块 | 8 块 | 64 块 | AuxPoW 单块 |
|---|---:|---:|---:|---:|---:|
| 融合并共用 SHA `unified` | 44.17 / 1 | 45.23 / 1 | 79.23 / 2 | 311.24 / 10 | 345.38 / 11 |
| 融合 BlockMix `fused` | 43.36 / 1 | 45.31 / 1 | 79.82 / 2 | 312.15 / 10 | 345.49 / 11 |
| 独立 Salsa 核 `shared` | 43.28 / 1 | 45.01 / 1 | 80.23 / 2 | 394.97 / 13 | 343.97 / 11 |
| 两份运算电路 `dual` | 43.63 / 1 | 45.22 / 1 | 79.50 / 2 | 312.23 / 10 | 345.90 / 11 |
| 仅完整指令 `full` | 43.46 / 1 | 45.22 / 1 | 78.99 / 2 | 312.41 / 10 | 346.86 / 11 |
| guest 组合 Salsa 与 XOR `alu8` | 39.71 / 1 | 39.98 / 1 | 76.77 / 2 | 459.26 / 16 | 325.27 / 11 |

- **单独合并 SHA-256 电路的影响很小。** `unified` 与 `fused` 在普通单块的范围为 45.12–45.49 秒与 44.87–45.58 秒，8 块为 78.62–79.95 秒与 79.37–80.13 秒。两组均有重叠。64 块的时间相差 0.91 秒，AuxPoW 相差 0.11 秒。共用压缩电路可以少注册一个实例，暂未测出稳定的速度优势。
- **批量的主要收益来自把循环移入预编译。** 在 64 块样本中，从 `alu8` 换为 `unified` 后，由 16 段降至 10 段，总耗时减少 32.23%。把 Salsa 单独拆成计算电路的 `shared` 需要 13 段。另一次[同程序对照](SHA2.md)只比较两段 PBKDF2 的放置位置，双方都有整次 ROMix 指令或等价的内部实现。那次 64 块测得的 5.54% 和这里的 32.23% 使用不同基线，不能相加。
- **单块的递归开销影响更大。** `alu8` 和 `unified` 在普通单块的应用证明中位数分别为 12.39 和 11.63 秒，首层聚合为 9.77 和 15.74 秒。AuxPoW 任务要验证 6,235 个回溯头，只新增一次父头 scrypt。两者的应用证明分别为 255.59 和 255.19 秒，首层聚合为 44.08 和 64.70 秒。只关注当前单块 CPU 耗时的部署，应保留 `alu8` 作为候选。

本轮核对了 70 次应用证明。四种双入口布局分别在四个探针程序上核对 41 组 OpenSSL 输入。[构建记录](results/joint/build.json)区分了探针和区块使用的证明器版本。用最终版本重跑的 6 种配置各 12 组区块计量，与原记录除初始化时间外完全一致。

在 [AuxPoW 的 CLI 验证](results/joint/cli-verification.json)中，四种双入口布局各自包装已验证的历史前缀，再与高度 1,034,384 的新区块证明合并。未修改的 rdoge 验证器分别使用对应应用密钥验证，四份回执都与原版逐字节一致。保持区块 ELF 不变，交换四套 VM 对应的应用密钥，12 组交叉验证全部被拒绝。部署时应独立构建并固定所选配置的应用验证密钥。

## OpenVM 的参照

[OpenVM 2.1 的 Keccak-256 guest](https://github.com/openvm-org/openvm/blob/v2.1.0/guest-libs/keccak256/src/zkvm_impl.rs#L36-L80) 用 [XORIN 和 KECCAKF 两条指令](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/keccak256/guest/src/lib.rs) 组合吸收与置换。一次 `KECCAKF` 在 [KeccakfOpAir](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/keccak256/circuit/src/keccakf_op/air.rs#L170-L193) 中完成执行和访存约束，通过私有总线连接 [KeccakfPermAir](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/keccak256/circuit/src/keccakf_perm/air.rs#L72-L110)。输入和输出分成两条消息，通过同一个时间戳配对。操作电路按[每次一行](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/keccak256/circuit/src/keccakf_op/mod.rs#L17)计量，置换电路按 [24 轮分别计量](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/keccak256/circuit/src/keccakf_op/execution.rs#L188-L207)。这里以常量和执行代码为准，后一个文件中“操作占两行”的注释已经过时。

本实验借鉴了操作电路与计算电路的分离。Dogecoin 的 PoW 固定输入长度、参数和输出长度，因此可以把整个算法放到一条指令背后。rdoge 对普通 PoW 验证本块头，[AuxPoW 传入父链头](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/auxpow.rs#L302)。目标值、区块链、交易和 AuxPoW 关系的检查仍由上层逻辑负责。

## 接口和内部消息

| 入口 | 读取 | 写入 | 实验编码 |
|---|---|---|---|
| `SCRYPT_1024_1_1_256` | 80 字节原始头，密码和盐均为该头 | 32 字节原始摘要 | `0x5b / funct3=0 / funct7=5` |
| `SALSA8_XOR` | 两个 64 字节操作数，按位异或后进入八轮核 | 64 字节，包含末尾的模加 | `0x5b / funct3=0 / funct7=2` |

[内联封装](intrinsic/src/lib.rs) 使用 RISC-V 自定义指令，`rd` 放目标指针，`rs1` 和 `rs2` 放输入指针，完整 scrypt 固定 `rs2=x0`。访存按 4 字节对齐。内部调度不会为 4,096 次 Salsa 再次执行 guest 指令。这里统计的是自定义指令和相应的 VM 执行、寄存器与堆访问，不涉及操作系统 `ecall` 切换或逐次 RPC。编码为实验分配，上游接入前需正式协调。

- 第一次 PBKDF2 输出 128 字节，ROMix 依次写入 1,024 个状态，随后按 Integerify 再读 1,024 次。每个 BlockMix 有两个 Salsa20/8 计算。第二次 PBKDF2 返回 32 字节。该实现复用 SHA-256 中间状态，共 17 次压缩，详见[固定调度](extension/src/romix/full/schedule.rs)和 [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914.html#section-6)。
- [控制器](extension/src/romix/full/controller.rs)连接 80 → 32 字节访存和 SHA-256 压缩电路。每次压缩的三个消息使用同一编号。控制器按实例编号关联 ROMix 的起点与终点。[状态转换](extension/src/romix/full/steps.rs)使用实例编号和步号绑定前后状态，V 表按实例和索引查找。每套配置都保留 SDK 原有的 SHA-256 和 SHA-512 指令。
- [独立 Salsa 访存电路](extension/src/romix/full/shared.rs)发送完整的 `(A, B, Y)`，其中 `Y = Salsa20/8(A ⊕ B)`。每两个经范围检查的字节打包成一个 16 位数，一条消息共 96 个域元素。两个输入和输出在同一条消息内，纯函数的请求可以重排，重复次数必须匹配。不同实例的状态和内存顺序仍分别由 ROMix 链和访存电路约束。
- `SALSA8_XOR` 的末尾包含加回初态的操作。直接两次调用无法得到 Salsa20/16。ChaCha 的轮函数、轮转常数和调度也不同。这里复用到其他参数的 scrypt，不声称兼容 ChaCha 或完整流密码接口。

## 物理电路布局

四种双入口布局和单入口对照 `full` 使用相同的 rdoge 区块 ELF。逐次调用 Salsa 与 XOR 的对照 `alu8` 使用另外编译的程序。同一布局内，区块、最小入口、混合程序和另一组参数的程序都有相同的 VM 承诺，各自的可执行程序承诺不同。换布局会改变 VM 承诺。注册与分段计量分别见[扩展](extension/src/romix/full/mod.rs)、[整次 scrypt](extension/src/romix/full/execution.rs)和[独立 Salsa](extension/src/exec.rs)。

| 布局 | 每个 scrypt 的 ROMix 与核心有效行 × 列 | 每次外部 Salsa 的有效行 × 列 | 用途 |
|---|---:|---:|---|
| `full` | 2,048 × 3,206 | 不提供 | 单入口对照 |
| `unified` | 2,048 × 3,207 | 1 × 427 加 1 × 3,207 | 融合复用，另与 guest 共用 SHA-256 压缩电路 |
| `fused` | 2,048 × 3,207 | 1 × 427 加 1 × 3,207 | 以 rdoge 为主，偶尔单独调 Salsa |
| `shared` | 2,048 × 518 加 4,096 × 1,537 | 1 × 427 加 1 × 1,537 | 两个来源都调独立 Salsa 计算电路 |
| `dual` | 2,048 × 3,206 | 1 × 1,771 | 各自注册运算电路，共用 Rust 实现 |

这些行数尚未按二次幂补齐。每次完整指令另有 1 × 952 的控制器和 289 × 456 的 SHA-256 压缩电路。表中不含 SDK 的全局内存、查表、其他验证工作、递归聚合等开销。

**融合复用。** 令 `B = X ⊕ V = B0 || B1`，计算 `Y0 = Salsa20/8(B0 ⊕ B1)` 和 `Y1 = Salsa20/8(Y0 ⊕ B1)`。内部两次操作都在一行完成。为外部请求增加一个布尔选择列，提供 `X = A || B`、`V = 0` 的见证，取已约束的第一个输出。约束直接把总线上的两个操作数绑定到该行实际的两个混合后半块。外部行不可参与 ROMix 链、登记 V 表或读 V 表。每个内部 BlockMix 仅增加一个主列，每个外部请求会多算第二次 Salsa。每个头的核心有效单元比 `full` 增加 2,048，约 0.031%。

**独立计算电路。** 每个 ROMix 行在总线上发两条消息，外部指令发一条。整个 VM 只有一份 `Salsa8PermAir`，不带 guest 访存。每个头的核心有效单元比 `full` 多 790,528，约 12.04%。这主要来自跨电路重新表示操作数和输出。外部调用次数多时，每次只证明一次 Salsa。

**分别注册。** `dual` 直接组合之前的 `full` 和 `salsa`，不让两个来源进入同一份计算 AIR。未执行的外部指令没有活跃 trace 行，注册它仍会改变 VM 验证密钥和递归验证的工作量。这是检验“共用一份物理电路”实际价值的对照。

**共用 SHA-256。** [`unified`](extension/src/romix/full/unified.rs) 使用 `fused` 的 BlockMix，在同一 VM 内仅注册一个 SHA-256 压缩 AIR。普通 SHA-256 指令和 scrypt 产生两批记录。先去掉记录缓冲区的补齐部分，再合并并调用 OpenVM 的标准 trace 生成器。这样跨压缩块的计数、进位和补齐都由同一生成器负责。SHA-512 保留标准实现。

[SDK 的普通请求编号](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/sha2_chips/main_chip/air.rs#L109-L126)从 0 开始逐行增加。当前 [OpenVM 2.1 应用参数](https://github.com/openvm-org/stark-backend/blob/v2.1.0/crates/stark-sdk/src/config/mod.rs#L44)将堆叠高度上限设为 2²⁴。因此普通请求编号小于 2²⁴，每次内部压缩则用 `2²⁴ + 17 × 头编号 + 压缩序号`。头编号也小于 2²⁴，序号为 0 到 16，最大编号小于 BabyBear 模数。压缩电路不需要修改。改动域或高度限制时需要重新确认这个范围。其他三种双入口布局和 `full` 使用独立的 SHA-256 压缩实例及私有总线，提供性能对照。

## 计量、复用与验证

- 上一轮的 [`alu8` 探针](results/alu8-probe.jsonl)为一次 PoW 在 guest 发出 4,096 条 Salsa、4,096 条 256 位 XOR、17 条 SHA 指令，合计 8,209 条。完整入口减少到 1 条。避免重复 guest 访存和指令分发后，核心约束仍覆盖全部 4,096 次 Salsa 和 17 次 SHA-256 压缩。
- [最小入口](guest/examples/bare.rs)连同输入与公开摘要共 867 条 guest 指令。[保留原接口的探针](guest/src/main.rs)为 46,209 条。两者使用相同区块头和相同完整指令，后者还经过 provider 和软件版 128 KiB 工作区的分配。[rdoge](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/doge-utreexo/src/segment.rs#L177)在区块循环之外分配一次，故不能把差额套用到每个区块。新指令可让后续版本按需准备工作区，当前实块测量保留原行为。
- [混合程序](guest/examples/mixed.rs)先用 [RFC 7914 第 9 节](https://www.rfc-editor.org/rfc/rfc7914.html#section-9) 的第一对输入算 Salsa，执行一次由外部输入的头，再用第一次的输出做原地 Salsa。两份 RFC 预期值均在 guest 内检查，公开值仍为头摘要。`shared` 的 4,098 行会补至 8,192 行，`fused` 与 `unified` 的 2,050 行会补至 4,096 行。`dual` 则分别有 2,048 行和 2 行。补齐针对每个分段中的每个 AIR，不能简单按总调用次数线性外推时间。
- [另一组参数](guest/examples/reuse.rs)用 `N=16, r=2, p=2` 及公开的 0 到 79 字节序列。它通过外部指令完成 256 次 Salsa，单独验证了分支、偶奇重排和另一种参数组合。此模式的外层 XOR 使用 RV32，不引入另一套 Int256 指令。结果由 OpenSSL 独立核对。
- [双入口测试](results/joint/tests.txt)共 27 项，包含 112 次修改见证的检查，新增 43 次。[加入可选 ROMix 后的全套测试](results/paired/tests.txt)共 29 项与 119 次修改见证的检查。还验证相同请求的重复次数、请求重排、原地覆盖和独立实例。错误见证的拒绝可能发生在证明器一致性检查阶段。这些测试不能替代独立审计。

## 如何复现

环境和既有 rdoge 输入见 [METHOD.md](METHOD.md)。先完成原实验的 guest 构建并准备参考回执。下面的命令在本目录运行。计时阶段按顺序执行，CPU 证明会占用较长时间。原始结果位于 [results/joint](results/joint)，默认复现输出为单独的本地目录。

```bash
export OUT=local/rerun/joint
export SAVE_PROOFS="$OUT/proofs"
export RAYON_NUM_THREADS=4
scripts/build-guests.sh full salsa bare mixed reuse-salsa
nice -n 19 cargo build --release --locked -j2 -p scrypt-lab
nice -n 19 cargo test --release --locked -j2 -p openvm-scrypt -- --test-threads=1 --show-output
nice -n 19 cargo test --release --locked -j2 -p scrypt-lab -- --test-threads=1
scripts/joint.sh meter
scripts/joint.sh sweep
python3 -B scripts/joint.py "$OUT" --meter-only --sweep
scripts/joint.sh kernels
scripts/joint.sh blocks
scripts/joint.sh large
scripts/joint.sh controls
scripts/joint.sh anchor
python3 -B scripts/joint.py "$OUT" --complete
python3 -B scripts/joint-verify.py "$OUT"
python3 -B scripts/joint-files.py "$OUT"
python3 -B scripts/joint-chart.py "$OUT"
```

`BASE_RECEIPT` 可指向原版 CLI 已验证的回执，`RDOGE_REFERENCE_VK` 可指向独立构建的原版验证密钥。计量和验证程序会检查同一布局的 VM 承诺、不同行为的请求计数、相同输入的摘要和完整区块声明。各程序对声明的 seal 会不同，最终比较的是原版 CLI 输出的回执。新应用密钥应由信任方通过独立构建固定。

本实验只支持 OpenVM 2.1 CPU 路径，未改动 rdoge 和 dogeos-core。CUDA 需要另外实现和测量。
