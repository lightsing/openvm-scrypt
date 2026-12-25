# 实验设计和复现

此处记录第一轮 11 种配置。完整 scrypt 与外部 Salsa 共用物理电路的后续实验见 [JOINT.md](JOINT.md)。

## 约束与接口

实验固定在 [OpenVM 2.1.0](https://github.com/openvm-org/openvm/tree/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73) 和 rdoge 的 `c11a8e205eb8338fe51933ab3b23f678ff7ef763`。后者已在 guest 里使用 k256。这里使用同一个共识库、相同的堆分配器、secp256k1 设置和递归验证配置，单个 VM 分段的 trace 内存预算为 4 GiB。基线区块 ELF 和本地 rdoge 已有构建逐字节一致，生成的验证密钥指纹也相同。实验只在当前工作区写文件。

[rdoge 的 Crypto trait](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/interfaces/src/crypto.rs) 给出固定的 80 字节到 32 字节接口和调用方提供的工作区。普通 PoW 传入 [本区块头](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/header.rs)，AuxPoW 传入 [父链区块头](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/auxpow.rs)。[历史回溯](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/doge-utreexo/src/segment.rs) 通过双 SHA-256 验证相邻区块的连接。每个新验证的区块算一次 scrypt，历史头个数不作为 scrypt 次数。

[原始 guest](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/guest/src/crypto.rs) 把 PoW 交给 [SoftwareCrypto](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/software.rs)。[实验 provider](guest/src/provider.rs) 只替换这一项。其余哈希、签名、难度目标、区块验证、状态过渡和递归逻辑不变。两个程序产生的 `Claim` 应逐字节一致。由于 rdoge 的 `seal` 同时绑定程序，换 ELF 或 VM 以后，封印和密钥一般会变化。

[rdoge 的区间拆分](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/integrations/openvm/src/replay.rs#L45-L47) 默认使用 `--segment-blocks 1`。这个参数限制每个区间任务最多包含多少个新区块，任务不能跨过生产者的见证批次边界。下文的“VM 分段”是 OpenVM 在单个任务内依据 trace 预算进行的另一层切分。早期连续批次从一个真实见证中提取，以单个区间提交，模拟放宽前一项上限。改用 `--jobs` 只会改变并行度。

## 十一种配置

| 参数 | guest 实现 | 新增专用操作 | 每次 scrypt 的专用调用 | 单行宽度 |
|---|---|---|---:|---:|
| `base` | 原始软件实现 | 无 | 0 | — |
| `sha` | 简化两次 PBKDF2，使用现有 SHA-256 接口 | 无 | 0 | — |
| `perm4` | 四轮 Salsa 置换，另用现有 Int256 做 XOR | `P4(a) + b` | 8,192 | 1,067 |
| `alu4` | 四轮版本的同一份 ELF，只注册 BaseAlu256 | `P4(a) + b` | 8,192 | 1,067 |
| `salsa` | Salsa20/8，ROMix 的外层 XOR 用 RV32IM | `Salsa20/8(a ⊕ b)` | 4,096 | 1,771 |
| `wide` | 与 `salsa` 共用同一组 Salsa 约束，另启用 Int256 | `Salsa20/8(a ⊕ b)` | 4,096 | 1,771 |
| `alu8` | `wide` 的同一份 ELF，只注册 BaseAlu256 | `Salsa20/8(a ⊕ b)` | 4,096 | 1,771 |
| `blockmix` | 每次调用合并 r=1 的两次 Salsa 和相应 XOR | `BlockMix₁(a ⊕ b)` | 2,048 | 3,643 |
| `romix` | 只把固定的 ROMix 和 V 表放入电路，仍由 guest 做两次 PBKDF2 | `ROMix₁₀₂₄,₁(X)` | 1 | 3,672 |
| `full` | 完整 Dogecoin scrypt，80 字节输入，32 字节输出 | `scrypt_1024_1_1_256` | 1 | 3,206（状态转换） |
| `split` | 与 `full` 完全相同的 ELF，每行验证一个带 XOR 的 Salsa20/8 | 同一条 scrypt 指令 | 1 | 1,799（半步） |

除 `full` 和 `split` 外，宽度包括读写内存的适配器。`romix` 和 `full` 的一条指令都对应 2,048 行状态转换，`split` 的一条指令对应 4,096 行半步，其他新指令各占一行。两种完整 scrypt 都另外使用宽度 952 的一行控制器和宽度 456 的 289 行 SHA-256 压缩电路。汇总表中 `calls` 是新指令次数，`kernel_rows` 是新电路的有效行数，另有配套指令和系统表。每次 scrypt 另有 4,096 次 256 位 XOR 用于 `wide` 和 `alu8`，12,288 次用于 `perm4` 和 `alu4`。OpenVM 已有 [Int256 指令](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/bigint/guest/src/lib.rs)，rdoge 这套 VM 默认没有开启它。启用后要重新测分段、聚合和内存。

[单独的 BaseAlu256 配置](extension/src/alu.rs) 复用 OpenVM 的执行器、AIR、见证填充和转译逻辑，保留整族 256 位加、减、异或、或、与指令。它省去了乘法、移位、比较和分支所需的其他芯片。与启用整套 Int256 的版本相比，输入 ELF 完全一致，VM 标识随配置变化。完整 Int256 会通过 [SDK 的配置优化](https://github.com/openvm-org/openvm/blob/v2.1.0/crates/sdk-config/src/lib.rs#L239-L249) 增大与 RV32M 共享的范围检查表。本次从 524,288 行升至 2,097,152 行。同一份 `wide` guest 在区块 8,193 启用完整 Int256 后需要 12 个分段，单用 BaseAlu256 则为 11 个。除原版和两个完整 scrypt 组外，各版本共用 [相同的 PBKDF2 实现](guest/src/pow.rs)。每个头额外使用 17 次现有 SHA-256 压缩指令。两种完整 scrypt 都在内部请求同样的 17 次压缩，使用另一份标准 SHA-256 电路和独立总线。各组与原版的差值在单头和所有区块任务里均已核对。`sha` 同时改变了 HMAC 状态复用、固定参数路径和 SHA 实现，不能把这组的全部收益都归到 SHA 指令上。

### 计算边界

按 [RFC 7914 第 3–5 节](https://www.rfc-editor.org/rfc/rfc7914.html#section-3)，这里的 N 为 1024，r 和 p 都是 1，两次 PBKDF2-HMAC-SHA256 的迭代次数都是 1。每个 128 字节状态分为 16 个小端 u32 组成的两半。对输入 `B₀ || B₁`，先算 `Y₀ = Salsa20/8(B₁ ⊕ B₀)`，再算 `Y₁ = Salsa20/8(Y₀ ⊕ B₁)`。两次各 1,024 步的循环合计 2,048 次 BlockMix。

- 除 `romix`、`full` 和 `split` 三个专用组以外，guest 第一遍先写 `V[0]`，依次直接写入后续表项。最后一步单独保留 `X₁₀₂₄`，不会覆盖 `V[1023]`。
- 这些组的第二遍由 guest 从当前状态的第 17 个字取 `j = x[16] & 1023`，再计算 `BlockMix₁(X ⊕ V[j])`。128 KiB 的 V 表使用 OpenVM 常规受约束内存。整个查询和写回均在 VM 中执行。
- `P4` 是两个列轮加行轮组合。中间调用以全零为加数，最后一次逐字加回原始状态。2、3、5 次调用分别得到 Salsa20/8、/12、/20 核心。这里只有 /8 用于 Dogecoin。/12 和 /20 通过 RustCrypto 对照测试，没有测独立应用的整机性能。
- 固定的 Salsa20/8 指令把第二个输入置零就可以用作普通的 Salsa20/8 核心。它也能用于其他 N、r、p 的 scrypt 组织方式。除主测试外，另有一个跨参数的固定互操作样本。
- [ChaCha 的 quarter round](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.1) 使用 16、12、8、7 的旋转和列、对角线调度。Salsa 使用 7、9、13、18，先对和做旋转，再异或进目标字。可共享加法、字节 XOR、范围检查与内存适配器的实现。本实验的指令都不能直接执行 ChaCha。[rdoge 存储层的 MuHash](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/storage/src/muhash.rs) 确实有 ChaCha20 用例，stateless guest 没有引入该存储层。

### 检查跨参数复用

在 [另一份 guest](guest/examples/reuse.rs) 中固定 N=16、r=2、p=2，输入为从 0 到 79 的公开字节序列。该程序运行在相同的 `alu8` VM 上，仍用带输入 XOR 的八轮指令、BaseAlu256 和普通 SHA-256。每次 BlockMix 先处理 4 个 64 字节块，再把偶数输出放在前面。每个独立分支处理 2×16 次 BlockMix，共用到 256 次八轮和 256 次外层 XOR。测试使用单独的已知输出，校验摘要、指令数和 VM 承诺，再比对 rdoge 区块程序身份与已有计量记录。它只能检验这组参数的组合，不是面向任意参数的通用 KDF 库。

### 固定 ROMix 的查表与状态约束

[专用 ROMix](extension/src/romix/mod.rs) 只加速 N=1,024、r=1 的部分，仍可用于多个独立的 p 分支。它不接收 80 字节头，不计算前后的 HMAC。调用方照常提供 scratch，用这个版本时表的内容留在证明器内。输入和输出都是 128 字节，支持原地覆盖。

1. [执行器](extension/src/romix/execution.rs) 在执行计量时给每条新指令计 2,048 行，预执行时为每次状态转换记录一行。只有第 0 行访问 VM 堆。每行都复用上面的 BlockMix 约束。
2. [状态约束](extension/src/romix/circuit.rs) 用指令的执行时间戳区分同一分段内的不同实例。传递的消息为时间戳、步号、128 字节状态。两个阶段各有 1,024 个位置，阶段位是布尔值，位置限制为 10 位。每一步都输出下一步的输入。第 0 步只能来自 VM，最后的第 2,048 个状态必须与写回值相同。状态绑定通过 OpenVM 的排列检查总线完成。
3. 另一个独立的查询总线约束 V。只有第一遍的混合前状态能提供对应的表项，此时另一个操作数必须全零。第二遍的查询键带实例时间戳、从状态第 64、65 字节提取的低 10 位索引，以及取回的 128 字节。剩余 6 位与低 2 位分开做范围检查。查询次数由 [见证生成器](extension/src/romix/trace.rs) 统计，计数受总线约束。
4. OpenVM 2.1 的默认配置限制了单条交互消息的长度。这里把已检查范围的两字节组成一个 16 位数。输出缓冲区另做字节范围检查，防止不同的字节表示混为同一个数。没有把完整 u32 塞进 BabyBear 的单个域元素。

### 端到端 scrypt 指令

[完整指令](extension/src/romix/full/mod.rs) 固定输入和参数。guest 将头复制为字对齐的 80 字节，调用一次指令，按原样读出 32 个摘要字节。三个 AIR 分别验证以下工作。

1. [控制器](extension/src/romix/full/controller.rs) 接入标准堆适配器，约束每条指令的读写与独立的实例号。同段中活动行从第 0 行开始顺序编号，约束了活动行连续性。HMAC 的两个掩码使用字节 XOR 查表。使用小端字表示 SHA 状态，按大端字节串传递 HMAC 摘要。
2. [固定 SHA-256 压缩顺序](extension/src/romix/full/schedule.rs) 对长密钥做 2 次压缩，内外填充各 1 次，复用首次 salt 的第一块 1 次。首个 PBKDF2 的 4 个输出块各再做 2 次。第二个 PBKDF2 再做 4 次，总计 17 次。长度、索引、填充与中间状态均由约束固定。每次压缩向 [上游 SHA-256 压缩电路](https://github.com/openvm-org/openvm/blob/v2.1.0/extensions/sha2/circuit/src/sha2_chips/block_hasher_chip/air.rs) 发送前后状态和两段消息。实例号和压缩序号决定请求编号。独立总线隔离了 guest 的普通 SHA 指令。
3. [ROMix 状态电路](extension/src/romix/full/steps.rs) 每个状态转换只包含 BlockMix 及其必要的索引和查表约束。第 0 步的输入和最后一步的输出由控制器给出。与单条 ROMix 相比，它不在每个转换行都保留访存适配器和完整输出的列。这个布局差异和两次 PBKDF2 的变化都影响了计量和性能，不能将两组差距全归因于合并 SHA 操作。

[专用指令测试](extension/src/romix/full/tests.rs) 验证了 OpenSSL 生成的 3 个独立向量、双实例证明、原地写回、源和目的地分离及编码隔离。13 次修改见证包括头部、HMAC 状态、ROMix 的入口和出口、最终摘要、实例号、查表和步号。所有修改都在证明器的查询一致性检查中被拒绝。另用 41 组输入核对每套 guest 的最终输出。

### 复用相同 Salsa20/8 内核的完整指令

[双行方案](extension/src/romix/full/split.rs) 和宽行方案使用同一个 guest 二进制、操作码、主机执行器、输入输出和 SHA 调度。控制器、V 表和链路边界不变。双行版改用 `SalsaAir<16,16,128>` 和相同的见证填充器，这两者也用于 `alu8` 的独立指令。这里共享的是约束实现，`split` 的 guest 不会同时加载独立的 Salsa 指令。

第一行验证 `B = X ⊕ V[j]`，写表阶段将右操作数固定为零。该行调用八轮内核计算 Y₀，把 (Y₀, B₁) 送到链路的中间位置。第二行从这个位置取值，计算 Y₁，输出 (Y₀, Y₁)。边界步号使用 0 到 2,048，中间位置使用 2,049 到 4,096。上下半步都带有实例编号。表的读写只发生在第一行。普通行和半步的选择标记、位置、输入和结果均受到约束。

宽度由 3,206 降到 1,799，行数翻倍。每个头的 ROMix 有效 trace 单元由 6,565,888 增至 7,368,704，增加 12.2%。两组新增控制器与 SHA 压缩行相同。第二版用更多行换取更窄的单行约束，因此要分别查看分段、应用证明和第一层聚合。双行版对诚实的双实例做原地和独立写回测试，还进行 19 次见证修改。新增覆盖中间状态的两半、行类型、步号和最终输出。

### 证明边界

- [intrinsic](intrinsic/src/lib.rs) 接收对齐的定长数组，编码使用实验性 custom-2。Salsa 和 BlockMix 的操作数是一个写指针和两个读指针，允许目的地与任一输入重合。ROMix 和完整 scrypt 只取一个读指针，第二个源寄存器字段必须是 x0。
- [配置](extension/src/lib.rs) 负责精确转译、执行器注册和 CPU 芯片构建。基准每次只启用被测内核。[执行器](extension/src/exec.rs) 处理计量和预执行。[见证生成](extension/src/mix.rs) 填充中间值。
- [AIR](extension/src/air.rs) 将一个 u32 分成四字节，分别以两个 16 位半字检查模加进位。旋转跨越半字边界的低位和高位做范围检查，逐字节 XOR 使用 OpenVM 查询总线，输出做范围检查和前馈加法约束。指令、PC 和内存访问接上标准 RV32 向量堆适配器。
- [芯片测试](extension/src/tests.rs) 包含 RFC 7914 第 8 和第 9 节向量、每个内核 1,027 组 RustCrypto 差分、四轮组合、编码隔离和真实 STARK 证明。这三个芯片各对诚实生成的见证做 9 种改动，覆盖输入、轮状态、旋转、输出、有效标记与 PC。这 27 次修改都触发了证明器的查询一致性错误（NonZeroRootSum），没有进入最终验证器。测试会拒绝其他无关错误，通过测试不能替代约束审计。
- [ROMix 测试](extension/src/romix/tests.rs) 覆盖独立实现的 22 个输入、一条证明中的两个实例、原地和异地写回。10 项改动覆盖首行标志、最终结果、查询次数、第一遍零输入、步号、索引、查询值、阶段位、末行输出与跨实例时间戳。所有修改在证明器查询一致性检查时被拒绝。
- [应用检查](src/input.rs) 包括 5 条 rdoge 内置的 Core 测试向量、一个实际 AuxPoW 父头、3 组边界输入和 32 个确定性样本。[OpenSSL 独立对照](scripts/oracle.py) 对全部 41 组输入和输出计算固定顺序的 SHA-256，Rust 测试逐组拼接后检查同一指纹。每个区块任务都先原生重放并计算预期声明，执行计量和成本计量均须匹配声明的封印。计时的证明还经过编码、解码、密钥验证和公开值比对。
- [递归测试](src/tree.rs) 从 rdoge 自带的 guest-v1 证明和固定密钥校验 BIP34 前缀。新 guest 包装该前缀，再递归验证包装后的证明和区块 1,034,384 的条件证明，最后通过 rdoge 原有的 [verify 命令](scripts/verify.sh) 检查固定起点和终点。验证所用的实验密钥从本地 VM 和 ELF 生成。生产使用仍需独立构建并固定密钥。若两种完整 scrypt 都生成了锚定证明，[CLI 复核脚本](scripts/check-trees.py) 还会交叉使用同一个 ELF 对应的两套密钥。两份密钥的指纹均正确，两个方向都被验证器以 `AppVkCachedCommitMismatch` 拒绝。

## 复现

在本目录运行，旁边需要上述版本的私有 rdoge 检出及其依赖。主机 Rust 1.97.1，guest 使用 nightly-2026-09-14 和 rust-src。本次使用 Apple M3 Pro、36 GiB 统一内存、CPU 后端、每个正式计时进程使用 4 个 Rayon 线程，计时进程逐个执行。计量、测试及编译有时在后台用 1 个线程并行执行。CPU 计时受频率、同机任务和内存影响。有些长任务期间另有单线程编译或计量。不要根据单次小幅差异给方案排出稳定名次。

```bash
export CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export SAVE_PROOFS=local/rerun/proofs
# 依赖已经缓存时可以另设 CARGO_NET_OFFLINE=true
nice -n 19 cargo test --locked --release -p openvm-scrypt -j4 -- --test-threads=1
nice -n 19 python3 scripts/oracle.py
nice -n 19 cargo test --locked --release -p scrypt-lab -j4 -- --test-threads=1
nice -n 19 cargo build --locked --release -p scrypt-lab -j4
scripts/build-guests.sh
SAMPLES=bundled scripts/meter.sh
scripts/reuse.sh
scripts/time.sh probe 1 base sha salsa blockmix wide perm4 alu8 alu4 romix full split
scripts/time.sh 37-38 1 base salsa blockmix wide perm4 alu8 alu4 romix full split
nice -n 19 python3 scripts/summarize.py local/rerun
nice -n 19 python3 scripts/chart.py local/rerun
```

只用仓库内置样本时可计量单头、37–38、168、8,193。其余样本依赖本地准备的数据。脚本不接触节点，也不会把私有输入上传。

| 环境变量 | 缺省位置 | 输入 |
|---|---|---|
| `RDOGE_WORK` | `../rdoge/target/stateless-proof/guest-cost-0a7a885` | `early.work`、`two/00000001.work` 和 `aux/00000001.work` |
| `RDOGE_BATCHES` | `../rdoge/target/utreexo-data/batches` | 以每批 256 块准备的第 3、4 号见证，从第 769、1,025 块开始 |
| `RDOGE_VERIFY` | `../rdoge/integrations/openvm/target/release/rdoge-openvm` | 上游 rdoge 验证器 |
| `SAVE_PROOFS` | `local/proofs` | 由本实验本地生成的证明和密钥 |

`1025-1032` 等连续样本取第 4 号见证的前缀，先用前一批的 256 个头做原生重放，再取本次实际使用的历史后缀独立核对。连续 3 至 32、64、128 块均需要 11 个头。完整 256 块跨过高度 1,200 的难度调整，按 [工作量规则](https://github.com/DogeOS69/rdoge/blob/c11a8e205eb8338fe51933ab3b23f678ff7ef763/crates/consensus/src/work/retarget.rs) 需要从高度 959 开始的 66 个头。早期区间都属于有条件的 BIP30 实验样本。主网 1,034,384 使用检查点 1,034,383 和全部 6,235 个必要的连续历史头，最终验证无需跳过早期 BIP30 检查。只有经过 Bootstrap 和 Join 的完整证明才表示锚定重放。普通的区块计时都只涵盖对应的区间任务。

```bash
scripts/meter.sh
scripts/sweep.sh
nice -n 19 python3 -B scripts/sweep.py local/rerun
scripts/time.sh 1025 1 base alu8 full split
scripts/time.sh 1025-1032 1 base salsa wide blockmix perm4 alu8 alu4 romix full split
SAVE_PROOFS=local/rerun/r2 scripts/time.sh 1025-1032 2 split full blockmix alu8
SAVE_PROOFS=local/rerun/r3 scripts/time.sh 1025-1032 3 alu8 full split blockmix
scripts/time.sh 1025-1037 1 alu8 romix full split
scripts/time.sh 1025-1088 1 alu8 full split
scripts/time.sh 1034384 1 salsa blockmix base alu8 full split
scripts/time.sh join 1 base salsa alu8 full split
nice -n 19 python3 scripts/summarize.py local/rerun
nice -n 19 python3 scripts/chart.py local/rerun
nice -n 19 python3 scripts/check-trees.py local/rerun
```

两个命令块依次运行。每轮计时换一个新的编号。默认重跑写入 `local/rerun`。若要保留各次证明文件，给每轮设置独立的 `SAVE_PROOFS`。同一次区块证明、Join 和验证须指向相同目录。运行 [汇总脚本](scripts/summarize.py) 前应完成十一档计量，脚本会核对相同输入的声明、摘要、指令数、分段、实际扩展行数、ELF 和程序身份。

[批大小脚本](scripts/sweep.sh) 对 7 种实现逐一计量从 1,025 开始的 33 个连续区间，曲线数据只说明真实分段数。只有被选中并另行证明的区间有时间读数。重叠的批次由 [检查脚本](scripts/sweep.py) 交叉验证。使用 `scripts/check-trees.py` 时，提供 `--upstream <已验证的上游回执>` 还能检查每一份 CLI 输出与既有基线是否逐字节相同。

## 读数口径

- `insns` 为 guest 指令条数。`cells` 为 [OpenVM MeteredCostCtx](https://github.com/openvm-org/openvm/blob/v2.1.0/crates/vm/src/arch/execution_mode/metered_cost.rs) 的高度增量乘宽度之和。它不能直接换算为证明时间或内存。分段还会受填充、内存访问与其他表的影响。
- `prove_s` 计时从使用已初始化的 SDK 创建 prover 到返回聚合后的 VM STARK 为止，包含应用证明和聚合，单独记录 `setup_s` 和 `verify_s`。启动、ELF 读取、原生重放、计量、写文件和单独的证明验证不计入 `prove_s`。计时分解由 [tracing 监听器](src/timing.rs) 采集，`segments` 已包含在 `app` 中。阶段读数之外还有初始化 prover 等小额开销。
- 递归记录中的 `wrap` 和 `join` 分别包括构造延迟验证输入和证明。跨任务相加只能说明已初始化条件下的工作量，不含重新从创世块生产前缀的时间。
- `leaf_s` 为第一层聚合耗时。macOS 的 `/usr/bin/time -l` 同时提供最大驻留集和峰值内存占用，原值分别保存在 `memory.json`，单位为字节。汇总表的 `max_rss_gib` 为同组最大驻留集的最大值。
- 早期计时文件的 `vm` 字段与后续 `program_sha256` 含义一样，都对 `(exe, vm)` 所在的程序标识整体做哈希。应用本身绑定完整程序标识。
- 这里没有 GPU 后端、SNARK 封装、主网密钥发布或全链吞吐测试。三种 Salsa 内核共用带编译期参数的实现，专用 ROMix 复用 BlockMix 内核。未测可在运行时切换 Salsa 和 ChaCha 的电路。



[本机交付物复核](scripts/check-files.py) 使用 `results`、`local/proofs`、`local/trials` 和 `target/elf` 的实际路径。用 `python3 -B scripts/check-files.py` 可核对本次构建的输入、ELF、每次计时保存的内层证明和密钥、递归封装及 CLI 回执的校验和。它只检查文件是否对应实验记录，密码学验证由每次计时的 Rust 驱动和上游 CLI 完成。重跑实验可使用上文独立的 `local/rerun` 路径。

最早几个记录用 `vm` 指代程序身份的 SHA-256，后续改名为 `program_sha256`。两者都覆盖程序和 VM 的承诺。汇总时统一读取并校验这两种字段。`prove_s` 是 SDK 的完整证明阶段，`app_s` 和 `aggregation_s` 来自其内部计时，未覆盖的协调开销也计入总耗时。`leaf_s` 属于聚合的第一层，不可再次相加。重复样本按列分别取中位数。
