# openvm-scrypt

An experimental CPU precompile for proving Dogecoin proof of work in [rdoge](https://github.com/DogeOS69/rdoge/tree/c11a8e205eb8338fe51933ab3b23f678ff7ef763) on OpenVM 2.1.

[Why accelerate scrypt?](REPORT.md) · [Benchmark data](results/stock/comparison.csv) · [Detailed notes in Chinese](README.zh-CN.md)

The `unified` configuration verifies a complete `scrypt(1024, 1, 1)` call with one guest instruction. It reads an 80-byte header and returns a 32-byte digest. ROMix checks all 4,096 Salsa20/8 evaluations. Both PBKDF2 stages share the SHA-256 compression circuit with ordinary guest hashes. A second instruction exposes `SALSA8_XOR` for other workloads.

The prototype has no GPU backend or independent circuit audit. The instruction encodings are experimental. Changing the VM requires a new application verification key.

## Read the measurements

[Raw timings and sample counts](results/stock/samples.json) and [the comparison CSV](results/stock/comparison.csv) are included. For the main comparison, select `arm=unified` and `phase=total`. Download [the interactive report](results/stock/report.html) and open it locally to inspect the phases. It needs no network connection.

The baseline uses the original rdoge guest and its existing SHA2 and k256 extensions. Proving time includes recursive aggregation within a job and excludes setup and verification. Early mainnet intervals start at a supplied checkpoint. The [AuxPoW verification records](results/joint/cli-verification.json) also cover joining the new block to a verified prefix.

## Run a small comparison

Use a fresh checkout of this repository with the pinned private rdoge checkout alongside it at `../rdoge`. The build requires access to rdoge and its dependencies. From the root of this repository, if the sibling directory does not exist yet, run

```sh
git clone --no-checkout https://github.com/DogeOS69/rdoge.git ../rdoge
git -C ../rdoge checkout --detach c11a8e205eb8338fe51933ab3b23f678ff7ef763
```

The [host toolchain](rust-toolchain.toml) is pinned to Rust 1.97.1. The guest build uses a separate nightly. The following commands test the extension, build both guests and prove the same parent header with each implementation.

```sh
rustup toolchain install nightly-2026-09-14 --profile minimal --component rust-src
export RAYON_NUM_THREADS=4 CARGO_BUILD_JOBS=4
cargo test --locked --release -p openvm-scrypt -p scrypt-lab -- --test-threads=1
cargo build --locked --release -p scrypt-lab
scripts/build-guests.sh base full
scripts/time.sh probe 1 base unified
```

The two timing records go to `local/rerun/timing/`. Compare their `prove_s` fields and check that the `pvs` digests agree. Use a new run number for each repeat.

## Implementation and full experiments

- [Guest instructions](intrinsic/src/lib.rs) and [rdoge provider](guest/src/provider.rs)
- [scrypt controller](extension/src/romix/full/controller.rs), [ROMix](extension/src/romix/full/steps.rs) and [shared SHA-256](extension/src/romix/full/unified.rs)
- [Host prover](src/main.rs) and [input selection](src/input.rs)
- [Setup and workloads](METHOD.md), [circuit layouts](JOINT.md) and [paired SHA2 comparison](SHA2.md)

Historical batches require local rdoge witnesses and work files described in [the reproduction notes](METHOD.md#复现). Raw proofs, keys, witnesses, logs and build outputs stay local. Scripts that check these artifacts require the corresponding local runs.
