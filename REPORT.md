# Why rdoge needs scrypt acceleration

**Prioritize a scrypt precompile for batched replay.** Each new Dogecoin block requires 4,096 Salsa20/8 operations that OpenVM’s SHA-256 accelerator does not cover.

- **64 consecutive mainnet blocks** took 61m 48s to prove with stock rdoge and 5m 15s with the precompile, an **11.8× speedup**.
- **One AuxPoW block** took **10.9% less time**. That job checked 6,235 historical headers but ran scrypt only once.

Both versions proved the same claims on OpenVM 2.1 (M3 Pro, four CPU threads, one run per configuration). Validate the gains on production hardware before rollout.
