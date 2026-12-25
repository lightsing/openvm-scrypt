#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out="${ELF_DIR:-target/elf}"
mkdir -p "$out"
jobs="${CARGO_BUILD_JOBS:-4}"
case "$jobs" in
    1|2|3|4) ;;
    *) jobs=4 ;;
esac
cmp guest/openvm_init.rs ../rdoge/integrations/openvm/guest/openvm_init.rs
target=riscv32im-risc0-zkvm-elf
flags=(-Zlocation-detail=none -Cstrip=symbols -Clink-arg=--build-id=none
       -Cpasses=lower-atomic -Clink-arg=-Ttext=0x00200800
       -Clink-arg=--fatal-warnings -Cpanic=abort --cfg 'getrandom_backend="custom"')
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
if [ "$#" = 0 ]; then set -- base sha salsa wide perm4 blockmix romix full reuse; fi
for style in "$@"; do
    case "$style" in
        base) extra=() ;;
        paired) extra=(--features romix --example paired) ;;
        reuse|mixed|bare|reuse-salsa)
            example=$style; features=wide; dest=reuse-wide
            if [ "$style" = bare ]; then dest=probe-bare; features=full; fi
            if [ "$style" = mixed ]; then dest=probe-mixed; fi
            if [ "$style" = reuse-salsa ]; then example=reuse; features=salsa; dest=reuse-salsa; fi
            nice -n 19 cargo +nightly-2026-09-14 build --locked --release --target "$target" \
              -j "$jobs" -p pow-guest -Z build-std=alloc,core,proc_macro,panic_abort,std \
              -Z build-std-features=compiler-builtins-mem --features "$features" --example "$example"
            cp "target/$target/release/examples/$example" "$out/$dest.elf"
            continue ;;

        sha|salsa|wide|perm4|blockmix|romix|full) extra=(--features "$style") ;;
        *) exit 2 ;;
    esac
    if [ "${ALLOCATOR:-reclaim}" = bump ]; then extra+=(--no-default-features); fi
    for mode in block probe; do
        if [ "$mode" = probe ]; then extra+=(--features probe); fi
        nice -n 19 cargo +nightly-2026-09-14 build --locked --release --target "$target" \
          -j "$jobs" -p pow-guest -Z build-std=alloc,core,proc_macro,panic_abort,std \
          -Z build-std-features=compiler-builtins-mem "${extra[@]}"
        bin=pow-guest
        if [ "$style" = paired ]; then bin=examples/paired; fi
        cp "target/$target/release/$bin" "$out/$mode-$style.elf"
    done
done
