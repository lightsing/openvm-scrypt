use super::*;
use openvm_circuit::arch::testing::{
    BITWISE_OP_LOOKUP_BUS, TestBuilder, TestChipHarness, VmChipTestBuilder,
};
use openvm_circuit_primitives::bitwise_op_lookup::{
    BitwiseOperationLookupBus, BitwiseOperationLookupChip,
};
use openvm_stark_backend::{
    p3_air::BaseAir, p3_field::PrimeCharacteristicRing, utils::disable_debug_builder,
};
use salsa20::{
    SalsaCore,
    cipher::{
        StreamCipherCore,
        typenum::{U2, U4, U6, U10, Unsigned},
    },
};
use std::{borrow::BorrowMut, sync::Arc};
type Block = mix::Words<32>;

fn core<R: Unsigned>(x: mix::Words<16>) -> mix::Words<16> {
    let mut bytes = Default::default();
    SalsaCore::<R>::from_raw_state(x.map(u32::from_le_bytes)).write_keystream_block(&mut bytes);
    bytes.as_chunks::<4>().0.try_into().unwrap()
}

pub(crate) fn reference<const N: usize, const S: usize>(
    [left, right]: [mix::Words<N>; 2],
) -> mix::Words<N> {
    if S == 64 {
        // RustCrypto returns the permutation plus the initial state.
        let c = core::<U2>(left.as_slice().try_into().unwrap());
        return std::array::from_fn(|i| {
            u32::from_le_bytes(c[i])
                .wrapping_sub(u32::from_le_bytes(left[i]))
                .wrapping_add(u32::from_le_bytes(right[i]))
                .to_le_bytes()
        });
    }
    let mut words: [u32; N] =
        std::array::from_fn(|i| u32::from_le_bytes(left[i]) ^ u32::from_le_bytes(right[i]));
    let mut x: [u32; 16] = if N == 32 {
        words[16..].try_into().unwrap()
    } else {
        [0; 16]
    };
    for half in words.as_chunks_mut::<16>().0 {
        for (v, a) in x.iter_mut().zip(half.iter()) {
            *v ^= *a;
        }
        let mut bytes = Default::default();
        SalsaCore::<U4>::from_raw_state(x).write_keystream_block(&mut bytes);
        for (v, b) in x.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *v = u32::from_le_bytes(*b);
        }
        *half = x;
    }
    words.map(u32::to_le_bytes)
}

#[test]
fn rfc7914_sections_8_and_9() {
    let input = hex::decode(concat!(
        "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad",
        "89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7",
        "894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0",
        "67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89"
    ))
    .unwrap();
    let block: Block = input.as_chunks::<4>().0.try_into().unwrap();
    let expected = concat!(
        "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29",
        "b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81",
        "20edc975323881a80540f64c162dcd3c21077cfe5f8d5fe2b1a4168f953678b7",
        "7d3b3d803b60e4ab920996e59b4d53b65d2a225877d5edf5842cb9f14eefe425"
    );
    // The section 8 Salsa20/8 input equals the XOR of section 9's two halves.
    // Check the direct core (right = 0) as well as fused input XOR and BlockMix.
    let pair: [mix::Words<16>; 2] = block.as_chunks::<16>().0.try_into().unwrap();
    let combined: mix::Words<16> = std::array::from_fn(|i| {
        (u32::from_le_bytes(pair[0][i]) ^ u32::from_le_bytes(pair[1][i])).to_le_bytes()
    });
    let salsa = mix::transform::<16, 128>(pair);
    assert_eq!(hex::encode(salsa.as_flattened()), &expected[..128]);
    assert_eq!(mix::transform::<16, 128>([combined, [[0; 4]; 16]]), salsa);
    let out = mix::transform::<32, 256>([block, [[0; 4]; 32]]);
    assert_eq!(hex::encode(out.as_flattened()), expected);
    assert_eq!(out, reference::<32, 256>([block, [[0; 4]; 32]]));
}
pub(crate) fn cases(n: usize) -> Vec<[Block; 2]> {
    let mut s = 0x9320b3d682cfa381u64;
    let mut cases = vec![
        [[[0; 4]; 32]; 2],
        [[[255; 4]; 32], [[0; 4]; 32]],
        [[[255; 4]; 32]; 2],
    ];
    for _ in 0..n {
        cases.push(std::array::from_fn(|_| {
            std::array::from_fn(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s as u32).to_le_bytes()
            })
        }));
    }
    cases
}
#[test]
fn differential_rustcrypto() {
    for a in cases(1024) {
        assert_eq!(mix::transform::<32, 256>(a), reference::<32, 256>(a));
        let halves: [mix::Words<16>; 2] = a.map(|b| b[..16].try_into().unwrap());
        assert_eq!(
            mix::transform::<16, 128>(halves),
            reference::<16, 128>(halves)
        );
        assert_eq!(
            mix::transform::<16, 64>(halves),
            reference::<16, 64>(halves)
        );
    }
}
#[test]
fn four_round_composition_matches_8_12_20() {
    for [left, _] in cases(128) {
        let x: mix::Words<16> = left[..16].try_into().unwrap();
        for (n, expected) in [(2, core::<U4>(x)), (3, core::<U6>(x)), (5, core::<U10>(x))] {
            let mut state = x;
            for _ in 1..n {
                state = mix::transform::<16, 64>([state, [[0; 4]; 16]]);
            }
            assert_eq!(mix::transform::<16, 64>([state, x]), expected);
        }
    }
}
#[test]
fn transpiler_matches_only_one_encoding() {
    let parse =
        |word| <Kernel<32, 64, 256> as TranspilerExtension<F>>::process_custom(&BLOCKMIX, &[word]);
    let parse_salsa =
        |word| <Kernel<16, 16, 128> as TranspilerExtension<F>>::process_custom(&SALSA, &[word]);
    let parse_perm =
        |word| <Kernel<16, 0, 64> as TranspilerExtension<F>>::process_custom(&PERM4, &[word]);
    let perm = 0x0600005b | (1 << 7) | (2 << 15) | (3 << 20);
    let salsa = 0x0400005b | (1 << 7) | (2 << 15) | (3 << 20);
    let good = 0x0200005b | (1 << 7) | (2 << 15) | (3 << 20);
    assert!(parse(good).is_some());
    assert!(parse_salsa(salsa).is_some());
    assert!(parse_perm(perm).is_some());
    assert!(parse_perm(salsa).is_none() && parse_perm(good).is_none());
    assert!(parse_salsa(perm).is_none() && parse(perm).is_none());
    assert!(parse_salsa(good).is_none() && parse(salsa).is_none());
    for i in (0..7).chain(12..15).chain(25..32) {
        assert!(parse(good ^ (1 << i)).is_none());
        assert!(parse_salsa(salsa ^ (1 << i)).is_none());
        assert!(parse_perm(perm ^ (1 << i)).is_none());
    }
}

/// Exercise the real heap adapter, CPU trace filler, lookup tables, AIR, STARK
/// prover and verifier. Substitutions are made only after honest trace generation.
fn check_chip<const N: usize, const M: usize, const S: usize>(change: Option<usize>) {
    let mut builder = VmChipTestBuilder::<F>::default();
    let bus = BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS);
    let bitwise = Arc::new(BitwiseOperationLookupChip::<8>::new(bus));
    let bits = builder.address_bits();
    let range = builder.range_checker();
    let air = MixAir::<N, M, S>::new(
        AdapterAir::new(
            builder.execution_bridge(),
            builder.memory_bridge(),
            bus,
            bits,
        ),
        air::SalsaAir {
            bitwise: bus,
            range: range.bus(),
        },
    );
    let adapter_width = BaseAir::<F>::width(&air.adapter);
    let executor = MixExecutor::<N, S>(AdapterExec::new(bits), 0);
    let adapter = AdapterFiller::new(bits, bitwise.clone());
    let chip = VmChipWrapper::new(
        mix::Filler::<N, M, S> {
            adapter,
            bitwise: bitwise.clone(),
            range,
        },
        builder.memory_helper(),
    );
    let mut harness = TestChipHarness::<F, _, _, _>::with_capacity(executor, air, chip, 16);
    for (i, input) in cases(6).into_iter().enumerate() {
        let input: [mix::Words<N>; 2] = input.map(|b| b[..N].try_into().unwrap());
        let [x, y] = input.map(|v| v.map(|w| w.map(F::from_u8)).to_vec());
        for (reg, addr, data) in [(4, 1024usize, x), (8, 1152usize, y)] {
            builder.write(1, reg, (addr as u32).to_le_bytes().map(F::from_u8));
            for (j, word) in data.into_iter().enumerate() {
                builder.write(2, addr + 4 * j, word);
            }
        }
        let out = match i % 3 {
            0 => 1280,
            1 => 1024,
            _ => 1152,
        };
        builder.write(1, 12, (out as u32).to_le_bytes().map(F::from_u8));
        let inst = Instruction::from_isize(VmOpcode::from_usize(opcode(S)), 12, 4, 8, 1, 2);
        builder.execute(&mut harness.executor, &mut harness.arena, &inst);
        for (j, word) in reference::<N, S>(input).into_iter().enumerate() {
            assert_eq!(builder.read::<4>(2, out + 4 * j), word.map(F::from_u8));
        }
    }
    let tester = if let Some(change) = change {
        disable_debug_builder();
        builder.build().load_and_prank_trace(harness, |trace| {
            let row = &mut trace.values[trace.width..2 * trace.width];
            let (data, core) = row.split_at_mut(adapter_width);
            let w: &mut air::Cols<F, N, M, S> = core.borrow_mut();
            match change {
                0 => w.input[1][7][1] += F::ONE,
                1 if M != 0 => w.pre[0][3] += F::ONE,
                1 => w.input[0][0][3] += F::ONE,
                2 if M != 0 => w.pre[M - 12][0] += F::ONE,
                2 => w.input[1][2][0] += F::ONE,
                3 => w.steps[39].low[0] += F::ONE,
                4 => w.steps[50].rot[3] += F::ONE,
                5 => w.steps[S / 2 + 9].out[1] += F::ONE,
                6 => w.out[N - 1][2] += F::ONE,
                7 => w.active = F::ZERO,
                8 => data[0] += F::ONE, // adapter's from_state.pc
                _ => unreachable!(),
            }
        })
    } else {
        builder.build().load(harness)
    };
    let result = tester
        .load_periphery((bitwise.air, bitwise))
        .finalize()
        .simple_test();
    if let Some(i) = change {
        // OpenVM can detect an inconsistent lookup multiset during proving.
        // Do not count unrelated setup, shape or resource errors as a rejection.
        use openvm_stark_backend::{
            StarkTestError, prover::error::LogupZerocheckError, verifier::VerifierError,
        };
        use openvm_stark_sdk::openvm_cpu_backend::CpuProverError;
        match result {
            Err(StarkTestError::Verifier(VerifierError::BatchConstraintError(_))) => {
                println!("steps={S} edit={i} rejected by batch constraint verification");
            }
            Err(StarkTestError::Prover(CpuProverError::LogupZerocheck(
                LogupZerocheckError::NonZeroRootSum,
            ))) => {
                println!("steps={S} edit={i} rejected by prover lookup consistency check");
            }
            Err(e) => panic!("modified witness {i} failed for an unexpected reason: {e}"),
            Ok(_) => panic!("accepted modified witness {i}"),
        }
    } else {
        result.expect("honest proof");
    }
}

#[test]
fn blockmix_proof_and_in_place_output() {
    check_chip::<32, 64, 256>(None);
}
#[test]
fn salsa_proof_and_in_place_output() {
    check_chip::<16, 16, 128>(None);
}
#[test]
fn blockmix_rejects_changed_witnesses() {
    for i in 0..9 {
        check_chip::<32, 64, 256>(Some(i));
    }
}
#[test]
fn salsa_rejects_changed_witnesses() {
    for i in 0..9 {
        check_chip::<16, 16, 128>(Some(i));
    }
}

#[test]
fn perm4_proof_and_in_place_output() {
    check_chip::<16, 0, 64>(None);
}
#[test]
fn perm4_rejects_changed_witnesses() {
    for i in 0..9 {
        check_chip::<16, 0, 64>(Some(i));
    }
}
