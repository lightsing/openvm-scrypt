use super::*;
use crate::tests::{cases, reference};
use openvm_circuit::arch::testing::{
    BITWISE_OP_LOOKUP_BUS, TestBuilder, TestChipHarness, VmChipTestBuilder,
};
use openvm_circuit_primitives::bitwise_op_lookup::{
    BitwiseOperationLookupBus, BitwiseOperationLookupChip,
};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, utils::disable_debug_builder};
use std::{borrow::BorrowMut, sync::Arc};

pub(super) fn independent(mut x: Block) -> Block {
    let zero = [[0; 4]; 32];
    let mut v = Vec::with_capacity(N);
    for _ in 0..N {
        v.push(x);
        x = reference::<32, 256>([x, zero]);
    }
    for _ in 0..N {
        let idx = usize::from(u16::from_le_bytes([x[16][0], x[16][1]])) % N;
        x = reference::<32, 256>([x, v[idx]]);
    }
    x
}
#[test]
fn opcode_and_rustcrypto() {
    let parse = |w| <Romix as TranspilerExtension<F>>::process_custom(&Romix, &[w]);
    let good = 0x0800005b | (3 << 7) | (9 << 15);
    assert!(parse(good).is_some());
    for i in (0..7).chain(12..15).chain(20..32) {
        assert!(parse(good ^ (1 << i)).is_none());
    }
    for [x, _] in cases(19) {
        let (y, rows) = trace::run::<true>(x, 5);
        assert_eq!(y, independent(x));
        assert_eq!(trace::run::<false>(x, 5).0, y);
        assert_eq!(rows.len(), HEIGHT);
    }
}
fn check(change: Option<usize>) {
    let mut builder = VmChipTestBuilder::<F>::default();
    let bus = BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS);
    let bitwise = Arc::new(BitwiseOperationLookupChip::<8>::new(bus));
    let bits = builder.address_bits();
    let range = builder.range_checker();
    let air = RomixAir {
        adapter: Heap::new(
            builder.execution_bridge(),
            builder.memory_bridge(),
            bus,
            bits,
        ),
        core: Core {
            bitwise: bus,
            range: range.bus(),
        },
        chain: PermutationCheckBus::new(21),
        v: LookupBus::new(22),
    };
    let executor = RomixExecutor(Exec::new(bits), 0);
    let fill = trace::Filler {
        adapter: HeapFiller::new(bits, bitwise.clone()),
        core: mix::Filler {
            adapter: AdapterFiller::new(bits, bitwise.clone()),
            bitwise: bitwise.clone(),
            range,
        },
    };
    let chip = VmChipWrapper::new(fill, builder.memory_helper());
    let count = if change.is_none() || change == Some(9) {
        2
    } else {
        1
    };
    let mut harness =
        TestChipHarness::<F, _, _, _>::with_capacity(executor, air, chip, HEIGHT * count);
    for (i, [input, _]) in cases(count).into_iter().skip(3).enumerate() {
        let output = if i == 0 { 1024usize } else { 1152 };
        builder.write(1, 4, 1024u32.to_le_bytes().map(F::from_u8));
        builder.write(1, 8, (output as u32).to_le_bytes().map(F::from_u8));
        for (j, word) in input.iter().enumerate() {
            builder.write(2, 1024 + 4 * j, word.map(F::from_u8));
        }
        let inst = Instruction::from_isize(VmOpcode::from_usize(OP), 8, 4, 0, 1, 2);
        builder.execute(&mut harness.executor, &mut harness.arena, &inst);
        for (j, word) in independent(input).into_iter().enumerate() {
            assert_eq!(builder.read::<4>(2, output + 4 * j), word.map(F::from_u8));
        }
    }
    let tester = if let Some(i) = change {
        disable_debug_builder();
        builder.build().load_and_prank_trace(harness, |t| {
            let step = match i {
                0..=2 => 0,
                3 | 4 => 7,
                5..=7 => N + 123,
                8 => HEIGHT - 1,
                9 => HEIGHT + N + 527,
                _ => unreachable!(),
            };
            let first_tag = t.values[1];
            let row = &mut t.values[step * t.width..(step + 1) * t.width];
            let (heap, data) = row.split_at_mut(HeapCols::<u8>::width());
            let (meta, core) = data.split_at_mut(circuit::Meta::<u8>::width());
            let m: &mut circuit::Meta<F> = meta.borrow_mut();
            let c: &mut crate::air::Cols<F, 32, 64, 256> = core.borrow_mut();
            match i {
                0 => m.first = F::ZERO,
                1 => m.result[13][2] += F::ONE,
                2 => m.reads += F::ONE,
                3 => c.input[1][1][0] += F::ONE,
                4 => m.i += F::ONE,
                5 => m.index_lo += F::ONE,
                6 => c.input[1][16][0] += F::ONE,
                7 => m.reading = F::ZERO,
                8 => c.out[31][3] += F::ONE,
                9 => {
                    assert_ne!(heap[1], first_tag);
                    heap[1] = first_tag;
                }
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
        use openvm_stark_backend::{
            StarkTestError, prover::error::LogupZerocheckError, verifier::VerifierError,
        };
        use openvm_stark_sdk::openvm_cpu_backend::CpuProverError;
        match result {
            Err(StarkTestError::Verifier(VerifierError::BatchConstraintError(_))) => {
                println!("ROMix edit={i} rejected by batch constraint verification")
            }
            Err(StarkTestError::Prover(CpuProverError::LogupZerocheck(
                LogupZerocheckError::NonZeroRootSum,
            ))) => println!("ROMix edit={i} rejected by prover lookup consistency check"),
            Err(e) => panic!("unexpected error for ROMix edit {i}: {e}"),
            Ok(_) => panic!("accepted ROMix edit {i}"),
        }
    } else {
        result.expect("two independent ROMix instances");
    }
}
#[test]
fn two_inputs_and_in_place() {
    check(None);
}
#[test]
fn rejects_changed_witnesses() {
    for i in 0..10 {
        check(Some(i));
    }
}
