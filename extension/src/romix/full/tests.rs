use super::*;
use openvm_circuit::arch::testing::{
    BITWISE_OP_LOOKUP_BUS, TestBuilder, TestChipHarness, VmChipTestBuilder,
};
use openvm_circuit_primitives::bitwise_op_lookup::{
    BitwiseOperationLookupBus, BitwiseOperationLookupChip,
};
use openvm_instructions::LocalOpcode;
use openvm_sha2_circuit::{
    Sha2BlockHasherRoundColsRefMut, Sha2MainAir, Sha2MainChip, Sha2MainChipConfig, Sha2VmExecutor,
};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, utils::disable_debug_builder};
use std::borrow::BorrowMut;

// OpenSSL scrypt outputs for all-zero, sequential and all-ones Dogecoin-sized messages.
fn vectors() -> [([u8; 80], &'static str); 3] {
    [
        (
            [0; 80],
            "161d0876f3b93b1048cda1bdeaa7332ee210f7131b42013cb43913a6553a4b69",
        ),
        (
            std::array::from_fn(|i| i as u8),
            "bc540a1a801df96e493005c71e010e2d387607fbf0fec416fd3c2645aa1ba9d2",
        ),
        (
            [255; 80],
            "5253069c14ecedf978745486375ee37415e977f55cdbedac31ebee8bf33dd127",
        ),
    ]
}
#[test]
fn compression_schedule_and_encoding() {
    let parse = |w| <Scrypt as TranspilerExtension<F>>::process_custom(&Scrypt::Full, &[w]);
    let good = 0x0a00005b | (1 << 7) | (17 << 15);
    assert!(parse(good).is_some());
    let ext = |w| <Scrypt as TranspilerExtension<F>>::process_custom(&Scrypt::Shared, &[w]);
    let guest_salsa = 0x0400005b | (3 << 20) | (1 << 7) | (2 << 15);
    assert!(ext(good).is_some() && ext(guest_salsa).is_some());
    assert!(parse(guest_salsa).is_none());
    let gateway = |w| <Scrypt as TranspilerExtension<F>>::process_custom(&Scrypt::Paired, &[w]);
    let guest_romix = 0x0800005b | (7 << 7) | (8 << 15);
    assert!(gateway(good).is_some() && gateway(guest_salsa).is_some());
    assert!(gateway(guest_romix).is_some() && ext(guest_romix).is_none());
    assert!(gateway(guest_romix | (1 << 20)).is_none());
    assert!(ext(0x0600005b).is_none() && ext(0x0200005b).is_none());
    for i in (0..7).chain(12..15).chain(20..32) {
        assert!(parse(good ^ (1 << i)).is_none());
    }
    for (header, expected) in vectors() {
        let (hash, records) = schedule::execute(header.as_chunks::<4>().0.try_into().unwrap());
        assert_eq!(hex::encode(hash.as_flattened()), expected);
        assert_eq!(records.states.len(), 17);
    }
}

fn check(layout: Scrypt, edit: Option<usize>) {
    let mut builder = VmChipTestBuilder::<F>::default();
    let bus = BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS);
    let xor = Arc::new(BitwiseOperationLookupChip::<8>::new(bus));
    let bits = builder.address_bits();
    let range = builder.range_checker();
    let chain = PermutationCheckBus::new(21);
    let table = LookupBus::new(22);
    let sha = PermutationCheckBus::new(23);
    let sha_air = Sha2BlockHasherVmAir::<Sha256Config>::new(bus, 24, sha.index);
    let sha_records = Arc::new(Mutex::new(None));
    let sha_chip = Sha2BlockHasherChip::<F, Sha256Config>::new(
        xor.clone(),
        bits,
        builder.memory_helper(),
        if layout.pooled_sha() {
            Default::default()
        } else {
            sha_records.clone()
        },
    );
    let inputs = Arc::new(Mutex::new(Vec::new()));
    let salsa = PermutationCheckBus::new(25);
    let jobs = shared::Jobs::default();
    let steps_air = steps::ScryptStepsAir {
        path: layout.path(Some(salsa)),
        chain,
        table,
        core: Core {
            bitwise: bus,
            range: range.bus(),
        },
    };
    let standalone = (layout == Scrypt::Paired).then(steps::Inputs::default);
    let steps_chip = steps::StepsChip {
        path: layout.path(Some(jobs.clone())),
        inputs: inputs.clone(),
        standalone: standalone.clone(),
        range: range.clone(),
        bitwise: xor.clone(),
    };
    let controller = controller::ControllerAir {
        adapter: Heap::new(
            builder.execution_bridge(),
            builder.memory_bridge(),
            bus,
            bits,
        ),
        chain,
        sha,
        sha_base: if layout.pooled_sha() {
            unified::BASE
        } else {
            0
        },
        bitwise: bus,
    };
    let chip = VmChipWrapper::new(
        trace::Filler {
            adapter: HeapFiller::new(bits, xor.clone()),
            bitwise: xor.clone(),
            inputs,
            sha: sha_records.clone(),
        },
        builder.memory_helper(),
    );
    let count = if edit.is_none() || edit == Some(7) {
        2
    } else {
        1
    };
    let mut harness = TestChipHarness::<F, _, _, _>::with_capacity(
        ScryptExecutor(Exec::new(bits), layout),
        controller,
        chip,
        count,
    );
    for (i, (header, expected)) in vectors().into_iter().skip(1).take(count).enumerate() {
        let out = if i == 0 { 1024usize } else { 1152 };
        builder.write(1, 4, 1024u32.to_le_bytes().map(F::from_u8));
        builder.write(1, 8, (out as u32).to_le_bytes().map(F::from_u8));
        for (j, word) in header.as_chunks::<4>().0.iter().enumerate() {
            builder.write(2, 1024 + 4 * j, word.map(F::from_u8));
        }
        let inst = Instruction::from_isize(VmOpcode::from_usize(OP), 8, 4, 0, 1, 2);
        builder.execute(&mut harness.executor, &mut harness.arena, &inst);
        let hash = hex::decode(expected).unwrap();
        for (j, word) in hash.as_chunks::<4>().0.iter().enumerate() {
            assert_eq!(builder.read::<4>(2, out + 4 * j), word.map(F::from_u8));
        }
    }
    // Use a non-power-of-two guest count so padding cannot be mistaken
    // for another compression record when the two sources are joined.
    let ordinary = if layout.pooled_sha() {
        let op = Sha256Config::OPCODE;
        let offset = op.global_opcode_usize() - op.local_usize();
        let mut normal = TestChipHarness::<F, _, _, _>::with_capacity(
            Sha2VmExecutor::<Sha256Config>::new(offset, bits),
            Sha2MainAir::<Sha256Config>::new(builder.system_port(), bus, bits, sha.index, offset),
            Sha2MainChip::<F, Sha256Config>::new(
                Default::default(),
                xor.clone(),
                bits,
                builder.memory_helper(),
            ),
            3,
        );
        for i in 0..3u8 {
            let mut initial: [u32; 8] = std::array::from_fn(|j| 251 * j as u32 + u32::from(i));
            let msg: [u8; 64] = std::array::from_fn(|j| j as u8 + i);
            for (reg, ptr) in [(16, 2048u32), (20, 2112), (24, 2176)] {
                builder.write(1, reg, ptr.to_le_bytes().map(F::from_u8));
            }
            for (j, w) in initial.iter().enumerate() {
                builder.write(2, 2048 + 4 * j, w.to_le_bytes().map(F::from_u8));
            }
            for (j, w) in msg.as_chunks::<4>().0.iter().enumerate() {
                builder.write(2, 2112 + 4 * j, w.map(F::from_u8));
            }
            let inst = Instruction::from_usize(op.global_opcode(), [24, 16, 20, 1, 2]);
            builder.execute(&mut normal.executor, &mut normal.arena, &inst);
            sha2::compress256(&mut initial, &[msg.into()]);
            for (j, w) in initial.iter().enumerate() {
                assert_eq!(
                    builder.read::<4>(2, 2176 + 4 * j),
                    w.to_le_bytes().map(F::from_u8)
                );
            }
        }
        Some(normal)
    } else {
        None
    };
    let separate = standalone.map(|inputs| {
        let mut separate = TestChipHarness::<F, _, _, _>::with_capacity(
            RomixExecutor(super::super::Exec::new(bits), STEPS_FROM_ROMIX),
            paired::RomixRequestAir {
                adapter: super::super::Heap::new(
                    builder.execution_bridge(),
                    builder.memory_bridge(),
                    bus,
                    bits,
                ),
                chain,
                bitwise: bus,
            },
            VmChipWrapper::new(
                paired::Filler {
                    adapter: super::super::HeapFiller::new(bits, xor.clone()),
                    bitwise: xor.clone(),
                    inputs,
                },
                builder.memory_helper(),
            ),
            2,
        );
        // Touch both aliasing modes using inputs unrelated to the headers.
        for i in 0..if edit.is_none() || edit == Some(29) {
            2
        } else {
            1
        } {
            let ptr = if i == 0 { 4096usize } else { 4224 };
            let input: Block = std::array::from_fn(|j| (i * 901 + j as u32 * 137).to_le_bytes());
            builder.write(1, 28, 4096u32.to_le_bytes().map(F::from_u8));
            builder.write(1, 32, (ptr as u32).to_le_bytes().map(F::from_u8));
            for (j, word) in input.iter().enumerate() {
                builder.write(2, 4096 + 4 * j, word.map(F::from_u8));
            }
            let call =
                Instruction::from_isize(VmOpcode::from_usize(super::super::OP), 32, 28, 0, 1, 2);
            builder.execute(&mut separate.executor, &mut separate.arena, &call);
            for (j, word) in super::super::tests::independent(input)
                .into_iter()
                .enumerate()
            {
                assert_eq!(builder.read::<4>(2, ptr + 4 * j), word.map(F::from_u8));
            }
        }
        separate
    });
    if edit.is_some() {
        disable_debug_builder();
    }
    let tester = if let Some(i @ 0..=7) = edit {
        builder.build().load_and_prank_trace(harness, |t| {
            let pos = if i == 7 { t.width } else { 0 };
            let c: &mut controller::Cols<F> =
                t.values[pos + HeapCols::<u8>::width()..pos + t.width].borrow_mut();
            match i {
                0 => c.header[19][3] += F::ONE,
                1 => c.states[1][4] += F::ONE,
                2 => c.masked[1][1] += F::ONE,
                3 => c.states[8][5] += F::ONE,
                4 => c.mixed[64] += F::ONE,
                5 => c.states[15][23] += F::ONE,
                6 => c.states[16][31] += F::ONE,
                7 => c.id = F::ZERO,
                _ => unreachable!(),
            }
        })
    } else {
        builder.build().load(harness)
    };
    let tester = if let Some(call) = separate {
        if let Some(i @ 24..=29) = edit {
            tester.load_and_prank_trace(call, |t| {
                let pos = if i == 29 { t.width } else { 0 };
                let c: &mut paired::Cols<F> = t.values
                    [pos + super::super::HeapCols::<u8>::width()..pos + t.width]
                    .borrow_mut();
                match i {
                    24 => c.id = F::ZERO,
                    25 => c.input[7][0] += F::ONE,
                    26 => c.result[16][0] += F::ONE,
                    27 => c.active = F::ZERO,
                    28 => {
                        c.result[2][0] += F::from_u32(256);
                        c.result[2][1] -= F::ONE;
                    }
                    29 => c.id = F::from_usize(unified::BASE),
                    _ => unreachable!(),
                }
            })
        } else {
            tester.load(call)
        }
    } else {
        tester
    };
    let tester = if layout == Scrypt::Paired && edit == Some(30) {
        tester.load_periphery_and_prank_trace((steps_air, steps_chip), |t| {
            // Reassign a standalone chain to the active controller's ID.
            for row in t
                .values
                .chunks_exact_mut(t.width)
                .skip(super::super::HEIGHT)
            {
                row[0] = F::ZERO;
            }
        })
    } else if layout == Scrypt::Shared && edit.is_some_and(|i| (8..=15).contains(&i)) {
        tester.load_periphery_and_prank_trace((steps_air, steps_chip), |t| {
            let i = edit.unwrap();
            let pos = if i == 8 { 11 } else { 1099 };
            let (control, state) = t.values[pos * t.width..(pos + 1) * t.width]
                .split_at_mut(steps::Step::<u8>::width());
            let m: &mut steps::Step<F> = control.borrow_mut();
            let c: &mut shared::Transition<F> = state.borrow_mut();
            match i {
                8 => m.uses += F::ONE,
                9 => m.index_lo += F::ONE,
                10 => m.id += F::ONE,
                11 => c.input[1][4][1] += F::ONE,
                12 => m.i += F::ONE,
                13 => c.mixed[17][0] += F::ONE,
                14 => c.out[0][0] += F::ONE,
                15 => c.out[31][3] += F::ONE,
                _ => unreachable!(),
            }
        })
    } else if layout == Scrypt::Split && edit.is_some_and(|i| i >= 8) {
        tester.load_periphery_and_prank_trace((steps_air, steps_chip), |t| {
            let i = edit.unwrap();
            let pos = match i {
                8 => 22,
                13..=16 => 2199,
                17 => 4095,
                _ => 2198,
            };
            let (meta, state) = t.values[pos * t.width..(pos + 1) * t.width]
                .split_at_mut(split::Meta::<u8>::width());
            let h: &mut split::Meta<F> = meta.borrow_mut();
            let c: &mut split::State<F> = state.borrow_mut();
            match i {
                8 => h.step.uses += F::ONE,
                9 => h.step.index_lo += F::ONE,
                10 => h.step.id += F::ONE,
                11 => h.raw[1][4][1] += F::ONE,
                12 => h.step.i += F::ONE,
                13 => c.input[0][3][1] += F::ONE,
                14 => c.input[1][3][1] += F::ONE,
                15 => h.second = F::ZERO,
                16 => h.step.i += F::ONE,
                17 => c.out[9][3] += F::ONE,
                18 => c.out[8][0] += F::ONE,
                _ => unreachable!(),
            }
        })
    } else if layout == Scrypt::Fused && edit == Some(13) {
        tester.load_periphery_and_prank_trace((steps_air, steps_chip), |t| {
            // A ROMix step may not silently become a guest request.
            t.values[51 * t.width - 1] = F::ONE;
        })
    } else if let Some(i @ 8..=12) = edit {
        tester.load_periphery_and_prank_trace((steps_air, steps_chip), |t| {
            let pos = if i == 8 { 11 } else { 1099 };
            let (control, state) = t.values[pos * t.width..(pos + 1) * t.width]
                .split_at_mut(steps::Step::<u8>::width());
            let m: &mut steps::Step<F> = control.borrow_mut();
            let c: &mut crate::air::Cols<F, 32, 64, 256> =
                state[..crate::air::Cols::<u8, 32, 64, 256>::width()].borrow_mut();
            match i {
                8 => m.uses += F::ONE,
                9 => m.index_lo += F::ONE,
                10 => m.id += F::ONE,
                11 => c.input[1][4][1] += F::ONE,
                12 => m.i += F::ONE,
                _ => unreachable!(),
            }
        })
    } else {
        tester.load_periphery((steps_air, steps_chip))
    };
    let tester = if layout == Scrypt::Shared {
        let perm_air = shared::Salsa8PermAir {
            bus: salsa,
            core: air::SalsaAir {
                bitwise: bus,
                range: range.bus(),
            },
        };
        let perm_chip = shared::Salsa8PermChip {
            jobs: jobs.clone(),
            bitwise: xor.clone(),
            range,
        };
        {
            let mut q = jobs.lock().unwrap();
            assert_eq!(q.len(), count * shared::CALLS);
            match edit {
                // These jobs will still have valid Salsa arithmetic and lookups.
                // Only the request multiset should distinguish them.
                Some(16) => {
                    q.pop();
                }
                Some(17) => q[851] = q[850],
                Some(18) => q[2447].inputs[0][0][0] ^= 1,
                Some(19) => q[3000].inputs.swap(0, 1),
                None => q.reverse(), // the arithmetic AIR has no ordering requirement
                _ => {}
            }
        }
        let t = if edit == Some(20) {
            tester.load_periphery_and_prank_trace((perm_air, perm_chip), |t| {
                let c: &mut shared::State<F> = t.values[..t.width].borrow_mut();
                c.steps[88].rot[2] += F::ONE;
            })
        } else {
            tester.load_periphery((perm_air, perm_chip))
        };
        assert!(jobs.lock().unwrap().is_empty());
        t
    } else {
        tester
    };
    let tester = if let Some(normal) = ordinary {
        let merged = unified::UnifiedShaChip {
            guest: normal.chip.records.clone(),
            pow: sha_records,
            hasher: sha_chip,
        };
        let tester = tester.load(normal);
        if let Some(i @ 21..=23) = edit {
            tester.load_periphery_and_prank_trace((sha_air, merged), |t| {
                let rows = Sha256Config::ROWS_PER_BLOCK;
                // Arithmetic is untouched. Test the link to the correct
                // source, including all three of a compression's messages.
                for (idx, row) in t.values.chunks_exact_mut(t.width).enumerate() {
                    let tag = Sha2BlockHasherRoundColsRefMut::from::<Sha256Config>(row).request_id;
                    match (i, idx / rows) {
                        (21, 3) => *tag = F::ZERO,
                        (22, 0) => *tag = F::from_usize(unified::BASE),
                        (22, 3) => *tag = F::ZERO,
                        (23, 3) => *tag += F::ONE,
                        _ => {}
                    }
                }
            })
        } else {
            tester.load_periphery((sha_air, merged))
        }
    } else {
        tester.load_periphery((sha_air, sha_chip))
    };
    let result = tester
        .load_periphery((xor.air, xor))
        .finalize()
        .simple_test();
    if let Some(i) = edit {
        use openvm_stark_backend::{
            StarkTestError, prover::error::LogupZerocheckError, verifier::VerifierError,
        };
        use openvm_stark_sdk::openvm_cpu_backend::CpuProverError;
        match result {
            Err(StarkTestError::Verifier(VerifierError::BatchConstraintError(_))) => {
                println!("scrypt {layout:?} edit={i} rejected by batch constraint verification")
            }
            Err(StarkTestError::Prover(CpuProverError::LogupZerocheck(
                LogupZerocheckError::NonZeroRootSum,
            ))) => {
                println!("scrypt {layout:?} edit={i} rejected by prover lookup consistency check")
            }
            Err(e) => panic!("unexpected error for scrypt edit {i}: {e}"),
            Ok(_) => panic!("accepted scrypt edit {i}"),
        }
    } else {
        result.expect("valid paired scrypt proof");
    }
}
#[test]
fn honest_digests_and_aliasing() {
    check(Scrypt::Full, None);
}
#[test]
fn rejects_changed_witnesses() {
    for i in 0..13 {
        check(Scrypt::Full, Some(i));
    }
}

#[test]
fn split_honest_digests_and_aliasing() {
    check(Scrypt::Split, None);
}
#[test]
fn split_rejects_changed_witnesses() {
    for i in 0..19 {
        check(Scrypt::Split, Some(i));
    }
}
#[test]
fn shared_honest_digests_and_reordered_salsa_jobs() {
    check(Scrypt::Shared, None);
}
#[test]
fn shared_rejects_changed_chain_and_incorrect_salsa_jobs() {
    for i in 8..=20 {
        check(Scrypt::Shared, Some(i));
    }
}

/// The external adapter uses the pre-existing SALSA8_XOR ABI and permits
/// either source to alias the result. Jobs can repeat and arrive in any order.
fn check_requests(layout: Scrypt, edit: Option<usize>) {
    use openvm_stark_backend::p3_air::BaseAir;
    let mut builder = VmChipTestBuilder::<F>::default();
    let bus = BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS);
    let bitwise = Arc::new(BitwiseOperationLookupChip::<8>::new(bus));
    let bits = builder.address_bits();
    let range = builder.range_checker();
    let link = PermutationCheckBus::new(25);
    let jobs = shared::Jobs::default();
    let guest = shared::GuestAir::new(
        AdapterAir::new(
            builder.execution_bridge(),
            builder.memory_bridge(),
            bus,
            bits,
        ),
        shared::Salsa8RequestAir {
            bitwise: bus,
            bus: link,
        },
    );
    let width = BaseAir::<F>::width(&guest.adapter);
    let chip = VmChipWrapper::new(
        shared::GuestFiller {
            adapter: AdapterFiller::new(bits, bitwise.clone()),
            jobs: jobs.clone(),
            bitwise: bitwise.clone(),
        },
        builder.memory_helper(),
    );
    let mut h = TestChipHarness::<F, _, _, _>::with_capacity(
        MixExecutor::<16, 128>(AdapterExec::new(bits), layout.guest_offset().unwrap()),
        guest,
        chip,
        16,
    );
    let cases = crate::tests::cases(6);
    let count = cases.len() + 1;
    for (i, input) in cases.iter().chain([&cases[0]]).enumerate() {
        let args = input.map(|part| <mix::Words<16>>::try_from(&part[..16]).unwrap());
        let out = [1024usize, 1152, 1280][i % 3];
        for (reg, addr) in [(4, 1024usize), (8, 1152), (12, out)] {
            builder.write(1, reg, (addr as u32).to_le_bytes().map(F::from_u8));
        }
        for (base, data) in [1024, 1152].into_iter().zip(args) {
            for (k, word) in data.into_iter().enumerate() {
                builder.write(2, base + 4 * k, word.map(F::from_u8));
            }
        }
        let inst = Instruction::from_isize(VmOpcode::from_usize(opcode(128)), 12, 4, 8, 1, 2);
        builder.execute(&mut h.executor, &mut h.arena, &inst);
        for (k, word) in crate::tests::reference::<16, 128>(args)
            .into_iter()
            .enumerate()
        {
            assert_eq!(builder.read::<4>(2, out + 4 * k), word.map(F::from_u8));
        }
    }
    if edit.is_some() {
        disable_debug_builder();
    }
    let tester = if let Some(i @ 0..=4) = edit {
        builder.build().load_and_prank_trace(h, |t| {
            let q: &mut shared::Request<F> = t.values[width..t.width].borrow_mut();
            match i {
                0 => q.input[0][7][2] += F::ONE,
                1 => q.input[1][3][3] += F::ONE,
                2 => q.out[4][2] += F::ONE,
                3 => q.active = F::ZERO,
                // Same packed expression, different and invalid bytes.
                4 => {
                    q.out[4][0] += F::from_u32(256);
                    q.out[4][1] -= F::ONE;
                }
                _ => unreachable!(),
            }
        })
    } else {
        builder.build().load(h)
    };
    {
        let mut q = jobs.lock().unwrap();
        assert_eq!(q.len(), count);
        match edit {
            Some(5) => {
                q.pop();
            }
            Some(6) => {
                let first = q[0];
                q.push(first);
            }
            Some(7) => {
                q[1].inputs[0][2][3] ^= 128;
                q[1].inputs[1][2][3] ^= 128;
            }
            None => q.reverse(),
            _ => {}
        }
    }
    let tester = if layout == Scrypt::Fused {
        let step = steps::ScryptStepsAir {
            path: steps::Path::Fused(link),
            chain: PermutationCheckBus::new(21),
            table: LookupBus::new(22),
            core: Core {
                bitwise: bus,
                range: range.bus(),
            },
        };
        let work = steps::StepsChip {
            path: steps::Path::Fused(jobs.clone()),
            inputs: Default::default(),
            standalone: None,
            bitwise: bitwise.clone(),
            range,
        };
        if let Some(i @ 8..=12) = edit {
            tester.load_periphery_and_prank_trace((step, work), |t| {
                let row = &mut t.values[t.width..2 * t.width];
                let (meta, tail) = row.split_at_mut(steps::Step::<u8>::width());
                let header: &mut steps::Step<F> = meta.borrow_mut();
                let (direct, cols) = tail.split_last_mut().unwrap();
                let core: &mut air::Cols<F, 32, 64, 256> = cols.borrow_mut();
                match i {
                    8 => *direct = F::ZERO,
                    9 => *direct = F::from_u32(2),
                    10 => header.uses = F::ONE,
                    11 => header.reading = F::ONE,
                    12 => core.active = F::ZERO,
                    _ => unreachable!(),
                }
            })
        } else {
            tester.load_periphery((step, work))
        }
    } else {
        let perm = shared::Salsa8PermAir {
            bus: link,
            core: air::SalsaAir {
                bitwise: bus,
                range: range.bus(),
            },
        };
        let work = shared::Salsa8PermChip {
            jobs: jobs.clone(),
            bitwise: bitwise.clone(),
            range,
        };
        tester.load_periphery((perm, work))
    };
    let result = tester
        .load_periphery((bitwise.air, bitwise))
        .finalize()
        .simple_test();
    assert!(jobs.lock().unwrap().is_empty());
    if let Some(i) = edit {
        use openvm_stark_backend::{
            StarkTestError, prover::error::LogupZerocheckError, verifier::VerifierError,
        };
        use openvm_stark_sdk::openvm_cpu_backend::CpuProverError;
        match result {
            Err(StarkTestError::Verifier(VerifierError::BatchConstraintError(_)))
            | Err(StarkTestError::Prover(CpuProverError::LogupZerocheck(
                LogupZerocheckError::NonZeroRootSum,
            ))) => println!("{layout:?} guest edit {i} rejected"),
            Err(e) => panic!("unexpected error for guest edit {i}: {e}"),
            Ok(_) => panic!("accepted guest edit {i}"),
        }
    } else {
        result.expect("valid external Salsa requests");
    }
}
#[test]
fn shared_guest_honest_aliases_and_duplicates() {
    check_requests(Scrypt::Shared, None);
}
#[test]
fn shared_guest_rejects_bad_tuples_and_counts() {
    for i in 0..=7 {
        check_requests(Scrypt::Shared, Some(i));
    }
}

#[test]
fn fused_honest_chain_and_standalone() {
    check(Scrypt::Fused, None);
    check_requests(Scrypt::Fused, None);
}
#[test]
fn fused_rejects_cross_mode_and_request_errors() {
    for i in 8..=13 {
        check(Scrypt::Fused, Some(i));
    }
    for i in 0..=12 {
        check_requests(Scrypt::Fused, Some(i));
    }
}

#[test]
fn unified_stock_and_header_sha256_requests() {
    check(Scrypt::Unified, None);
}
#[test]
fn unified_rejects_incorrect_request_domains() {
    for i in 21..=23 {
        check(Scrypt::Unified, Some(i));
    }
}

#[test]
fn paired_header_guest_sha_and_direct_romix() {
    check(Scrypt::Paired, None);
}

#[test]
fn paired_rejects_changed_romix_bindings() {
    for i in 24..=30 {
        check(Scrypt::Paired, Some(i));
    }
}
