//! Deterministic host execution and trace generation for the chosen Salsa kernel.
use crate::{AdapterFiller, air::Cols};
use openvm_circuit::arch::{AdapterTraceFiller, TraceFiller, get_record_from_slice};
use openvm_circuit::system::memory::MemoryAuxColsFactory;
use openvm_circuit_primitives::{
    AlignedBytesBorrow, bitwise_op_lookup::SharedBitwiseOperationLookupChip,
    var_range::SharedVariableRangeCheckerChip,
};
use openvm_stark_backend::p3_field::PrimeField32;
use std::borrow::BorrowMut;

pub type Words<const N: usize> = [[u8; 4]; N];

#[derive(AlignedBytesBorrow, Clone, Copy)]
#[repr(C, align(4))]
pub struct Record<const N: usize> {
    pub inputs: [Words<N>; 2],
}

/// Each column or row uses four independent quarter rounds. The operations
/// within a quarter round are sequential. The 4-round permutation uses two double rounds.
pub(crate) const QUARTERS: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [5, 9, 13, 1],
    [10, 14, 2, 6],
    [15, 3, 7, 11],
    [0, 1, 2, 3],
    [5, 6, 7, 4],
    [10, 11, 8, 9],
    [15, 12, 13, 14],
];
pub(crate) const ROT: [u32; 4] = [7, 9, 13, 18];

pub(crate) fn transform<const N: usize, const S: usize>([left, right]: [Words<N>; 2]) -> Words<N> {
    let x: [u32; N] = std::array::from_fn(|i| {
        u32::from_le_bytes(left[i])
            ^ if S == 64 {
                0
            } else {
                u32::from_le_bytes(right[i])
            }
    });
    let mut other = if N == 32 {
        x[16..].try_into().unwrap()
    } else {
        [0u32; 16]
    };
    let mut result = [[0; 4]; N];
    for part in 0..N / 16 {
        let start: [u32; 16] = std::array::from_fn(|i| x[16 * part + i] ^ other[i]);
        let mut y = start;
        for _ in 0..if S == 64 { 2 } else { 4 } {
            for [a, b, c, d] in QUARTERS {
                y[b] ^= y[a].wrapping_add(y[d]).rotate_left(7);
                y[c] ^= y[b].wrapping_add(y[a]).rotate_left(9);
                y[d] ^= y[c].wrapping_add(y[b]).rotate_left(13);
                y[a] ^= y[d].wrapping_add(y[c]).rotate_left(18);
            }
        }
        for i in 0..16 {
            let addend = if S == 64 {
                u32::from_le_bytes(right[i])
            } else {
                start[i]
            };
            other[i] = y[i].wrapping_add(addend);
            result[16 * part + i] = other[i].to_le_bytes();
        }
    }
    result
}

pub(crate) struct Filler<const N: usize, const M: usize, const S: usize> {
    pub adapter: AdapterFiller<N>,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
    pub range: SharedVariableRangeCheckerChip,
}

impl<const N: usize, const M: usize, const S: usize> Filler<N, M, S> {
    fn xor(&self, a: u32, b: u32) -> u32 {
        for (l, r) in a.to_le_bytes().into_iter().zip(b.to_le_bytes()) {
            self.bitwise.request_xor(l as u32, r as u32);
        }
        a ^ b
    }

    pub(crate) fn fill<F: PrimeField32>(&self, record: Record<N>, cols: &mut Cols<F, N, M, S>) {
        cols.active = F::ONE;
        cols.input = record.inputs.map(|b| b.map(|w| w.map(F::from_u8)));
        let x: [u32; N] = std::array::from_fn(|i| {
            let a = record.inputs[0][i];
            let b = record.inputs[1][i];
            if S == 64 {
                for value in [a, b] {
                    for [l, r] in value.as_chunks::<2>().0 {
                        self.bitwise.request_range(*l as u32, *r as u32);
                    }
                }
                u32::from_le_bytes(a)
            } else {
                let mixed = self.xor(u32::from_le_bytes(a), u32::from_le_bytes(b));
                cols.pre[i] = mixed.to_le_bytes().map(F::from_u8);
                mixed
            }
        });
        let mut other = if N == 32 {
            x[16..].try_into().unwrap()
        } else {
            [0u32; 16]
        };
        let mut steps = cols.steps.iter_mut();
        for part in 0..N / 16 {
            let start: [u32; 16] = std::array::from_fn(|i| {
                if N == 16 {
                    x[i]
                } else {
                    self.xor(x[16 * part + i], other[i])
                }
            });
            let mut y = start;
            for _ in 0..if S == 64 { 2 } else { 4 } {
                for q in QUARTERS {
                    for (i, k) in ROT.into_iter().enumerate() {
                        let w = &mut *steps.next().unwrap();
                        let add = y[q[i]].wrapping_add(y[q[(i + 3) % 4]]);
                        let rot = add.rotate_left(k);
                        let bytes = rot.to_le_bytes();
                        let n = (k % 8) as usize;
                        for h in 0..2 {
                            let v = u32::from(bytes[(k as usize / 8 + 2 * h) % 4]);
                            let lo = v & ((1 << n) - 1);
                            self.range.add_count(lo, n);
                            self.range.add_count(v >> n, 8 - n);
                            w.low[h] = F::from_u32(lo);
                        }
                        let target = q[(i + 1) % 4];
                        y[target] = self.xor(y[target], rot);
                        w.rot = bytes.map(F::from_u8);
                        w.out = y[target].to_le_bytes().map(F::from_u8);
                    }
                }
            }
            for i in 0..16 {
                let addend = if S == 64 {
                    u32::from_le_bytes(record.inputs[1][i])
                } else {
                    start[i]
                };
                other[i] = addend.wrapping_add(y[i]);
                let bytes = other[i].to_le_bytes();
                for [a, b] in bytes.as_chunks::<2>().0 {
                    self.bitwise.request_range(*a as u32, *b as u32);
                }
                if N == 32 {
                    cols.pre[32 + part * 16 + i] = start[i].to_le_bytes().map(F::from_u8);
                }
                cols.out[part * 16 + i] = bytes.map(F::from_u8);
            }
        }
        debug_assert!(steps.next().is_none());
    }
}

impl<F: PrimeField32, const N: usize, const M: usize, const S: usize> TraceFiller<F>
    for Filler<N, M, S>
{
    fn fill_trace_row(&self, mem: &MemoryAuxColsFactory<F>, row: &mut [F]) {
        let (adapter, mut core) =
            row.split_at_mut(<AdapterFiller<N> as AdapterTraceFiller<F>>::WIDTH);
        self.adapter.fill_trace_row(mem, adapter);
        // SAFETY: one Record is written in each occupied row by the preflight
        // executor using EmptyAdapterCoreLayout. Copy it out before writing fields.
        let saved: &Record<N> = unsafe { get_record_from_slice(&mut core, ()) };
        let record = *saved;
        self.fill(record, core.borrow_mut());
    }
}
