use super::{Block, HEIGHT, HeapCols, HeapFiller, N, circuit::Meta};
use crate::mix;
use openvm_circuit::{
    arch::{AdapterTraceFiller, TraceFiller, get_record_from_slice},
    system::memory::MemoryAuxColsFactory,
};
use openvm_circuit_primitives::AlignedBytesBorrow;
use openvm_stark_backend::p3_field::PrimeField32;
use std::borrow::BorrowMut;

const ZERO: Block = [[0; 4]; 32];
#[derive(AlignedBytesBorrow, Clone, Copy)]
#[repr(C, align(4))]
pub(super) struct Row {
    pub(super) tag: u32,
    pub(super) step: u32,
    pub(super) reads: u32,
    pub(super) data: [Block; 2],
    pub(super) result: Block,
}

/// Materialize and count all V requests before recording row zero.
/// Only the preflight execution retains intermediate values for the trace.
pub(super) fn run<const RECORD: bool>(mut x: Block, tag: u32) -> (Block, Vec<Row>) {
    let mut rows = if RECORD {
        Vec::<Row>::with_capacity(HEIGHT)
    } else {
        Vec::new()
    };
    let mut v = Vec::with_capacity(N);
    for step in 0..HEIGHT {
        let y = if step < N {
            v.push(x);
            ZERO
        } else {
            let j = (u32::from_le_bytes(x[16]) as usize) & (N - 1);
            if RECORD {
                rows[j].reads += 1;
            }
            v[j]
        };
        if RECORD {
            rows.push(Row {
                tag,
                step: step as u32,
                reads: 0,
                data: [x, y],
                result: ZERO,
            });
        }
        x = mix::transform::<32, 256>([x, y]);
    }
    if RECORD {
        rows[0].result = x;
    }
    (x, rows)
}

pub(super) struct Filler {
    pub adapter: HeapFiller,
    pub core: mix::Filler<32, 64, 256>,
}
impl<F: PrimeField32> TraceFiller<F> for Filler {
    fn fill_trace_row(&self, mem: &MemoryAuxColsFactory<F>, row: &mut [F]) {
        let (heap, mut rest) = row.split_at_mut(<HeapFiller as AdapterTraceFiller<F>>::WIDTH);
        // SAFETY: preflight wrote exactly one aligned Row after the adapter
        // record in each occupied trace row. Copy before reusing the space.
        let raw: &Row = unsafe { get_record_from_slice(&mut rest, ()) };
        let r = *raw;
        if r.step == 0 {
            self.adapter.fill_trace_row(mem, heap);
        } else {
            heap.fill(F::ZERO);
            let h: &mut HeapCols<F> = heap.borrow_mut();
            h.from_state.timestamp = F::from_u32(r.tag);
        }
        let (metadata, core) = rest.split_at_mut(Meta::<u8>::width());
        let m: &mut Meta<F> = metadata.borrow_mut();
        let i = r.step % N as u32;
        m.first = F::from_bool(r.step == 0);
        m.reading = F::from_bool(r.step >= N as u32);
        m.i = F::from_u32(i);
        m.reads = F::from_u32(r.reads);
        self.core.range.add_count(i, 10);
        let byte = u32::from(r.data[0][16][1]);
        m.index_lo = F::from_u32(byte & 3);
        if r.step >= N as u32 {
            self.core.range.add_count(byte & 3, 2);
            self.core.range.add_count(byte >> 2, 6);
        }
        if r.step == 0 {
            for w in r.result {
                for [a, b] in w.as_chunks::<2>().0 {
                    self.core.bitwise.request_range(*a as u32, *b as u32);
                }
            }
        }
        m.result = r.result.map(|w| w.map(F::from_u8));
        self.core
            .fill(mix::Record { inputs: r.data }, core.borrow_mut());
    }
}
