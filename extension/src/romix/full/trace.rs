//! Controller witness, SHA-256 request records, and ROMix inputs.
//! The SDK generates the controller trace before its two periphery traces.
use super::steps::Inputs;
use super::{HeapFiller, SHA_COUNT, controller::Cols, schedule};
use crate::F;
use openvm_circuit::{
    arch::{
        AdapterTraceFiller, Arena, MatrixRecordArena, MultiRowLayout, RecordArena,
        RowMajorMatrixArena, TraceFiller, get_record_from_slice,
    },
    system::memory::MemoryAuxColsFactory,
};
use openvm_circuit_primitives::{
    AlignedBytesBorrow, bitwise_op_lookup::SharedBitwiseOperationLookupChip,
};
use openvm_sha2_air::{Sha2Variant, Sha256Config};
use openvm_sha2_circuit::{Sha2MainChipConfig, Sha2Metadata, Sha2RecordMut, Sha2SharedRecords};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, p3_matrix::dense::RowMajorMatrix};
use std::{
    borrow::BorrowMut,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, AlignedBytesBorrow)]
#[repr(C, align(4))]
pub(super) struct Header(pub [[u8; 4]; 20]);
pub(super) type ShaRecords = Arc<Mutex<Option<Sha2SharedRecords<F>>>>;

pub(super) struct Filler {
    pub adapter: HeapFiller,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
    pub inputs: Inputs,
    pub sha: ShaRecords,
}
impl TraceFiller<F> for Filler {
    fn fill_trace(
        &self,
        mem: &MemoryAuxColsFactory<F>,
        trace: &mut RowMajorMatrix<F>,
        rows_used: usize,
    ) {
        let count = rows_used * SHA_COUNT;
        let mut arena = MatrixRecordArena::<F>::with_capacity(count, Sha256Config::MAIN_CHIP_WIDTH);
        let mut inputs = Vec::with_capacity(rows_used);
        for (i, row) in trace
            .values
            .chunks_exact_mut(trace.width)
            .take(rows_used)
            .enumerate()
        {
            let (heap, mut data) = row.split_at_mut(<HeapFiller as AdapterTraceFiller<F>>::WIDTH);
            self.adapter.fill_trace_row(mem, heap);
            // SAFETY: preflight wrote an aligned Header to the core area.
            // Copy out the entire header before overwriting this record.
            let record: &Header = unsafe { get_record_from_slice(&mut data, ()) };
            let header = record.0;
            let (_, w) = schedule::execute(header);
            let c: &mut Cols<F> = data.borrow_mut();
            c.active = F::ONE;
            c.id = F::from_usize(i);
            c.header = header.map(|word| word.map(F::from_u8));
            for (idx, comp) in w.states.iter().enumerate() {
                c.states[idx] = comp.out.map(F::from_u8);
                let record: Sha2RecordMut = arena.alloc(MultiRowLayout::new(Sha2Metadata {
                    variant: Sha2Variant::Sha256,
                }));
                record.inner.variant = Sha2Variant::Sha256;
                record.prev_state.copy_from_slice(&comp.prev);
                record.message_bytes.copy_from_slice(&comp.msg);
                record.new_state.copy_from_slice(&comp.out);
            }
            for (idx, mask) in [0x36, 0x5c].into_iter().enumerate() {
                c.masked[idx] = w.keyed[idx].map(F::from_u8);
                for byte in w.states[1].out {
                    self.bitwise.request_xor(u32::from(byte), mask);
                }
            }
            for [a, b] in w.mixed.as_flattened().as_chunks::<2>().0 {
                self.bitwise.request_range(u32::from(*a), u32::from(*b));
            }
            c.mixed = std::array::from_fn(|i| F::from_u8(w.mixed.as_flattened()[i]));
            inputs.push(w.input);
        }
        *self.inputs.lock().unwrap() = inputs;
        *self.sha.lock().unwrap() = Some(Sha2SharedRecords {
            num_records: count,
            matrix: arena.into_matrix(),
        });
    }
}
