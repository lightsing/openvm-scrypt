//! Optional ROMIX_1024_R1 adapter for a controlled PBKDF2 experiment.
//! The guest and the fixed-header controller use the very same ROMix
//! transition AIR. This adapter has no private copy of the step function.
use super::super::{HEIGHT, Heap, HeapCols, HeapFiller, OP, trace::Row};
use super::{controller::packed, steps::Inputs, unified::BASE};
use crate::F;
use openvm_circuit::{
    arch::{
        AdapterAirContext, AdapterTraceFiller, MinimalInstruction, TraceFiller, VmAdapterAir,
        get_record_from_slice,
    },
    system::memory::MemoryAuxColsFactory,
};
use openvm_circuit_primitives::{
    AlignedBorrow, ColumnsAir,
    bitwise_op_lookup::{BitwiseOperationLookupBus, SharedBitwiseOperationLookupChip},
};
use openvm_stark_backend::{
    BaseAirWithPublicValues, PartitionedBaseAir,
    interaction::{InteractionBuilder, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{Matrix, dense::RowMajorMatrix},
};
use std::borrow::{Borrow, BorrowMut};

#[repr(C)]
#[derive(AlignedBorrow)]
pub(super) struct Cols<T> {
    pub active: T,
    pub id: T,
    pub input: [[T; 4]; 32],
    pub result: [[T; 4]; 32],
}

#[derive(Clone, Copy)]
pub(super) struct RomixRequestAir {
    pub adapter: Heap,
    pub chain: PermutationCheckBus,
    pub bitwise: BitwiseOperationLookupBus,
}
impl ColumnsAir for RomixRequestAir {}
impl<T: Field> BaseAir<T> for RomixRequestAir {
    fn width(&self) -> usize {
        HeapCols::<u8>::width() + Cols::<u8>::width()
    }
}
impl<T: Field> BaseAirWithPublicValues<T> for RomixRequestAir {}
impl<T: Field> PartitionedBaseAir<T> for RomixRequestAir {}
impl<AB: InteractionBuilder> Air<AB> for RomixRequestAir {
    fn eval(&self, b: &mut AB) {
        let m = b.main();
        let local = m.row_slice(0).unwrap();
        let next = m.row_slice(1).unwrap();
        let width = HeapCols::<u8>::width();
        let (heap, rest) = local.split_at(width);
        let c: &Cols<AB::Var> = rest.borrow();
        let n: &Cols<AB::Var> = next[width..].borrow();
        // Controller IDs are [0, BASE). Each direct call gets its own
        // consecutive ID starting at BASE, including repeated inputs.
        b.assert_bool(c.active);
        b.when_first_row()
            .when(c.active)
            .assert_eq(c.id, AB::F::from_usize(BASE));
        b.when_transition().when(n.active).assert_one(c.active);
        b.when_transition()
            .when(n.active)
            .assert_eq(n.id, c.id + AB::F::ONE);
        // The chain packs pairs as u16; constrain both bytes on this side.
        for w in c.input.iter().chain(&c.result) {
            for &[lo, hi] in w.as_chunks::<2>().0 {
                self.bitwise.send_range(lo, hi).eval(b, c.active);
            }
        }
        let message = |step, words: &[[AB::Var; 4]; 32]| {
            let bytes: [AB::Expr; 128] = std::array::from_fn(|i| words[i / 4][i % 4].into());
            [c.id.into(), AB::Expr::from_usize(step)]
                .into_iter()
                .chain(packed(bytes))
        };
        self.chain.send(b, message(0, &c.input), c.active);
        self.chain.receive(b, message(HEIGHT, &c.result), c.active);
        self.adapter.eval(
            b,
            heap,
            AdapterAirContext {
                to_pc: None,
                instruction: MinimalInstruction {
                    is_valid: c.active.into(),
                    opcode: AB::Expr::from_usize(OP),
                },
                reads: [c.input.map(|w| w.map(Into::into))],
                writes: c.result.map(|w| w.map(Into::into)),
            },
        );
    }
}

pub(super) struct Filler {
    pub adapter: HeapFiller,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
    pub inputs: Inputs,
}
impl TraceFiller<F> for Filler {
    fn fill_trace(
        &self,
        mem: &MemoryAuxColsFactory<F>,
        trace: &mut RowMajorMatrix<F>,
        used: usize,
    ) {
        let mut inputs = Vec::with_capacity(used);
        for (i, row) in trace
            .values
            .chunks_exact_mut(trace.width)
            .take(used)
            .enumerate()
        {
            let (heap, mut data) = row.split_at_mut(<HeapFiller as AdapterTraceFiller<F>>::WIDTH);
            self.adapter.fill_trace_row(mem, heap);
            // SAFETY: ROMix preflight records one aligned Row after the
            // adapter. Copy it before reusing the storage for field values.
            let rec: &Row = unsafe { get_record_from_slice(&mut data, ()) };
            let (input, result) = (rec.data[0], rec.result);
            let c: &mut Cols<F> = data.borrow_mut();
            c.active = F::ONE;
            c.id = F::from_usize(BASE + i);
            c.input = input.map(|w| w.map(F::from_u8));
            c.result = result.map(|w| w.map(F::from_u8));
            for w in input.iter().chain(&result) {
                for &[lo, hi] in w.as_chunks::<2>().0 {
                    self.bitwise.request_range(u32::from(lo), u32::from(hi));
                }
            }
            inputs.push(input);
        }
        *self.inputs.lock().unwrap() = inputs;
    }
}
