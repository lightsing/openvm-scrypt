use super::*;
use openvm_circuit::arch::{AdapterAirContext, MinimalInstruction, VmAdapterAir, VmCoreAir};
use openvm_circuit_primitives::{AlignedBorrow, ColumnsAir};
use openvm_stark_backend::{
    BaseAirWithPublicValues, PartitionedBaseAir,
    interaction::InteractionBuilder,
    p3_air::{Air, BaseAir},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::Matrix,
};
use std::borrow::Borrow;

/// The tag is the timestamp in the heap adapter. It is linked by the chain
/// to an actual instruction on step zero. Other rows do not touch VM memory.
#[derive(AlignedBorrow)]
#[repr(C)]
pub(super) struct Meta<T> {
    pub first: T,
    pub reading: T,
    pub i: T,
    pub index_lo: T,
    pub reads: T,
    pub result: [[T; 4]; 32],
}

#[derive(Clone, Copy)]
pub(super) struct RomixAir {
    pub adapter: Heap,
    pub core: Core,
    pub chain: PermutationCheckBus,
    pub v: LookupBus,
}
impl ColumnsAir for RomixAir {}
impl<F: Field> BaseAir<F> for RomixAir {
    fn width(&self) -> usize {
        HeapCols::<u8>::width() + Meta::<u8>::width() + crate::air::Cols::<u8, 32, 64, 256>::width()
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for RomixAir {}
impl<F: Field> PartitionedBaseAir<F> for RomixAir {}

impl<AB: InteractionBuilder> Air<AB> for RomixAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let row = main.row_slice(0).expect("one local row");
        let (heap, other) = row.split_at(HeapCols::<u8>::width());
        let (meta, core) = other.split_at(Meta::<u8>::width());
        let h: &HeapCols<AB::Var> = heap.borrow();
        let m: &Meta<AB::Var> = meta.borrow();
        let cols: &crate::air::Cols<AB::Var, 32, 64, 256> = core.borrow();
        // Reuse all checks from the two-input block function, including
        // byte ranges, internal XOR, both Salsa calls, and feed-forward.
        let ctx = self.core.eval(b, core, h.from_state.pc);
        let active = cols.active;
        b.assert_bool(m.first);
        b.assert_bool(m.reading);
        b.assert_zero(m.first * (AB::Expr::ONE - active));
        b.assert_zero(m.reading * (AB::Expr::ONE - active));
        self.core.range.range_check(m.i, 10).eval(b, active);
        let step = m.i + m.reading * AB::F::from_usize(N);
        b.assert_zero(m.first * step.clone());

        let input = ctx.reads[0].clone();
        let result = m.result.map(|word| word.map(Into::<AB::Expr>::into));
        self.adapter.eval(
            b,
            heap,
            AdapterAirContext {
                to_pc: None,
                reads: [input.clone()],
                writes: result.clone(),
                instruction: MinimalInstruction {
                    is_valid: m.first.into(),
                    opcode: AB::Expr::from_usize(OP),
                },
            },
        );
        let tag: AB::Expr = h.from_state.timestamp.into();
        // A message may contain at most 128 elements including the bus ID.
        // Pack only byte-constrained pairs. In particular the adapter's returned
        // bytes need their own range checks since they are not a core output here.
        for w in m.result {
            for h in [0, 2] {
                self.core
                    .bitwise
                    .send_range(w[h], w[h + 1])
                    .eval(b, m.first);
            }
        }
        let pack = |[a, b, c, d]: [AB::Expr; 4]| {
            [a + b * AB::F::from_u32(256), c + d * AB::F::from_u32(256)]
        };
        // A chain has exactly one source (the VM instruction), strictly
        // increasing steps 0..2047, and one terminal value at step 2048.
        // No output has index zero, so active step zero must be the source.
        self.chain.send(
            b,
            [tag.clone(), step.clone() + AB::Expr::ONE]
                .into_iter()
                .chain(ctx.writes.into_iter().flat_map(pack)),
            active,
        );
        self.chain.receive(
            b,
            [tag.clone(), step]
                .into_iter()
                .chain(input.clone().into_iter().flat_map(pack)),
            active - m.first,
        );
        self.chain.receive(
            b,
            [tag.clone(), AB::Expr::from_usize(HEIGHT)]
                .into_iter()
                .chain(result.into_iter().flat_map(pack)),
            m.first,
        );

        // Only pre-transition states of the first 1024 rows can supply
        // a V entry. The second operand is zero in this phase.
        let storing = active - m.reading;
        b.assert_zero((AB::Expr::ONE - storing.clone()) * m.reads);
        for byte in cols.input[1].iter().flatten() {
            b.assert_zero(storing.clone() * *byte);
        }
        self.v.add_key_with_lookups(
            b,
            [tag.clone(), m.i.into()]
                .into_iter()
                .chain(input.into_iter().flat_map(pack)),
            m.reads,
        );
        // Integerify(X) mod 1024 uses byte 64 and the low two bits of byte 65.
        let hi = (cols.input[0][16][1] - m.index_lo) * AB::F::from_u32(4).inverse();
        self.core
            .range
            .range_check(m.index_lo, 2)
            .eval(b, m.reading);
        self.core.range.range_check(hi, 6).eval(b, m.reading);
        let index = cols.input[0][16][0] + m.index_lo * AB::F::from_u32(256);
        self.v.lookup_key(
            b,
            [tag, index]
                .into_iter()
                .chain(ctx.reads[1].clone().into_iter().flat_map(pack)),
            m.reading,
        );
    }
}
