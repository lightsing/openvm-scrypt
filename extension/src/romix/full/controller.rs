//! A controller for the fixed header-to-digest instruction. Its 17 SHA-256
//! requests go to OpenVM's block hasher under a layout-specific namespace.
//! The ROMix input and output are linked by the exact same instance ID.
use super::super::HEIGHT;
use super::{
    Heap, HeapCols, OP, SHA_COUNT,
    schedule::{self, Backend},
};
use openvm_circuit::arch::{AdapterAirContext, MinimalInstruction, VmAdapterAir};
use openvm_circuit_primitives::{
    AlignedBorrow, ColumnsAir, bitwise_op_lookup::BitwiseOperationLookupBus,
};
use openvm_sha2_circuit::MessageType;
use openvm_stark_backend::{
    BaseAirWithPublicValues, PartitionedBaseAir,
    interaction::{InteractionBuilder, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::Matrix,
};
use std::{array::from_fn, borrow::Borrow};

#[repr(C)]
#[derive(AlignedBorrow)]
pub(super) struct Cols<T> {
    pub active: T,
    pub id: T,
    pub header: [[T; 4]; 20],
    pub states: [[T; 32]; SHA_COUNT],
    pub masked: [[T; 32]; 2],
    pub mixed: [T; 128],
}

#[derive(Clone, Copy)]
pub(super) struct ControllerAir {
    pub adapter: Heap,
    pub sha: PermutationCheckBus,
    pub sha_base: usize,
    pub chain: PermutationCheckBus,
    pub bitwise: BitwiseOperationLookupBus,
}
impl ColumnsAir for ControllerAir {}
impl<F: Field> BaseAir<F> for ControllerAir {
    fn width(&self) -> usize {
        HeapCols::<u8>::width() + Cols::<u8>::width()
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for ControllerAir {}
impl<F: Field> PartitionedBaseAir<F> for ControllerAir {}

struct Eval<'a, AB: InteractionBuilder> {
    air: &'a ControllerAir,
    b: &'a mut AB,
    c: &'a Cols<AB::Var>,
    op: usize,
    key: usize,
}

/// Only call on byte-checked inputs. The maximum value of a pair is 65535.
pub(super) fn packed<T: PrimeCharacteristicRing>(bytes: [T; 128]) -> impl Iterator<Item = T> {
    (0..64).map(move |i| bytes[2 * i].clone() + bytes[2 * i + 1].clone() * T::from_u32(256))
}
impl<AB: InteractionBuilder> Backend for Eval<'_, AB> {
    type Byte = AB::Expr;
    fn byte(b: u8) -> AB::Expr {
        AB::Expr::from_u8(b)
    }
    fn compress(&mut self, state: [AB::Expr; 32], msg: [AB::Expr; 64]) -> [AB::Expr; 32] {
        let request = self.c.id * AB::F::from_usize(SHA_COUNT)
            + AB::Expr::from_usize(self.air.sha_base + self.op);
        let out = self.c.states[self.op].map(Into::<AB::Expr>::into);
        self.op += 1;
        let prev = state
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[lo, hi]| lo.clone() + hi.clone() * AB::F::from_u32(256));
        self.air.sha.send(
            self.b,
            [AB::Expr::from_u8(MessageType::State as u8), request.clone()]
                .into_iter()
                .chain(prev)
                .chain(out.iter().cloned()),
            self.c.active,
        );
        for (kind, part) in [MessageType::Message1, MessageType::Message2]
            .into_iter()
            .zip(msg.chunks_exact(32))
        {
            self.air.sha.send(
                self.b,
                [AB::Expr::from_u8(kind as u8), request.clone()]
                    .into_iter()
                    .chain(part.iter().cloned()),
                self.c.active,
            );
        }
        out
    }
    fn key_pad(&mut self, key: &[AB::Expr; 32], mask: u8) -> [AB::Expr; 32] {
        let value = self.c.masked[self.key];
        self.key += 1;
        for (x, z) in key.iter().zip(value) {
            self.air
                .bitwise
                .send_xor(x.clone(), AB::Expr::from_u8(mask), z)
                .eval(self.b, self.c.active);
        }
        value.map(Into::into)
    }
    fn romix(&mut self, x: [AB::Expr; 128]) -> [AB::Expr; 128] {
        let tag: AB::Expr = self.c.id.into();
        let result = self.c.mixed.map(Into::<AB::Expr>::into);
        // SHA outputs have byte checks in the block hasher. Also check the
        // returned ROMix state before packing it into 16-bit messages.
        for &[a, b] in self.c.mixed.as_chunks::<2>().0 {
            self.air
                .bitwise
                .send_range(a, b)
                .eval(self.b, self.c.active);
        }
        self.air.chain.send(
            self.b,
            [tag.clone(), AB::Expr::ZERO].into_iter().chain(packed(x)),
            self.c.active,
        );
        self.air.chain.receive(
            self.b,
            [tag, AB::Expr::from_usize(HEIGHT)]
                .into_iter()
                .chain(packed(result.clone())),
            self.c.active,
        );
        result
    }
}

impl<AB: InteractionBuilder> Air<AB> for ControllerAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let current = main.row_slice(0).unwrap();
        let next = main.row_slice(1).unwrap();
        let (heap, data) = current.split_at(HeapCols::<u8>::width());
        let c: &Cols<AB::Var> = data.borrow();
        let n: &Cols<AB::Var> = next[HeapCols::<u8>::width()..].borrow();
        b.assert_bool(c.active);
        b.when_first_row().assert_zero(c.id);
        b.when_transition().when(n.active).assert_one(c.active);
        b.when_transition()
            .when(n.active)
            .assert_eq(n.id, c.id + AB::F::ONE);
        let header = c.header.map(|v| v.map(Into::<AB::Expr>::into));
        let mut context = Eval {
            air: self,
            b,
            c,
            op: 0,
            key: 0,
        };
        let hash = schedule::scrypt(&mut context, from_fn(|i| header[i / 4][i % 4].clone()));
        assert_eq!(context.op, SHA_COUNT);
        self.adapter.eval(
            b,
            heap,
            AdapterAirContext {
                to_pc: None,
                instruction: MinimalInstruction {
                    is_valid: c.active.into(),
                    opcode: AB::Expr::from_usize(OP),
                },
                reads: [header],
                writes: from_fn(|i| from_fn(|j| hash[4 * i + j].clone())),
            },
        );
    }
}
