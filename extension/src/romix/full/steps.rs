//! Periphery AIR for the 2048 state transitions of each fixed scrypt.
//! The controller supplies and consumes the two boundary messages.
use super::super::{Core, HEIGHT, N, trace::run};
use super::{Block, controller::packed, shared, split};
use crate::{AdapterFiller, F, SC, mix};
use openvm_circuit::arch::MatrixRecordArena;
use openvm_circuit::arch::VmCoreAir;
use openvm_circuit_primitives::{
    AlignedBorrow, Chip, ColumnsAir, bitwise_op_lookup::SharedBitwiseOperationLookupChip,
    utils::next_power_of_two_or_zero, var_range::SharedVariableRangeCheckerChip,
};
use openvm_stark_backend::{
    BaseAirWithPublicValues, PartitionedBaseAir,
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, BaseAir},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{Matrix, dense::RowMajorMatrix},
    prover::AirProvingContext,
};
use openvm_stark_sdk::openvm_cpu_backend::CpuBackend;
use std::{
    array::from_fn,
    borrow::{Borrow, BorrowMut},
    sync::{Arc, Mutex},
};

#[repr(C)]
#[derive(AlignedBorrow)]
pub(super) struct Step<T> {
    pub id: T,
    pub reading: T,
    pub i: T,
    pub index_lo: T,
    pub uses: T,
}
type State<T> = crate::air::Cols<T, 32, 64, 256>;
const WIDTH: usize = Step::<u8>::width() + State::<u8>::width();

#[derive(Clone, Copy)]
pub(super) enum Path<T> {
    Full,
    Split,
    Shared(T),
    Fused(T),
}
impl<T> Path<T> {
    fn width(&self) -> usize {
        match self {
            Self::Full => WIDTH,
            Self::Split => split::WIDTH,
            Self::Shared(_) => shared::WIDTH,
            Self::Fused(_) => WIDTH + 1,
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct ScryptStepsAir {
    pub path: Path<PermutationCheckBus>,
    pub chain: PermutationCheckBus,
    pub table: LookupBus,
    pub core: Core,
}
impl ColumnsAir for ScryptStepsAir {}
impl<T: Field> BaseAir<T> for ScryptStepsAir {
    fn width(&self) -> usize {
        self.path.width()
    }
}
impl<T: Field> BaseAirWithPublicValues<T> for ScryptStepsAir {}
impl<T: Field> PartitionedBaseAir<T> for ScryptStepsAir {}

impl<AB: InteractionBuilder> Air<AB> for ScryptStepsAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local = main.row_slice(0).unwrap();
        if matches!(self.path, Path::Split) {
            return split::eval(self, b, &local);
        }
        let (control, data) = local.split_at(Step::<u8>::width());
        let m: &Step<AB::Var> = control.borrow();
        let (active, operands, result) = match self.path {
            Path::Shared(bus) => {
                let c: &shared::Transition<AB::Var> = data.borrow();
                c.eval(b, self.core.bitwise, bus);
                (c.active.into(), &c.input, &c.out)
            }
            Path::Full => {
                let c: &State<AB::Var> = data.borrow();
                self.core.eval(b, data, m.id);
                (c.active.into(), &c.input, &c.out)
            }
            Path::Fused(bus) => {
                let (&direct, cols) = data.split_last().unwrap();
                let c: &State<AB::Var> = cols.borrow();
                self.core.eval(b, cols, m.id);
                b.assert_bool(direct);
                b.assert_zero(direct * (AB::Expr::ONE - c.active));
                // pre[0..32] = X XOR V, split into the two input halves
                // of the first Salsa. Its output is exactly out[0..16].
                // A standalone job uses that checked relation. It cannot
                // simultaneously enter the ROMix chain or register V.
                let halves = c.pre.as_chunks::<16>().0;
                let y0 = &c.out.as_chunks::<16>().0[0];
                bus.receive(b, shared::message::<AB>(&halves[0], &halves[1], y0), direct);
                (c.active - direct, &c.input, &c.out)
            }
            Path::Split => unreachable!(),
        };
        b.assert_bool(m.reading);
        b.assert_zero(m.reading * (AB::Expr::ONE - active.clone()));
        self.core.range.range_check(m.i, 10).eval(b, active.clone());
        let at = m.i + m.reading * AB::F::from_usize(N);
        let tag: AB::Expr = m.id.into();
        let input = from_fn(|i| operands[0][i / 4][i % 4].into());
        let output = from_fn(|i| result[i / 4][i % 4].into());
        self.chain.receive(
            b,
            [tag.clone(), at.clone()]
                .into_iter()
                .chain(packed(input.clone())),
            active.clone(),
        );
        self.chain.send(
            b,
            [tag.clone(), at + AB::Expr::ONE]
                .into_iter()
                .chain(packed(output)),
            active.clone(),
        );

        let storing = active - m.reading;
        b.assert_zero(m.uses * (AB::Expr::ONE - storing.clone()));
        for byte in operands[1].iter().flatten() {
            b.assert_zero(storing.clone() * *byte);
        }
        self.table.add_key_with_lookups(
            b,
            [tag.clone(), m.i.into()].into_iter().chain(packed(input)),
            m.uses,
        );
        let high = (operands[0][16][1] - m.index_lo) * AB::F::from_u32(4).inverse();
        self.core
            .range
            .range_check(m.index_lo, 2)
            .eval(b, m.reading);
        self.core.range.range_check(high, 6).eval(b, m.reading);
        let j = operands[0][16][0] + m.index_lo * AB::F::from_u32(256);
        let rhs = from_fn(|i| operands[1][i / 4][i % 4].into());
        self.table
            .lookup_key(b, [tag, j].into_iter().chain(packed(rhs)), m.reading);
    }
}

pub(super) type Inputs = Arc<Mutex<Vec<Block>>>;
pub(super) struct StepsChip {
    pub path: Path<shared::Jobs>,
    pub inputs: Inputs,
    pub standalone: Option<Inputs>,
    pub range: SharedVariableRangeCheckerChip,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
}

impl StepsChip {
    pub(super) fn matrix(&self) -> RowMajorMatrix<F> {
        if matches!(self.path, Path::Split) {
            return split::matrix(self);
        }
        let inputs = std::mem::take(&mut *self.inputs.lock().unwrap());
        let direct = if let Path::Fused(q) = &self.path {
            std::mem::take(&mut *q.lock().unwrap())
        } else {
            Vec::new()
        };
        let standalone = self
            .standalone
            .as_ref()
            .map(|q| std::mem::take(&mut *q.lock().unwrap()))
            .unwrap_or_default();
        let internal = (inputs.len() + standalone.len()) * HEIGHT;
        let height = next_power_of_two_or_zero(internal + direct.len());
        let width = self.path.width();
        let mut data = F::zero_vec(width * height);
        let mut jobs = if let Path::Shared(queue) = &self.path {
            let mut q = queue.lock().unwrap();
            q.reserve(inputs.len() * shared::CALLS);
            Some(q)
        } else {
            None
        };
        let core = mix::Filler::<32, 64, 256> {
            adapter: AdapterFiller::new(29, self.bitwise.clone()),
            bitwise: self.bitwise.clone(),
            range: self.range.clone(),
        };
        // The same request ID keys both the state chain and V table.
        // Payloads from different instructions may never share an ID.
        let work = inputs.into_iter().enumerate().chain(
            standalone
                .into_iter()
                .enumerate()
                .map(|(i, x)| (super::unified::BASE + i, x)),
        );
        for (slot, (id, input)) in work.enumerate() {
            let (_, records) = run::<true>(input, id as u32);
            for (idx, r) in records.iter().enumerate() {
                let offset = (slot * HEIGHT + r.step as usize) * width;
                let (left, right) = data[offset..offset + width].split_at_mut(Step::<u8>::width());
                let m: &mut Step<F> = left.borrow_mut();
                m.id = F::from_usize(id);
                m.reading = F::from_bool(r.step >= N as u32);
                let i = r.step % N as u32;
                self.range.add_count(i, 10);
                m.i = F::from_u32(i);
                m.uses = F::from_u32(r.reads);
                let byte = u32::from(r.data[0][16][1]);
                m.index_lo = F::from_u32(byte & 3);
                if r.step >= N as u32 {
                    self.range.add_count(byte & 3, 2);
                    self.range.add_count(byte >> 2, 6);
                }
                if let Some(queue) = &mut jobs {
                    let out = records
                        .get(idx + 1)
                        .map_or(&records[0].result, |n| &n.data[0]);
                    shared::fill(self, r, out, queue, right);
                } else {
                    core.fill(
                        mix::Record { inputs: r.data },
                        right[..State::<u8>::width()].borrow_mut(),
                    );
                }
            }
        }
        // For (A, B) choose X = A || B and V = 0. The first output is
        // Salsa20/8(A XOR B). This favors rdoge: a standalone request
        // pays for a whole BlockMix but the hot path has no inner bus.
        for (job, row) in direct
            .into_iter()
            .zip(data[internal * width..].chunks_exact_mut(width))
        {
            let x: Block = job.inputs.as_flattened().try_into().unwrap();
            row[WIDTH] = F::ONE;
            core.fill(
                mix::Record {
                    inputs: [x, [[0; 4]; 32]],
                },
                row[Step::<u8>::width()..WIDTH].borrow_mut(),
            );
        }
        RowMajorMatrix::new(data, width)
    }
}
impl Chip<MatrixRecordArena<F>, CpuBackend<SC>> for StepsChip {
    fn generate_proving_ctx(&self, _: MatrixRecordArena<F>) -> AirProvingContext<CpuBackend<SC>> {
        AirProvingContext::simple_no_pis(self.matrix())
    }
}

#[cfg(test)]
impl Chip<(), CpuBackend<SC>> for StepsChip {
    fn generate_proving_ctx(&self, _: ()) -> AirProvingContext<CpuBackend<SC>> {
        AirProvingContext::simple_no_pis(self.matrix())
    }
}
