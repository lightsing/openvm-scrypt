//! Both senders use a single, private permutation bus. A message contains
//! both operands and the complete result of the pure Salsa20/8(a XOR b)
//! relation. No execution ID is needed: any witness for that tuple suffices.
//! The memory interface and ROMix table links stay on their respective sides.
use super::super::{HEIGHT, trace::Row};
use super::steps::{Step, StepsChip};
use crate::{AdapterAir, AdapterFiller, F, SC, VmAirWrapper, air, mix, opcode};
use openvm_circuit::{
    arch::{
        AdapterAirContext, AdapterTraceFiller, MatrixRecordArena, MinimalInstruction, TraceFiller,
        VecHeapAdapterInterface, VmCoreAir, get_record_from_slice,
    },
    system::memory::MemoryAuxColsFactory,
};
use openvm_circuit_primitives::{
    AlignedBorrow, Chip, ColumnsAir,
    bitwise_op_lookup::{BitwiseOperationLookupBus, SharedBitwiseOperationLookupChip},
    utils::next_power_of_two_or_zero,
    var_range::SharedVariableRangeCheckerChip,
};
use openvm_stark_backend::{
    BaseAirWithPublicValues, PartitionedBaseAir,
    interaction::{InteractionBuilder, PermutationCheckBus},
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

type Half<T> = [[T; 4]; 16];
type Block<T> = [[T; 4]; 32];
type Port<T> = VecHeapAdapterInterface<T, 2, 16, 16, 4, 4>;
pub(super) type State<T> = air::Cols<T, 16, 16, 128>;
pub(super) type Jobs = Arc<Mutex<Vec<mix::Record<16>>>>;
pub(super) type GuestAir = VmAirWrapper<AdapterAir<16>, Salsa8RequestAir>;

// Keep the bus key below OpenVM's interaction length bound. Both ends
// must independently check every byte BEFORE packing to 16 bits.
pub(super) fn message<AB: InteractionBuilder>(
    a: &Half<AB::Var>,
    b: &Half<AB::Var>,
    out: &Half<AB::Var>,
) -> [AB::Expr; 96] {
    from_fn(|i| {
        let half = [a, b, out][i / 32];
        let word = half[(i / 2) % 16];
        let lo = (i % 2) * 2;
        word[lo] + word[lo + 1] * AB::F::from_u32(256)
    })
}

fn check_bytes<AB: InteractionBuilder>(
    b: &mut AB,
    lookup: BitwiseOperationLookupBus,
    bytes: &[AB::Var],
    flag: AB::Var,
) {
    for &[x, y] in bytes.as_chunks::<2>().0 {
        lookup.send_range(x, y).eval(b, flag);
    }
}
fn count_bytes(lookup: &SharedBitwiseOperationLookupChip<8>, bytes: &[u8]) {
    for &[x, y] in bytes.as_chunks::<2>().0 {
        lookup.request_range(x.into(), y.into());
    }
}

// External SALSA8_XOR reads two aligned operands and writes one result.
// The adapter never sees any internal ROMix call.
#[derive(AlignedBorrow)]
#[repr(C)]
pub(super) struct Request<T> {
    pub active: T,
    pub input: [Half<T>; 2],
    pub out: Half<T>,
}
#[derive(Clone, Copy)]
pub(super) struct Salsa8RequestAir {
    pub bus: PermutationCheckBus,
    pub bitwise: BitwiseOperationLookupBus,
}
impl ColumnsAir for Salsa8RequestAir {}
impl<T: Field> BaseAir<T> for Salsa8RequestAir {
    fn width(&self) -> usize {
        Request::<u8>::width()
    }
}
impl<T: Field> BaseAirWithPublicValues<T> for Salsa8RequestAir {}
impl<AB: InteractionBuilder> VmCoreAir<AB, Port<AB::Expr>> for Salsa8RequestAir {
    fn start_offset(&self) -> usize {
        opcode(128)
    }
    fn eval(
        &self,
        b: &mut AB,
        data: &[AB::Var],
        _: AB::Var,
    ) -> AdapterAirContext<AB::Expr, Port<AB::Expr>> {
        let q: &Request<AB::Var> = data.borrow();
        b.assert_bool(q.active);
        for part in [&q.input[0], &q.input[1], &q.out] {
            check_bytes(b, self.bitwise, part.as_flattened(), q.active);
        }
        self.bus
            .send(b, message::<AB>(&q.input[0], &q.input[1], &q.out), q.active);
        AdapterAirContext {
            to_pc: None,
            reads: q.input.map(|v| v.map(|w| w.map(Into::into))),
            writes: q.out.map(|w| w.map(Into::into)),
            instruction: MinimalInstruction {
                is_valid: q.active.into(),
                opcode: AB::Expr::from_usize(opcode(128)),
            },
        }
    }
}

pub(super) struct GuestFiller {
    pub adapter: AdapterFiller<16>,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
    pub jobs: Jobs,
}
impl TraceFiller<F> for GuestFiller {
    fn fill_trace(
        &self,
        mem: &MemoryAuxColsFactory<F>,
        trace: &mut RowMajorMatrix<F>,
        used: usize,
    ) {
        let mut jobs = self.jobs.lock().unwrap();
        jobs.reserve(used);
        for row in trace.values.chunks_exact_mut(trace.width).take(used) {
            let (heap, mut core) =
                row.split_at_mut(<AdapterFiller<16> as AdapterTraceFiller<F>>::WIDTH);
            self.adapter.fill_trace_row(mem, heap);
            // SAFETY: MixExecutor<16,128> wrote a fixed aligned record at preflight.
            let record: &mix::Record<16> = unsafe { get_record_from_slice(&mut core, ()) };
            let record = *record;
            let [a, b] = record.inputs;
            let out = mix::transform::<16, 128>([a, b]);
            for part in [&a, &b, &out] {
                count_bytes(&self.bitwise, part.as_flattened());
            }
            let q: &mut Request<F> = core.borrow_mut();
            q.active = F::ONE;
            q.input = record.inputs.map(|v| v.map(|w| w.map(F::from_u8)));
            q.out = out.map(|w| w.map(F::from_u8));
            jobs.push(record);
        }
    }
}

// One arithmetic AIR with no guest load/store or ROMix metadata.
#[derive(Clone, Copy)]
pub(super) struct Salsa8PermAir {
    pub bus: PermutationCheckBus,
    pub core: air::SalsaAir<16, 16, 128>,
}
impl ColumnsAir for Salsa8PermAir {}
impl<T: Field> BaseAir<T> for Salsa8PermAir {
    fn width(&self) -> usize {
        State::<u8>::width()
    }
}
impl<T: Field> BaseAirWithPublicValues<T> for Salsa8PermAir {}
impl<T: Field> PartitionedBaseAir<T> for Salsa8PermAir {}
impl<AB: InteractionBuilder> Air<AB> for Salsa8PermAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let row = main.row_slice(0).unwrap();
        let c: &State<AB::Var> = row.as_ref().borrow();
        // The existing core checks both operands by XOR lookup, and its
        // output bytes by range checks. The pc argument is unused.
        self.core.eval(b, &row, c.active);
        self.bus
            .receive(b, message::<AB>(&c.input[0], &c.input[1], &c.out), c.active);
    }
}

pub(super) struct Salsa8PermChip {
    pub jobs: Jobs,
    pub bitwise: SharedBitwiseOperationLookupChip<8>,
    pub range: SharedVariableRangeCheckerChip,
}
impl Salsa8PermChip {
    pub(super) fn matrix(&self) -> RowMajorMatrix<F> {
        let jobs = std::mem::take(&mut *self.jobs.lock().unwrap());
        let width = State::<u8>::width();
        let mut data = F::zero_vec(width * next_power_of_two_or_zero(jobs.len()));
        let core = mix::Filler::<16, 16, 128> {
            adapter: AdapterFiller::new(29, self.bitwise.clone()),
            bitwise: self.bitwise.clone(),
            range: self.range.clone(),
        };
        for (job, row) in jobs.into_iter().zip(data.chunks_exact_mut(width)) {
            core.fill(job, row.borrow_mut());
        }
        RowMajorMatrix::new(data, width)
    }
}
impl Chip<MatrixRecordArena<F>, CpuBackend<SC>> for Salsa8PermChip {
    fn generate_proving_ctx(&self, _: MatrixRecordArena<F>) -> AirProvingContext<CpuBackend<SC>> {
        AirProvingContext::simple_no_pis(self.matrix())
    }
}
#[cfg(test)]
impl Chip<(), CpuBackend<SC>> for Salsa8PermChip {
    fn generate_proving_ctx(&self, _: ()) -> AirProvingContext<CpuBackend<SC>> {
        AirProvingContext::simple_no_pis(self.matrix())
    }
}

// A ROMix step binds X, V and the next block and sends two Salsa requests.
// The shared steps module enforces V addressing, phase, and state continuity.
#[derive(AlignedBorrow)]
#[repr(C)]
pub(super) struct Transition<T> {
    pub active: T,
    pub input: [Block<T>; 2],
    pub mixed: Block<T>,
    pub out: Block<T>,
}
pub(super) const WIDTH: usize = Step::<u8>::width() + Transition::<u8>::width();
impl<T: Copy> Transition<T> {
    pub(super) fn eval<AB: InteractionBuilder<Var = T>>(
        &self,
        b: &mut AB,
        bitwise: BitwiseOperationLookupBus,
        bus: PermutationCheckBus,
    ) {
        let flag = self.active;
        b.assert_bool(flag);
        for i in 0..32 {
            for j in 0..4 {
                bitwise
                    .send_xor(self.input[0][i][j], self.input[1][i][j], self.mixed[i][j])
                    .eval(b, flag);
            }
        }
        check_bytes(b, bitwise, self.out.as_flattened(), flag);
        let [a, d] = self.mixed.as_chunks::<16>().0 else {
            unreachable!()
        };
        let [y0, y1] = self.out.as_chunks::<16>().0 else {
            unreachable!()
        };
        bus.send(b, message::<AB>(a, d, y0), flag);
        bus.send(b, message::<AB>(y0, d, y1), flag);
    }
}
pub(super) fn fill(
    chip: &StepsChip,
    r: &Row,
    out: &Block<u8>,
    jobs: &mut Vec<mix::Record<16>>,
    data: &mut [F],
) {
    let c: &mut Transition<F> = data.borrow_mut();
    let [x, v] = r.data;
    let mixed: Block<u8> = from_fn(|i| {
        from_fn(|j| {
            chip.bitwise.request_xor(x[i][j].into(), v[i][j].into());
            x[i][j] ^ v[i][j]
        })
    });
    count_bytes(&chip.bitwise, out.as_flattened());
    c.active = F::ONE;
    c.input = r.data.map(|v| v.map(|w| w.map(F::from_u8)));
    c.mixed = mixed.map(|w| w.map(F::from_u8));
    c.out = out.map(|w| w.map(F::from_u8));
    let [a, d] = mixed.as_chunks::<16>().0 else {
        unreachable!()
    };
    let y0 = out.as_chunks::<16>().0[0];
    jobs.push(mix::Record { inputs: [*a, *d] });
    jobs.push(mix::Record { inputs: [y0, *d] });
}
pub(super) const CALLS: usize = 2 * HEIGHT;
