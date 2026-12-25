use super::super::HEIGHT;
use super::{Exec, HASH_ROWS, OP, Scrypt, schedule, trace::Header};
use openvm_circuit::{
    arch::{
        AdapterTraceExecutor, AnyEnum, E2PreCompute, EmptyAdapterCoreLayout, ExecuteFunc,
        ExecutionCtxTrait, ExecutionError, InterpreterExecutor, InterpreterMeteredExecutor,
        MeteredExecutionCtxTrait, PreflightExecutor, RecordArena, StaticProgramError, VmExecState,
        VmStateMut,
    },
    system::memory::online::{GuestMemory, TracingMemory},
};
use openvm_circuit_derive::create_handler;
use openvm_circuit_primitives::AlignedBytesBorrow;
use openvm_instructions::{
    instruction::Instruction,
    program::DEFAULT_PC_STEP,
    riscv::{RV32_MEMORY_AS, RV32_REGISTER_AS},
};
use openvm_stark_backend::p3_field::PrimeField32;
use std::borrow::{Borrow, BorrowMut};

#[derive(Clone)]
pub struct ScryptExecutor(pub(super) Exec, pub(super) Scrypt);
impl AnyEnum for ScryptExecutor {
    fn as_any_kind(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_kind_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

#[derive(AlignedBytesBorrow, Clone, Copy)]
#[repr(C)]
struct Args {
    rows_per_mix: u8,
    shared: u8,
    sha_distance: u8,
    input: u8,
    dest: u8,
}
fn decode<F: PrimeField32>(
    pc: u32,
    inst: &Instruction<F>,
    layout: Scrypt,
) -> Result<Args, StaticProgramError> {
    let [a, b, c, d, e, f, g] =
        [inst.a, inst.b, inst.c, inst.d, inst.e, inst.f, inst.g].map(|v| v.as_canonical_u32());
    if inst.opcode.as_usize() != OP
        || [c, d, e, f, g] != [0, RV32_REGISTER_AS, RV32_MEMORY_AS, 0, 0]
        || [a, b].iter().any(|p| *p >= 128 || p % 4 != 0)
    {
        return Err(StaticProgramError::InvalidInstruction(pc));
    }
    Ok(Args {
        rows_per_mix: if layout == Scrypt::Split { 2 } else { 1 },
        shared: u8::from(layout == Scrypt::Shared),
        sha_distance: if layout.pooled_sha() {
            super::unified::SHA_FROM_CONTROLLER
        } else {
            2
        },
        input: b as u8,
        dest: a as u8,
    })
}

impl<F: PrimeField32> InterpreterExecutor<F> for ScryptExecutor {
    fn pre_compute_size(&self) -> usize {
        size_of::<Args>()
    }
    fn pre_compute<C: ExecutionCtxTrait>(
        &self,
        pc: u32,
        inst: &Instruction<F>,
        buf: &mut [u8],
    ) -> Result<ExecuteFunc<F, C>, StaticProgramError> {
        *buf.borrow_mut() = decode(pc, inst, self.1)?;
        Ok(scrypt_handler::<F, C>)
    }
}
impl<F: PrimeField32> InterpreterMeteredExecutor<F> for ScryptExecutor {
    fn metered_pre_compute_size(&self) -> usize {
        size_of::<E2PreCompute<Args>>()
    }
    fn metered_pre_compute<C: MeteredExecutionCtxTrait>(
        &self,
        chip_idx: usize,
        pc: u32,
        inst: &Instruction<F>,
        buf: &mut [u8],
    ) -> Result<ExecuteFunc<F, C>, StaticProgramError> {
        *buf.borrow_mut() = E2PreCompute {
            chip_idx: chip_idx as u32,
            data: decode(pc, inst, self.1)?,
        };
        Ok(scrypt_meter_handler::<F, C>)
    }
}
fn execute<F: PrimeField32, C: ExecutionCtxTrait>(
    a: &Args,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    let [src, dst] =
        [a.input, a.dest].map(|r| u32::from_le_bytes(state.vm_read(RV32_REGISTER_AS, r as u32)));
    if src % 4 != 0 || dst % 4 != 0 || src > (1 << 29) - 80 || dst > (1 << 29) - 32 {
        return Err(ExecutionError::Fail {
            pc: state.pc(),
            msg: "invalid scrypt buffer",
        });
    }
    let x = std::array::from_fn(|i| state.vm_read(RV32_MEMORY_AS, src + 4 * i as u32));
    let (out, _) = schedule::execute(x);
    for (i, w) in out.iter().enumerate() {
        state.vm_write(RV32_MEMORY_AS, dst + 4 * i as u32, w);
    }
    let pc = state.pc();
    state.set_pc(pc.wrapping_add(DEFAULT_PC_STEP));
    Ok(())
}
#[create_handler]
unsafe fn scrypt_impl<F: PrimeField32, C: ExecutionCtxTrait>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: interpreter precompute installed exactly one Args record.
    let args: &Args = unsafe { std::slice::from_raw_parts(buf, size_of::<Args>()) }.borrow();
    execute(args, state)
}
#[create_handler]
unsafe fn scrypt_meter_impl<F: PrimeField32, C: MeteredExecutionCtxTrait>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: metered precompute includes the assigned AIR index.
    let args: &E2PreCompute<Args> =
        unsafe { std::slice::from_raw_parts(buf, size_of::<E2PreCompute<Args>>()) }.borrow();
    let idx = args.chip_idx as usize;
    // AIRs were registered in reverse order. One header always generates
    // one controller row, 2048 or 4096 ROMix rows and 17 compression traces.
    state.ctx.on_height_change(idx, 1);
    state
        .ctx
        .on_height_change(idx + 1, HEIGHT as u32 * u32::from(args.data.rows_per_mix));
    state
        .ctx
        .on_height_change(idx + usize::from(args.data.sha_distance), HASH_ROWS as u32);
    if args.data.shared != 0 {
        state
            .ctx
            .on_height_change(idx + super::CORE_FROM_CONTROLLER, (HEIGHT * 2) as u32);
    }
    execute(&args.data, state)
}

impl<F: PrimeField32, RA> PreflightExecutor<F, RA> for ScryptExecutor
where
    for<'a> RA: RecordArena<
            'a,
            EmptyAdapterCoreLayout<F, Exec>,
            (
                <Exec as AdapterTraceExecutor<F>>::RecordMut<'a>,
                &'a mut Header,
            ),
        >,
{
    fn get_opcode_name(&self, _: usize) -> String {
        "SCRYPT_1024_1_1_256".into()
    }
    fn execute(
        &self,
        state: VmStateMut<F, TracingMemory, RA>,
        inst: &Instruction<F>,
    ) -> Result<(), ExecutionError> {
        let (mut heap, first) = state.ctx.alloc(EmptyAdapterCoreLayout::new());
        <Exec as AdapterTraceExecutor<F>>::start(*state.pc, state.memory, &mut heap);
        let [x] = self.0.read(state.memory, inst, &mut heap);
        let (out, _) = schedule::execute(x);
        self.0.write(state.memory, inst, out, &mut heap);
        *first = Header(x);
        *state.pc = state.pc.wrapping_add(DEFAULT_PC_STEP);
        Ok(())
    }
}
