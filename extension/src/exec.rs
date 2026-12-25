use crate::{
    AdapterExec,
    mix::{Record, Words, transform},
    opcode,
};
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
pub struct MixExecutor<const N: usize, const S: usize>(pub(crate) AdapterExec<N>, pub(crate) u8);
impl<const N: usize, const S: usize> AnyEnum for MixExecutor<N, S> {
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
    addr: [u8; 3],
    periphery: u8,
}
fn decode<F: PrimeField32, const N: usize, const S: usize>(
    pc: u32,
    inst: &Instruction<F>,
) -> Result<Args, StaticProgramError> {
    let [a, b, c, d, e, f, g] =
        [inst.a, inst.b, inst.c, inst.d, inst.e, inst.f, inst.g].map(|v| v.as_canonical_u32());
    if inst.opcode.as_usize() != opcode(S)
        || d != RV32_REGISTER_AS
        || e != RV32_MEMORY_AS
        || f != 0
        || g != 0
        || [a, b, c].iter().any(|p| *p >= 128 || p % 4 != 0)
    {
        return Err(StaticProgramError::InvalidInstruction(pc));
    }
    Ok(Args {
        addr: [b as u8, c as u8, a as u8],
        periphery: 0,
    })
}
impl<F: PrimeField32, const N: usize, const S: usize> InterpreterExecutor<F> for MixExecutor<N, S> {
    fn pre_compute_size(&self) -> usize {
        size_of::<Args>()
    }
    fn pre_compute<C: ExecutionCtxTrait>(
        &self,
        pc: u32,
        inst: &Instruction<F>,
        buf: &mut [u8],
    ) -> Result<ExecuteFunc<F, C>, StaticProgramError> {
        *buf.borrow_mut() = decode::<F, N, S>(pc, inst)?;
        Ok(run_handler::<F, C, N, S>)
    }
}
impl<F: PrimeField32, const N: usize, const S: usize> InterpreterMeteredExecutor<F>
    for MixExecutor<N, S>
{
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
            data: Args {
                periphery: self.1,
                ..decode::<F, N, S>(pc, inst)?
            },
        };
        Ok(meter_handler::<F, C, N, S>)
    }
}

fn execute<F: PrimeField32, C: ExecutionCtxTrait, const N: usize, const S: usize>(
    args: &Args,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    let [left, right, dst] = args
        .addr
        .map(|r| u32::from_le_bytes(state.vm_read(RV32_REGISTER_AS, r as u32)));
    if [left, right, dst]
        .iter()
        .any(|&p| p % 4 != 0 || p > (1 << 29) - 4 * N as u32)
    {
        return Err(ExecutionError::Fail {
            pc: state.pc(),
            msg: "invalid aligned buffer for PoW intrinsic",
        });
    }
    let inputs: [Words<N>; 2] = [left, right]
        .map(|p| std::array::from_fn(|i| state.vm_read(RV32_MEMORY_AS, p + 4 * i as u32)));
    let out = transform::<N, S>(inputs);
    for (i, w) in out.iter().enumerate() {
        state.vm_write(RV32_MEMORY_AS, dst + 4 * i as u32, w);
    }
    let pc = state.pc();
    state.set_pc(pc.wrapping_add(DEFAULT_PC_STEP));
    Ok(())
}
#[create_handler]
unsafe fn run_impl<F: PrimeField32, C: ExecutionCtxTrait, const N: usize, const S: usize>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: OpenVM stores the initialized precompute bytes returned by pre_compute.
    let args: &Args = unsafe { std::slice::from_raw_parts(buf, size_of::<Args>()) }.borrow();
    execute::<F, C, N, S>(args, state)
}
#[create_handler]
unsafe fn meter_impl<
    F: PrimeField32,
    C: MeteredExecutionCtxTrait,
    const N: usize,
    const S: usize,
>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: the metered precompute record includes the chip index.
    let args: &E2PreCompute<Args> =
        unsafe { std::slice::from_raw_parts(buf, size_of::<E2PreCompute<Args>>()) }.borrow();
    let idx = args.chip_idx as usize;
    state.ctx.on_height_change(idx, 1);
    // A standalone kernel has its own arithmetic. An external request in
    // the joint VM also consumes a row in the shared Salsa periphery.
    if args.data.periphery != 0 {
        state
            .ctx
            .on_height_change(idx + usize::from(args.data.periphery), 1);
    }
    execute::<F, C, N, S>(&args.data, state)
}

impl<F: PrimeField32, RA, const N: usize, const S: usize> PreflightExecutor<F, RA>
    for MixExecutor<N, S>
where
    for<'a> RA: RecordArena<
            'a,
            EmptyAdapterCoreLayout<F, AdapterExec<N>>,
            (
                <AdapterExec<N> as AdapterTraceExecutor<F>>::RecordMut<'a>,
                &'a mut Record<N>,
            ),
        >,
{
    fn get_opcode_name(&self, _: usize) -> String {
        match S {
            256 => "SCRYPT_BLOCKMIX_XOR",
            128 => "SALSA8_XOR",
            64 => "SALSA4_ADD",
            _ => unreachable!(),
        }
        .into()
    }
    fn execute(
        &self,
        state: VmStateMut<F, TracingMemory, RA>,
        inst: &Instruction<F>,
    ) -> Result<(), ExecutionError> {
        let (mut row, core) = state.ctx.alloc(EmptyAdapterCoreLayout::new());
        <AdapterExec<N> as AdapterTraceExecutor<F>>::start(*state.pc, state.memory, &mut row);
        core.inputs = self.0.read(state.memory, inst, &mut row);
        self.0
            .write(state.memory, inst, transform::<N, S>(core.inputs), &mut row);
        *state.pc = state.pc.wrapping_add(DEFAULT_PC_STEP);
        Ok(())
    }
}
