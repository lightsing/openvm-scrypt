use super::{
    Exec, HEIGHT, OP,
    trace::{Row, run},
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
pub struct RomixExecutor(pub(super) Exec, pub(super) u8);
impl AnyEnum for RomixExecutor {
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
    // 0 embeds the heap adapter on every step. A positive distance
    // meters a single adapter row and a separate steps AIR.
    steps_distance: u8,
    input: u8,
    dest: u8,
}
fn decode<F: PrimeField32>(
    pc: u32,
    inst: &Instruction<F>,
    steps_distance: u8,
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
        steps_distance,
        input: b as u8,
        dest: a as u8,
    })
}

impl<F: PrimeField32> InterpreterExecutor<F> for RomixExecutor {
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
        Ok(romix_handler::<F, C>)
    }
}
impl<F: PrimeField32> InterpreterMeteredExecutor<F> for RomixExecutor {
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
        Ok(romix_meter_handler::<F, C>)
    }
}
fn execute<F: PrimeField32, C: ExecutionCtxTrait>(
    a: &Args,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    let [src, dst] =
        [a.input, a.dest].map(|r| u32::from_le_bytes(state.vm_read(RV32_REGISTER_AS, r as u32)));
    if [src, dst]
        .iter()
        .any(|&p| p % 4 != 0 || p > (1 << 29) - 128)
    {
        return Err(ExecutionError::Fail {
            pc: state.pc(),
            msg: "invalid ROMix buffer",
        });
    }
    let x = std::array::from_fn(|i| state.vm_read(RV32_MEMORY_AS, src + 4 * i as u32));
    let (out, _) = run::<false>(x, 0);
    for (i, w) in out.iter().enumerate() {
        state.vm_write(RV32_MEMORY_AS, dst + 4 * i as u32, w);
    }
    let pc = state.pc();
    state.set_pc(pc.wrapping_add(DEFAULT_PC_STEP));
    Ok(())
}
#[create_handler]
unsafe fn romix_impl<F: PrimeField32, C: ExecutionCtxTrait>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: interpreter precompute installed exactly one Args record.
    let args: &Args = unsafe { std::slice::from_raw_parts(buf, size_of::<Args>()) }.borrow();
    execute(args, state)
}
#[create_handler]
unsafe fn romix_meter_impl<F: PrimeField32, C: MeteredExecutionCtxTrait>(
    buf: *const u8,
    state: &mut VmExecState<F, GuestMemory, C>,
) -> Result<(), ExecutionError> {
    // SAFETY: metered precompute includes the assigned AIR index.
    let args: &E2PreCompute<Args> =
        unsafe { std::slice::from_raw_parts(buf, size_of::<E2PreCompute<Args>>()) }.borrow();
    let idx = args.chip_idx as usize;
    let offset = usize::from(args.data.steps_distance);
    if offset != 0 {
        state.ctx.on_height_change(idx, 1);
    }
    state.ctx.on_height_change(idx + offset, HEIGHT as u32);
    execute(&args.data, state)
}

impl<F: PrimeField32, RA> PreflightExecutor<F, RA> for RomixExecutor
where
    for<'a> RA: RecordArena<
            'a,
            EmptyAdapterCoreLayout<F, Exec>,
            (
                <Exec as AdapterTraceExecutor<F>>::RecordMut<'a>,
                &'a mut Row,
            ),
        >,
{
    fn get_opcode_name(&self, _: usize) -> String {
        "ROMIX_1024_R1".into()
    }
    fn execute(
        &self,
        state: VmStateMut<F, TracingMemory, RA>,
        inst: &Instruction<F>,
    ) -> Result<(), ExecutionError> {
        let (mut heap, first) = state.ctx.alloc(EmptyAdapterCoreLayout::new());
        <Exec as AdapterTraceExecutor<F>>::start(*state.pc, state.memory, &mut heap);
        let [x] = self.0.read(state.memory, inst, &mut heap);
        if self.1 != 0 {
            let out = run::<false>(x, 0).0;
            self.0.write(state.memory, inst, out, &mut heap);
            *first = Row {
                tag: 0,
                step: 0,
                reads: 0,
                data: [x, [[0; 4]; 32]],
                result: out,
            };
            *state.pc = state.pc.wrapping_add(DEFAULT_PC_STEP);
            return Ok(());
        }
        let (out, rows) = run::<true>(x, heap.from_timestamp);
        self.0.write(state.memory, inst, out, &mut heap);
        *first = rows[0];
        for row in &rows[1..] {
            let (_, record) = state.ctx.alloc(EmptyAdapterCoreLayout::new());
            *record = *row;
        }
        *state.pc = state.pc.wrapping_add(DEFAULT_PC_STEP);
        Ok(())
    }
}
