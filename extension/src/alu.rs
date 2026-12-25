//! Register just OpenVM's existing BaseAlu256 family. This is a different
//! composition of stock components. No new arithmetic constraints or encoding.
use super::*;
use openvm_bigint_circuit::{
    Int256Executor, Rv32BaseAlu256Air, Rv32BaseAlu256Chip, Rv32BaseAlu256Executor,
};
use openvm_bigint_guest::{INT256_FUNCT3, Int256Funct7, OPCODE};
use openvm_bigint_transpiler::{Int256TranspilerExtension, Rv32BaseAlu256Opcode};
use openvm_instructions::LocalOpcode;
use openvm_rv32_adapters::{VecToFlatAluAdapterAir, VecToFlatAluAdapterExecutor};
use openvm_rv32im_circuit::{BaseAluCoreAir, BaseAluFiller};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct BasicAlu256;

impl<T: PrimeField32> TranspilerExtension<T> for BasicAlu256 {
    fn process_custom(&self, stream: &[u32]) -> Option<TranspilerOutput<T>> {
        let word = *stream.first()?;
        if word & 0x707f != u32::from(OPCODE) | (u32::from(INT256_FUNCT3) << 12) {
            return None;
        }
        use Int256Funct7::*;
        match Int256Funct7::from_repr((word >> 25) as u8)? {
            Add | Sub | Xor | Or | And => Int256TranspilerExtension.process_custom(stream),
            _ => None,
        }
    }
}

impl<T: PrimeField32> VmExecutionExtension<T> for BasicAlu256 {
    type Executor = Int256Executor;
    fn extend_execution(
        &self,
        inv: &mut ExecutorInventoryBuilder<T, Int256Executor>,
    ) -> Result<(), ExecutorInventoryError> {
        let adapter = VecToFlatAluAdapterExecutor::new(Rv32VecHeapAdapterExecutor::new(
            inv.pointer_max_bits(),
        ));
        let exec = Rv32BaseAlu256Executor::new(adapter, Rv32BaseAlu256Opcode::CLASS_OFFSET);
        inv.add_executor(
            exec,
            Rv32BaseAlu256Opcode::iter().map(|op| op.global_opcode()),
        )
    }
}

impl<C: StarkProtocolConfig> VmCircuitExtension<C> for BasicAlu256 {
    fn extend_circuit(&self, inv: &mut AirInventory<C>) -> Result<(), AirInventoryError> {
        let SystemPort {
            execution_bus,
            program_bus,
            memory_bridge,
        } = inv.system().port();
        let bitwise = inv
            .find_air::<BitwiseOperationLookupAir<8>>()
            .next()
            .expect("RV32I required")
            .bus;
        let heap = Rv32VecHeapAdapterAir::new(
            ExecutionBridge::new(execution_bus, program_bus),
            memory_bridge,
            bitwise,
            inv.pointer_max_bits(),
        );
        let core = BaseAluCoreAir::new(bitwise, Rv32BaseAlu256Opcode::CLASS_OFFSET);
        inv.add_air(Rv32BaseAlu256Air::new(
            VecToFlatAluAdapterAir::new(heap),
            core,
        ));
        Ok(())
    }
}

impl BasicAlu256 {
    pub(super) fn add_cpu(
        self,
        inv: &mut ChipInventory<SC, MatrixRecordArena<F>, CpuBackend<SC>>,
    ) -> Result<(), ChipInventoryError> {
        inv.next_air::<Rv32BaseAlu256Air>()?;
        let memory =
            SharedMemoryHelper::new(inv.range_checker()?.clone(), inv.timestamp_max_bits());
        let xor = inv
            .find_chip::<SharedBitwiseOperationLookupChip<8>>()
            .next()
            .expect("RV32I required")
            .clone();
        let adapter =
            Rv32VecHeapAdapterFiller::new(inv.config().memory_config.pointer_max_bits, xor.clone());
        let fill = BaseAluFiller::new(adapter, xor, Rv32BaseAlu256Opcode::CLASS_OFFSET);
        inv.add_executor_chip(Rv32BaseAlu256Chip::new(fill, memory));
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn base_alu_only_decodes_its_own_family() {
    let parse =
        |x| <BasicAlu256 as TranspilerExtension<F>>::process_custom(&BasicAlu256, &[x]).is_some();
    let base =
        u32::from(OPCODE) | (u32::from(INT256_FUNCT3) << 12) | (1 << 7) | (2 << 15) | (3 << 20);
    for f in 0..128 {
        assert_eq!(parse(base | f << 25), f <= 4);
    }
    for i in (0..7).chain(12..15) {
        assert!(!parse(base ^ (1 << i)));
    }
}
