//! Single-instruction ROMix for N=1024, r=1. The heap interface only sees
//! the initial and final blocks. An execution timestamp separates instances.
//! Two private buses bind every intermediate block and every indexed read.
use super::*;
use crate::mix::Words;
use openvm_stark_backend::interaction::{LookupBus, PermutationCheckBus};

mod circuit;
mod execution;
pub mod full;
mod trace;
use circuit::RomixAir;
pub use execution::RomixExecutor;

const N: usize = 1024;
const HEIGHT: usize = N * 2;
const OP: usize = 0x5b03;
type Block = Words<32>;
type Heap = Rv32VecHeapAdapterAir<1, 32, 32, 4, 4>;
type Exec = Rv32VecHeapAdapterExecutor<1, 32, 32, 4, 4>;
type HeapFiller = Rv32VecHeapAdapterFiller<1, 32, 32, 4, 4>;
type HeapCols<T> = openvm_rv32_adapters::Rv32VecHeapAdapterCols<T, 1, 32, 32, 4, 4>;
type Core = crate::air::SalsaAir<32, 64, 256>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Romix;

impl<T: PrimeField32> TranspilerExtension<T> for Romix {
    fn process_custom(&self, stream: &[u32]) -> Option<TranspilerOutput<T>> {
        let w = *stream.first()?;
        // custom-2, funct3=0, funct7=4. The unused source must be x0.
        if w & 0xfff0707f != 0x0800005b {
            return None;
        }
        let [a, b] = [7, 15].map(|s| T::from_u32(4 * ((w >> s) & 31)));
        Some(TranspilerOutput::one_to_one(Instruction::new(
            VmOpcode::from_usize(OP),
            a,
            b,
            T::ZERO,
            T::from_u32(RV32_REGISTER_AS),
            T::from_u32(RV32_MEMORY_AS),
            T::ZERO,
            T::ZERO,
        )))
    }
}
impl<T: PrimeField32> VmExecutionExtension<T> for Romix {
    type Executor = RomixExecutor;
    fn extend_execution(
        &self,
        inv: &mut ExecutorInventoryBuilder<T, RomixExecutor>,
    ) -> Result<(), ExecutorInventoryError> {
        assert_eq!(inv.pointer_max_bits(), 29);
        inv.add_executor(
            RomixExecutor(Exec::new(inv.pointer_max_bits()), 0),
            [VmOpcode::from_usize(OP)],
        )
    }
}
impl<C: StarkProtocolConfig> VmCircuitExtension<C> for Romix {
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
        let range = inv.range_checker().bus;
        assert!(range.range_max_bits >= 10);
        let air = RomixAir {
            adapter: Heap::new(
                ExecutionBridge::new(execution_bus, program_bus),
                memory_bridge,
                bitwise,
                inv.pointer_max_bits(),
            ),
            core: Core { bitwise, range },
            chain: PermutationCheckBus::new(inv.new_bus_idx()),
            v: LookupBus::new(inv.new_bus_idx()),
        };
        inv.add_air(air);
        Ok(())
    }
}
impl Romix {
    pub(super) fn add_cpu(
        self,
        inv: &mut ChipInventory<SC, MatrixRecordArena<F>, CpuBackend<SC>>,
    ) -> Result<(), ChipInventoryError> {
        inv.next_air::<RomixAir>()?;
        let range = inv.range_checker()?.clone();
        let mem = SharedMemoryHelper::new(range.clone(), inv.timestamp_max_bits());
        let bitwise = inv
            .find_chip::<SharedBitwiseOperationLookupChip<8>>()
            .next()
            .expect("RV32I required")
            .clone();
        let bits = inv.config().memory_config.pointer_max_bits;
        let fill = trace::Filler {
            adapter: HeapFiller::new(bits, bitwise.clone()),
            core: mix::Filler {
                adapter: AdapterFiller::new(bits, bitwise.clone()),
                bitwise,
                range,
            },
        };
        inv.add_executor_chip(VmChipWrapper::new(fill, mem));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
