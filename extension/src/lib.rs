//! Experimental Salsa20 kernels for OpenVM 2.1 CPU proving.
//! Choose one of P4(left) + right, Salsa20/8(left XOR right) or BlockMix_r1(left XOR right).
//! The ROMix alternative also binds the fixed iteration count, Integerify and V lookups.
mod air;
mod alu;
pub use alu::BasicAlu256;
use openvm_bigint_circuit::Int256Executor;
mod exec;
mod mix;
mod romix;
pub use exec::MixExecutor;
use openvm_circuit::{
    arch::{
        AirInventory, AirInventoryError, ChipInventory, ChipInventoryError, ExecutionBridge,
        ExecutorInventoryBuilder, ExecutorInventoryError, InitFileGenerator, MatrixRecordArena,
        SystemConfig, VmAirWrapper, VmBuilder, VmChipComplex, VmChipWrapper, VmCircuitExtension,
        VmExecutionExtension,
    },
    system::{SystemChipInventory, SystemPort, memory::SharedMemoryHelper},
};
use openvm_circuit_derive::VmConfig;
use openvm_circuit_primitives::bitwise_op_lookup::{
    BitwiseOperationLookupAir, SharedBitwiseOperationLookupChip,
};
use openvm_instructions::{
    VmOpcode,
    instruction::Instruction,
    riscv::{RV32_MEMORY_AS, RV32_REGISTER_AS},
};
use openvm_rv32_adapters::{
    Rv32VecHeapAdapterAir, Rv32VecHeapAdapterExecutor, Rv32VecHeapAdapterFiller,
};
use openvm_sdk::{DefaultStarkEngine as Engine, F, SC};
use openvm_sdk_config::{SdkVmConfig, SdkVmConfigExecutor, SdkVmCpuBuilder, TranspilerConfig};
use openvm_sha2_circuit::{Sha2, Sha2Executor};
use openvm_stark_backend::{EngineDeviceCtx, StarkProtocolConfig, p3_field::PrimeField32};
use openvm_stark_sdk::openvm_cpu_backend::CpuBackend;
use openvm_transpiler::{TranspilerExtension, TranspilerOutput, transpiler::Transpiler};
pub use romix::{
    Romix, RomixExecutor,
    full::{Scrypt, ScryptExtensionExecutor},
};
use serde::{Deserialize, Serialize};

const fn opcode(steps: usize) -> usize {
    match steps {
        256 => 0x5b00,
        128 => 0x5b01,
        64 => 0x5b02,
        _ => panic!("unsupported schedule"),
    }
}
type AdapterAir<const N: usize> = Rv32VecHeapAdapterAir<2, N, N, 4, 4>;
type AdapterExec<const N: usize> = Rv32VecHeapAdapterExecutor<2, N, N, 4, 4>;
type AdapterFiller<const N: usize> = Rv32VecHeapAdapterFiller<2, N, N, 4, 4>;
type MixAir<const N: usize, const M: usize, const S: usize> =
    VmAirWrapper<AdapterAir<N>, air::SalsaAir<N, M, S>>;

/// N is the number of input words per pointer. M is the number of
/// intermediate words preceding the permutation, S is the number of ARX updates.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Kernel<const N: usize, const M: usize, const S: usize>;
pub const PERM4: Kernel<16, 0, 64> = Kernel;
pub const BLOCKMIX: Kernel<32, 64, 256> = Kernel;
pub const SALSA: Kernel<16, 16, 128> = Kernel;
#[derive(Clone, Debug, Serialize, Deserialize, VmConfig)]
pub struct Config {
    #[config(executor = "SdkVmConfigExecutor<F>")]
    pub sdk: SdkVmConfig,
    #[extension(executor = "MixExecutor<32,256>")]
    pub mix: Option<Kernel<32, 64, 256>>,
    #[extension(executor = "MixExecutor<16,128>")]
    pub salsa: Option<Kernel<16, 16, 128>>,
    #[extension(executor = "MixExecutor<16,64>")]
    pub perm4: Option<Kernel<16, 0, 64>>,
    #[extension(executor = "Int256Executor")]
    pub alu: Option<BasicAlu256>,
    #[extension(executor = "RomixExecutor")]
    pub romix: Option<Romix>,
    /// Unified installs the SDK SHA-2 extension immediately before the
    /// controller. Its CPU block hasher can consume records from both sources.
    #[extension(executor = "Sha2Executor")]
    pub adjacent_sha2: Option<Sha2>,
    #[extension(executor = "ScryptExtensionExecutor")]
    pub full: Option<Scrypt>,
}
impl InitFileGenerator for Config {
    fn generate_init_file_contents(&self) -> Option<String> {
        self.sdk.generate_init_file_contents()
    }
}

impl<T: PrimeField32, const N: usize, const M: usize, const S: usize> TranspilerExtension<T>
    for Kernel<N, M, S>
{
    fn process_custom(&self, stream: &[u32]) -> Option<TranspilerOutput<T>> {
        let w = *stream.first()?;
        // Match custom-2, funct3=0, funct7=1, 2 or 3. The remaining fields are rd, rs1, rs2.
        let pattern = match S {
            256 => 0x0200005b,
            128 => 0x0400005b,
            64 => 0x0600005b,
            _ => return None,
        };
        if (w & 0xfe00707f) != pattern {
            return None;
        }
        let [a, b, c] = [7, 15, 20].map(|s| T::from_u32(4 * ((w >> s) & 31)));
        Some(TranspilerOutput::one_to_one(Instruction::new(
            VmOpcode::from_usize(opcode(S)),
            a,
            b,
            c,
            T::from_u32(RV32_REGISTER_AS),
            T::from_u32(RV32_MEMORY_AS),
            T::ZERO,
            T::ZERO,
        )))
    }
}
impl TranspilerConfig<F> for Config {
    fn transpiler(&self) -> Transpiler<F> {
        let tr = if let Some(ext) = self.adjacent_sha2 {
            let mut sdk = self.sdk.clone();
            assert!(sdk.sha2.is_none());
            sdk.sha2 = Some(ext.into());
            sdk.transpiler()
        } else {
            self.sdk.transpiler()
        };
        let tr = if let Some(mix) = self.mix {
            tr.with_extension(mix)
        } else {
            tr
        };
        let tr = if let Some(salsa) = self.salsa {
            tr.with_extension(salsa)
        } else {
            tr
        };
        let tr = if let Some(alu) = self.alu {
            tr.with_extension(alu)
        } else {
            tr
        };
        let tr = if let Some(r) = self.romix {
            tr.with_extension(r)
        } else {
            tr
        };
        let tr = if let Some(s) = self.full {
            tr.with_extension(s)
        } else {
            tr
        };
        if let Some(p) = self.perm4 {
            tr.with_extension(p)
        } else {
            tr
        }
    }
}

impl<T: PrimeField32, const N: usize, const M: usize, const S: usize> VmExecutionExtension<T>
    for Kernel<N, M, S>
{
    type Executor = MixExecutor<N, S>;
    fn extend_execution(
        &self,
        inv: &mut ExecutorInventoryBuilder<T, MixExecutor<N, S>>,
    ) -> Result<(), ExecutorInventoryError> {
        assert_eq!(inv.pointer_max_bits(), 29);
        inv.add_executor(
            MixExecutor(AdapterExec::new(inv.pointer_max_bits()), 0),
            [VmOpcode::from_usize(opcode(S))],
        )
    }
}
impl<C: StarkProtocolConfig, const N: usize, const M: usize, const S: usize> VmCircuitExtension<C>
    for Kernel<N, M, S>
{
    fn extend_circuit(&self, inv: &mut AirInventory<C>) -> Result<(), AirInventoryError> {
        let SystemPort {
            execution_bus,
            program_bus,
            memory_bridge,
        } = inv.system().port();
        let bridge = ExecutionBridge::new(execution_bus, program_bus);
        let bitwise = inv
            .find_air::<BitwiseOperationLookupAir<8>>()
            .next()
            .expect("RV32I required")
            .bus;
        let range = inv.range_checker().bus;
        assert!(range.range_max_bits >= 7);
        inv.add_air(MixAir::<N, M, S>::new(
            AdapterAir::new(bridge, memory_bridge, bitwise, inv.pointer_max_bits()),
            air::SalsaAir { bitwise, range },
        ));
        Ok(())
    }
}
#[derive(Clone, Copy, Default)]
pub struct CpuBuilder;
impl VmBuilder<Engine> for CpuBuilder {
    type VmConfig = Config;
    type RecordArena = MatrixRecordArena<F>;
    type SystemChipInventory = SystemChipInventory<SC>;
    fn create_chip_complex(
        &self,
        config: &Config,
        circuit: AirInventory<SC>,
        device: &EngineDeviceCtx<Engine>,
    ) -> Result<
        VmChipComplex<SC, Self::RecordArena, CpuBackend<SC>, Self::SystemChipInventory>,
        ChipInventoryError,
    > {
        let mut complex = VmBuilder::<Engine>::create_chip_complex(
            &SdkVmCpuBuilder,
            &config.sdk,
            circuit,
            device,
        )?;
        if let Some(k) = config.mix {
            k.add_cpu(&mut complex.inventory)?;
        }
        if let Some(k) = config.salsa {
            k.add_cpu(&mut complex.inventory)?;
        }
        if let Some(k) = config.perm4 {
            k.add_cpu(&mut complex.inventory)?;
        }
        if let Some(alu) = config.alu {
            alu.add_cpu(&mut complex.inventory)?;
        }
        if let Some(r) = config.romix {
            r.add_cpu(&mut complex.inventory)?;
        }
        assert_eq!(
            config.adjacent_sha2.is_some(),
            config.full.is_some_and(Scrypt::pooled_sha)
        );
        if let Some(s) = config.full {
            s.add_cpu(&mut complex.inventory)?;
        }
        Ok(complex)
    }
}

impl<const N: usize, const M: usize, const S: usize> Kernel<N, M, S> {
    fn add_cpu(
        self,
        inv: &mut ChipInventory<SC, MatrixRecordArena<F>, CpuBackend<SC>>,
    ) -> Result<(), ChipInventoryError> {
        inv.next_air::<MixAir<N, M, S>>()?;
        let range = inv.range_checker()?.clone();
        let mem = SharedMemoryHelper::new(range.clone(), inv.timestamp_max_bits());
        let bitwise = inv
            .find_chip::<SharedBitwiseOperationLookupChip<8>>()
            .next()
            .expect("RV32I required")
            .clone();
        let adapter =
            AdapterFiller::new(inv.config().memory_config.pointer_max_bits, bitwise.clone());
        inv.add_executor_chip(VmChipWrapper::new(
            mix::Filler::<N, M, S> {
                adapter,
                bitwise,
                range,
            },
            mem,
        ));
        Ok(())
    }
}
#[cfg(test)]
mod tests;
