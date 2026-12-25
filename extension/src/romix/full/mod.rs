//! Direct fixed-parameter scrypt instruction. The controller
//! isolates compression requests by a separate bus or by disjoint IDs on the
//! stock bus in the Unified layout.
use super::{Block, Core, RomixExecutor};
use crate::*;
use openvm_sha2_air::{Sha2BlockHasherSubairConfig, Sha256Config};
use openvm_sha2_circuit::{Sha2BlockHasherChip, Sha2BlockHasherVmAir};
use openvm_stark_backend::interaction::{LookupBus, PermutationCheckBus};
use std::sync::{Arc, Mutex};
mod controller;
mod execution;
mod paired;
mod schedule;
mod shared;
mod split;
mod steps;
mod trace;
mod unified;
pub use execution::ScryptExecutor;
const OP: usize = 0x5b04;
const SHA_COUNT: usize = 17;
const HASH_ROWS: usize = SHA_COUNT * Sha256Config::ROWS_PER_BLOCK;
type Heap = Rv32VecHeapAdapterAir<1, 20, 8, 4, 4>;
type Exec = Rv32VecHeapAdapterExecutor<1, 20, 8, 4, 4>;
type HeapFiller = Rv32VecHeapAdapterFiller<1, 20, 8, 4, 4>;
type HeapCols<T> = openvm_rv32_adapters::Rv32VecHeapAdapterCols<T, 1, 20, 8, 4, 4>;

/// All layouts preserve the same fixed scrypt instruction and digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scrypt {
    /// One wide BlockMix row per ROMix transition.
    Full,
    /// A pair of narrower rows per transition.
    Split,
    /// Route each BlockMix to two calls of an independent Salsa AIR.
    /// A separate guest instruction uses that same physical AIR.
    Shared,
    /// Keep both internal Salsa calls fused in a single BlockMix row.
    /// Direct requests use the first Salsa operation of an extra row.
    Fused,
    /// Fused with one physical SHA256 chip shared with stock guest SHA2.
    Unified,
    /// Same fused steps and shared SHA256, plus a direct ROMix entry.
    /// Run either PBKDF2 placement under a single verification key.
    Paired,
}

// Reverse registration order in Shared is guest Salsa, controller, ROMix,
// SHA blocks, Salsa core. Keep metering in sync with the proving inventory.
const CORE_FROM_CONTROLLER: usize = 3;
const CORE_FROM_GUEST: u8 = CORE_FROM_CONTROLLER as u8 + 1;
// In Fused the shared arithmetic is the ROMix step AIR itself.
const STEPS_FROM_GUEST: u8 = 2;
const STEPS_FROM_ROMIX: u8 = STEPS_FROM_GUEST + 1;

#[derive(
    Clone,
    derive_more::From,
    openvm_circuit_derive::AnyEnum,
    openvm_circuit_derive::Executor,
    openvm_circuit_derive::MeteredExecutor,
    openvm_circuit_derive::PreflightExecutor,
)]
pub enum ScryptExtensionExecutor {
    Header(ScryptExecutor),
    Salsa(MixExecutor<16, 128>),
    Romix(RomixExecutor),
}

impl Scrypt {
    pub(crate) fn pooled_sha(self) -> bool {
        matches!(self, Self::Unified | Self::Paired)
    }
    fn guest_offset(self) -> Option<u8> {
        match self {
            Self::Shared => Some(CORE_FROM_GUEST),
            Self::Fused | Self::Unified | Self::Paired => Some(STEPS_FROM_GUEST),
            Self::Full | Self::Split => None,
        }
    }

    fn path<T>(&self, value: Option<T>) -> steps::Path<T> {
        match self {
            Self::Full => steps::Path::Full,
            Self::Split => steps::Path::Split,
            Self::Shared => steps::Path::Shared(value.expect("shared Salsa link")),
            Self::Fused | Self::Unified | Self::Paired => {
                steps::Path::Fused(value.expect("Salsa to BlockMix link"))
            }
        }
    }
}
impl<T: PrimeField32> TranspilerExtension<T> for Scrypt {
    fn process_custom(&self, stream: &[u32]) -> Option<TranspilerOutput<T>> {
        if *self == Self::Paired
            && let Some(op) = Romix.process_custom(stream)
        {
            return Some(op);
        }
        if self.guest_offset().is_some()
            && let Some(op) = SALSA.process_custom(stream)
        {
            return Some(op);
        }
        let w = *stream.first()?;
        if w & 0xfff0707f != 0x0a00005b {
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
impl<T: PrimeField32> VmExecutionExtension<T> for Scrypt {
    type Executor = ScryptExtensionExecutor;
    fn extend_execution(
        &self,
        inv: &mut ExecutorInventoryBuilder<T, ScryptExtensionExecutor>,
    ) -> Result<(), ExecutorInventoryError> {
        assert_eq!(inv.pointer_max_bits(), 29);
        let bits = inv.pointer_max_bits();
        inv.add_executor(
            ScryptExecutor(Exec::new(bits), *self),
            [VmOpcode::from_usize(OP)],
        )?;
        // OpenVM pairs executors with instruction AIRs by registration
        // order. Keep Header, Salsa, ROMix in lockstep in all inventories.
        if let Some(offset) = self.guest_offset() {
            inv.add_executor(
                MixExecutor::<16, 128>(AdapterExec::new(bits), offset),
                [VmOpcode::from_usize(opcode(128))],
            )?;
        }
        if *self == Self::Paired {
            inv.add_executor(
                RomixExecutor(super::Exec::new(bits), STEPS_FROM_ROMIX),
                [VmOpcode::from_usize(super::OP)],
            )?;
        }
        Ok(())
    }
}

impl<C: StarkProtocolConfig> VmCircuitExtension<C> for Scrypt {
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
        assert!(range.range_max_bits >= if *self == Self::Split { 11 } else { 10 });
        let unified = self.pooled_sha();
        let (sha, inner) = if unified {
            let sha = inv
                .find_air::<Sha2BlockHasherVmAir<Sha256Config>>()
                .next()
                .expect("adjacent SDK SHA-2")
                .sha2_bus
                .index;
            (sha, None)
        } else {
            (inv.new_bus_idx(), Some(inv.new_bus_idx()))
        };
        let chain = PermutationCheckBus::new(inv.new_bus_idx());
        let table = LookupBus::new(inv.new_bus_idx());
        let salsa = self
            .guest_offset()
            .map(|_| PermutationCheckBus::new(inv.new_bus_idx()));
        if let steps::Path::Shared(bus) = self.path(salsa) {
            inv.add_air(shared::Salsa8PermAir {
                bus,
                core: air::SalsaAir { bitwise, range },
            });
        }
        if let Some(inner) = inner {
            inv.add_air(Sha2BlockHasherVmAir::<Sha256Config>::new(
                bitwise, inner, sha,
            ));
        }
        inv.add_air(steps::ScryptStepsAir {
            path: self.path(salsa),
            chain,
            table,
            core: Core { bitwise, range },
        });
        inv.add_air(controller::ControllerAir {
            adapter: Heap::new(
                ExecutionBridge::new(execution_bus, program_bus),
                memory_bridge,
                bitwise,
                inv.pointer_max_bits(),
            ),
            sha: PermutationCheckBus::new(sha),
            sha_base: if unified { unified::BASE } else { 0 },
            chain,
            bitwise,
        });
        if let Some(bus) = salsa {
            inv.add_air(shared::GuestAir::new(
                AdapterAir::new(
                    ExecutionBridge::new(execution_bus, program_bus),
                    memory_bridge,
                    bitwise,
                    inv.pointer_max_bits(),
                ),
                shared::Salsa8RequestAir { bus, bitwise },
            ));
        }
        if *self == Self::Paired {
            inv.add_air(paired::RomixRequestAir {
                adapter: super::Heap::new(
                    ExecutionBridge::new(execution_bus, program_bus),
                    memory_bridge,
                    bitwise,
                    inv.pointer_max_bits(),
                ),
                chain,
                bitwise,
            });
        }
        Ok(())
    }
}
impl Scrypt {
    pub(crate) fn add_cpu(
        self,
        inv: &mut ChipInventory<SC, MatrixRecordArena<F>, CpuBackend<SC>>,
    ) -> Result<(), ChipInventoryError> {
        let range = inv.range_checker()?.clone();
        let mem = SharedMemoryHelper::new(range.clone(), inv.timestamp_max_bits());
        let bitwise = inv
            .find_chip::<SharedBitwiseOperationLookupChip<8>>()
            .next()
            .expect("RV32I required")
            .clone();
        let bits = inv.config().memory_config.pointer_max_bits;
        let sha = Arc::new(Mutex::new(None));
        let inputs = Arc::new(Mutex::new(Vec::new()));
        // Reverse insertion order is the VM trace generation order.
        let salsa = self.guest_offset().map(|_| shared::Jobs::default());
        if let steps::Path::Shared(jobs) = self.path(salsa.clone()) {
            inv.next_air::<shared::Salsa8PermAir>()?;
            inv.add_periphery_chip(shared::Salsa8PermChip {
                jobs,
                bitwise: bitwise.clone(),
                range: range.clone(),
            });
        }
        if self.pooled_sha() {
            unified::add_cpu(inv, sha.clone(), bitwise.clone(), mem.clone())?;
        } else {
            inv.next_air::<Sha2BlockHasherVmAir<Sha256Config>>()?;
            inv.add_periphery_chip(Sha2BlockHasherChip::<F, Sha256Config>::new(
                bitwise.clone(),
                bits,
                mem.clone(),
                sha.clone(),
            ));
        }
        let standalone = (self == Self::Paired).then(steps::Inputs::default);
        inv.next_air::<steps::ScryptStepsAir>()?;
        inv.add_periphery_chip(steps::StepsChip {
            path: self.path(salsa.clone()),
            inputs: inputs.clone(),
            standalone: standalone.clone(),
            range,
            bitwise: bitwise.clone(),
        });
        inv.next_air::<controller::ControllerAir>()?;
        inv.add_executor_chip(VmChipWrapper::new(
            trace::Filler {
                adapter: HeapFiller::new(bits, bitwise.clone()),
                bitwise: bitwise.clone(),
                inputs,
                sha,
            },
            mem.clone(),
        ));
        if let Some(jobs) = salsa {
            inv.next_air::<shared::GuestAir>()?;
            inv.add_executor_chip(VmChipWrapper::new(
                shared::GuestFiller {
                    adapter: AdapterFiller::new(bits, bitwise.clone()),
                    bitwise: bitwise.clone(),
                    jobs,
                },
                mem.clone(),
            ));
        }
        if let Some(inputs) = standalone {
            inv.next_air::<paired::RomixRequestAir>()?;
            inv.add_executor_chip(VmChipWrapper::new(
                paired::Filler {
                    adapter: super::HeapFiller::new(bits, bitwise.clone()),
                    bitwise,
                    inputs,
                },
                mem,
            ));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests;
