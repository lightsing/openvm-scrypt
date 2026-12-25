//! Share OpenVM's stock SHA-256 compression AIR between ordinary guest
//! SHA2 instructions and scrypt. No modification to the SHA constraints.
//! The stock hasher binds three messages to the same request_id. The main
//! chip uses row numbers, so the two producers MUST use disjoint IDs.
use super::{SHA_COUNT, trace::ShaRecords};
use crate::{
    ChipInventory, ChipInventoryError, F, MatrixRecordArena, SC, SharedBitwiseOperationLookupChip,
    SharedMemoryHelper,
};
use openvm_circuit_primitives::Chip;
use openvm_sha2_air::{Sha2BlockHasherSubairConfig, Sha256Config, Sha512Config};
use openvm_sha2_circuit::{
    Sha2BlockHasherChip, Sha2BlockHasherRoundColsRefMut, Sha2BlockHasherVmAir, Sha2MainAir,
    Sha2MainChip, Sha2MainChipConfig, Sha2SharedRecords,
};
use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    p3_matrix::dense::RowMajorMatrix,
    prover::AirProvingContext,
};
use openvm_stark_sdk::{config::MAX_APP_LOG_STACKED_HEIGHT, openvm_cpu_backend::CpuBackend};

// The app in this experiment is keyed with OpenVM 2.1's app parameters.
// Main SHA request IDs are consecutive active row numbers in [0, BASE).
// Header IDs are also consecutive and below BASE. Even BASE full headers
// would leave the last compression ID below the field characteristic.
pub(super) const BASE: usize = 1 << MAX_APP_LOG_STACKED_HEIGHT;
const _: () = assert!((SHA_COUNT + 1) * BASE < F::ORDER_U32 as usize);
// Reverse order after the header: steps, SHA512 op, SHA512 hasher,
// SHA256 op, SHA256 hasher. Standalone Salsa is before the header.
pub(super) const SHA_FROM_CONTROLLER: u8 = 5;
type Hasher = Sha2BlockHasherChip<F, Sha256Config>;

pub(super) struct UnifiedShaChip {
    pub guest: ShaRecords,
    pub pow: ShaRecords,
    pub hasher: Hasher,
}

fn take(records: &ShaRecords) -> Sha2SharedRecords<F> {
    records
        .lock()
        .unwrap()
        .take()
        .unwrap_or_else(|| Sha2SharedRecords {
            num_records: 0,
            matrix: RowMajorMatrix::new(Vec::new(), Sha256Config::MAIN_CHIP_WIDTH),
        })
}

impl<R> Chip<R, CpuBackend<SC>> for UnifiedShaChip {
    fn generate_proving_ctx(&self, _: R) -> AirProvingContext<CpuBackend<SC>> {
        let guest = take(&self.guest);
        let pow = take(&self.pow);
        let (g, p) = (guest.num_records, pow.num_records);
        assert!(g <= BASE && p.is_multiple_of(SHA_COUNT) && p / SHA_COUNT <= BASE);
        // Concatenate unpadded records BEFORE generating any trace. The
        // SHA chip computes global block counters and carry columns across
        // adjacent blocks. Concatenating finished traces would be incorrect.
        let width = Sha256Config::MAIN_CHIP_WIDTH;
        assert_eq!(guest.matrix.width, width);
        assert_eq!(pow.matrix.width, width);
        let mut data = guest.matrix.values;
        data.truncate(g * width);
        data.extend_from_slice(&pow.matrix.values[..p * width]);
        *self.hasher.records.lock().unwrap() = Some(Sha2SharedRecords {
            num_records: g + p,
            matrix: RowMajorMatrix::new(data, width),
        });
        let mut ctx = <Hasher as Chip<(), CpuBackend<SC>>>::generate_proving_ctx(&self.hasher, ());
        // Stock trace generation uses consecutive request IDs by default.
        // Restore the controller namespace on all 17 rows of each of its
        // compression requests. Leave the SHA words and global index alone.
        let rows = Sha256Config::ROWS_PER_BLOCK;
        let stride = ctx.common_main.width;
        for (i, block) in ctx
            .common_main
            .values
            .chunks_exact_mut(rows * stride)
            .skip(g)
            .take(p)
            .enumerate()
        {
            let tag = F::from_usize(BASE + i);
            for row in block.chunks_exact_mut(stride) {
                *Sha2BlockHasherRoundColsRefMut::from::<Sha256Config>(row).request_id = tag;
            }
        }
        ctx
    }
}

// Register the same four stock SHA AIRs as the SDK. Replace only the CPU
// trace producer for the SHA-256 block hasher. Keep SHA-512 unchanged.
pub(super) fn add_cpu(
    inv: &mut ChipInventory<SC, MatrixRecordArena<F>, CpuBackend<SC>>,
    pow: ShaRecords,
    bitwise: SharedBitwiseOperationLookupChip<8>,
    mem: SharedMemoryHelper<F>,
) -> Result<(), ChipInventoryError> {
    let bits = inv.config().memory_config.pointer_max_bits;
    let guest = ShaRecords::default();
    inv.next_air::<Sha2BlockHasherVmAir<Sha256Config>>()?;
    inv.add_periphery_chip(UnifiedShaChip {
        guest: guest.clone(),
        pow,
        hasher: Hasher::new(bitwise.clone(), bits, mem.clone(), ShaRecords::default()),
    });
    inv.next_air::<Sha2MainAir<Sha256Config>>()?;
    inv.add_executor_chip(Sha2MainChip::<F, Sha256Config>::new(
        guest,
        bitwise.clone(),
        bits,
        mem.clone(),
    ));
    let records = ShaRecords::default();
    inv.next_air::<Sha2BlockHasherVmAir<Sha512Config>>()?;
    inv.add_periphery_chip(Sha2BlockHasherChip::<F, Sha512Config>::new(
        bitwise.clone(),
        bits,
        mem.clone(),
        records.clone(),
    ));
    inv.next_air::<Sha2MainAir<Sha512Config>>()?;
    inv.add_executor_chip(Sha2MainChip::<F, Sha512Config>::new(
        records, bitwise, bits, mem,
    ));
    Ok(())
}
