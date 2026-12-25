//! The probe and stateless verifier are separate ELFs with different public outputs.
#![forbid(unsafe_code)]

#[path = "../../../rdoge/integrations/openvm/guest/src/crypto.rs"]
mod upstream;

#[cfg(feature = "sha")]
mod pow;
#[cfg(feature = "full")]
mod pow {
    pub fn digest(header: &[u8; 80], _: &mut rdoge_interfaces::ScryptScratch<'_>) -> [u8; 32] {
        scrypt_intrinsic::scrypt_1024_1_1(header)
    }
}
#[cfg(any(feature = "sha", feature = "full"))]
mod provider;
#[cfg(any(feature = "sha", feature = "full"))]
use provider::Accelerated as Selected;
#[cfg(not(any(feature = "sha", feature = "full")))]
use upstream::GuestCrypto as Selected;

use openvm::io::{read_vec, reveal_bytes32};
// Both binaries share a Cargo manifest. The isolated probe has no recursive job.
#[cfg(feature = "probe")]
use {openvm_verify_stark_guest as _, rdoge_openvm as _};
#[cfg(target_os = "zkvm")]
openvm::init!();

#[cfg(feature = "probe")]
fn main() {
    use rdoge_interfaces::{Crypto, ScryptScratch, scrypt_scratch_buffer};
    let bytes = read_vec();
    let header: &[u8; 80] = bytes.as_slice().try_into().expect("one header");
    let mut words = scrypt_scratch_buffer().unwrap();
    let digest = Selected.scrypt_1024_1_1_256(header, &mut ScryptScratch::new(&mut words));
    reveal_bytes32(digest);
}

#[cfg(not(feature = "probe"))]
fn main() {
    use doge_utreexo_core::protocol::{Program, decode};
    use openvm_verify_stark_guest::{ProofOutput, verify_stark};
    use rdoge_openvm::Request;
    let bytes = read_vec();
    let request: Request<&[u8]> = decode(&bytes).expect("invalid stateless input");
    let output = request
        .evaluate(&Selected, |program, seal| {
            let Program::OpenVm { exe, vm } = program else {
                return Err("expected OpenVM");
            };
            let handle = read_vec()
                .try_into()
                .map_err(|_| "invalid deferral handle")?;
            verify_stark::<0>(
                &handle,
                &ProofOutput {
                    app_exe_commit: exe,
                    app_vm_commit: vm,
                    user_public_values: seal.to_vec(),
                },
            );
            Ok(())
        })
        .expect("invalid stateless proof");
    reveal_bytes32(output);
}
