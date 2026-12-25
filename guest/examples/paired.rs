//! Same-ELF test of PBKDF2 placement. The final private input byte is
//! an experimental selector. The block guest always verifies the full claim.
#![forbid(unsafe_code)]

#[path = "../src/pow.rs"]
mod guest_pow;
#[path = "../src/provider.rs"]
mod provider;
#[path = "../../../rdoge/integrations/openvm/guest/src/crypto.rs"]
mod upstream;

use openvm::io::{read_vec, reveal_bytes32};
use provider::Accelerated;
use std::sync::atomic::{AtomicU8, Ordering};
#[cfg(feature = "probe")]
use {openvm_verify_stark_guest as _, rdoge_openvm as _};
#[cfg(target_os = "zkvm")]
openvm::init!();

// Set once at boot. The existing unit provider can then be used verbatim.
static ROUTE: AtomicU8 = AtomicU8::new(u8::MAX);

mod pow {
    use super::{Ordering, ROUTE, guest_pow};
    use rdoge_interfaces::ScryptScratch;
    use scrypt_intrinsic::scrypt_1024_1_1;

    pub fn digest(header: &[u8; 80], scratch: &mut ScryptScratch<'_>) -> [u8; 32] {
        match ROUTE.load(Ordering::Relaxed) {
            0 => scrypt_1024_1_1(header),
            1 => guest_pow::digest(header, scratch),
            #[cfg(feature = "probe")]
            2 => {
                let h = guest_pow::digest(header, scratch);
                let mut z = [u32::MAX; 16];
                scrypt_intrinsic::salsa_assign(&mut z, &[u32::MAX; 16]);
                assert_eq!(z, [0; 16]);
                assert_eq!(h, scrypt_1024_1_1(header));
                h
            }
            _ => panic!("invalid test selector"),
        }
    }
}

fn main() {
    let mut bytes = read_vec();
    let route = bytes.pop().expect("missing test selector");
    assert!(route <= if cfg!(feature = "probe") { 2 } else { 1 });
    ROUTE.store(route, Ordering::Relaxed);
    #[cfg(feature = "probe")]
    {
        use rdoge_interfaces::{Crypto, ScryptScratch, scrypt_scratch_buffer};
        let header: &[u8; 80] = bytes.as_slice().try_into().expect("one header");
        let mut words = scrypt_scratch_buffer().unwrap();
        let digest = Accelerated.scrypt_1024_1_1_256(header, &mut ScryptScratch::new(&mut words));
        reveal_bytes32(digest);
    }
    #[cfg(not(feature = "probe"))]
    {
        use doge_utreexo_core::protocol::{Program, decode};
        use openvm_verify_stark_guest::{ProofOutput, verify_stark};
        use rdoge_openvm::Request;
        let request: Request<&[u8]> = decode(&bytes).expect("invalid stateless input");
        let output = request
            .evaluate(&Accelerated, |program, seal| {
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
}
