//! Interoperability check only. Public fixed test case with N=16, r=2, p=2.
//! The wide variant also uses XOR256. The joint VM uses ordinary RV32 XOR.
#![forbid(unsafe_code)]
use openvm_sha2::Sha256;
use scrypt_intrinsic::salsa_assign;
#[cfg(feature = "wide")]
use scrypt_intrinsic::xor256_assign;
use {openvm_verify_stark_guest as _, rdoge_openvm as _};
#[cfg(target_os = "zkvm")]
openvm::init!();

type Lane = [[u32; 16]; 4];

fn block_mix(x: &mut Lane) {
    let mut state = x[3];
    for block in x.iter_mut() {
        salsa_assign(&mut state, block);
        *block = state;
    }
    // RFC 7914 section 4: even outputs precede odd outputs. This step
    // disappears for r=1, so a Dogecoin-only test cannot exercise it.
    x.swap(1, 2);
}

fn romix(x: &mut Lane) {
    let mut v = [[[0u32; 16]; 4]; 16];
    for row in &mut v {
        *row = *x;
        block_mix(x);
    }
    for _ in 0..16 {
        let j = (x[3][0] & 15) as usize;
        for (a, b) in x.iter_mut().zip(&v[j]) {
            for (u, v) in a
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(b.as_chunks::<8>().0)
            {
                #[cfg(feature = "wide")]
                xor256_assign(u, v);
                #[cfg(not(feature = "wide"))]
                for (a, b) in u.iter_mut().zip(v) {
                    *a ^= *b;
                }
            }
        }
        block_mix(x);
    }
}

fn main() {
    // Input is part of the program commitment. No secret data or host oracle.
    let header: [u8; 80] = std::array::from_fn(|i| i as u8);
    let mut h = Sha256::new();
    h.update(&header);
    let key = h.finalize();
    let pad = |byte| {
        let mut block = [byte; 64];
        for (v, k) in block.iter_mut().zip(key) {
            *v ^= k;
        }
        let mut h = Sha256::new();
        h.update(&block);
        h
    };
    let inner = pad(0x36);
    let outer = pad(0x5c);
    let finish = |mut h: Sha256, index: u32| {
        h.update(&index.to_be_bytes());
        let mut mac = outer.clone();
        mac.update(&h.finalize());
        mac.finalize()
    };
    let mut initial = inner.clone();
    initial.update(&header);
    let mut last = inner;
    for lane in 0..2 {
        let mut x = [[0u32; 16]; 4];
        for (i, part) in x
            .as_flattened_mut()
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .enumerate()
        {
            let bytes = finish(initial.clone(), lane * 8 + i as u32 + 1);
            for (word, b) in part.iter_mut().zip(bytes.as_chunks::<4>().0) {
                *word = u32::from_le_bytes(*b);
            }
        }
        romix(&mut x);
        for block in x {
            last.update(block.map(u32::to_le_bytes).as_flattened());
        }
    }
    openvm::io::reveal_bytes32(finish(last, 1));
}
