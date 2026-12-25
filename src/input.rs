use crate::Result;
use doge_utreexo_core::{
    Witness,
    protocol::{Program, decode, encode},
};
use rdoge_consensus::SoftwareCrypto;
use rdoge_interfaces::{Crypto, ScryptScratch, scrypt_scratch_buffer};
use rdoge_openvm::{Claim, Context, Job, Request};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub struct Case {
    pub input: Vec<u8>,
    pub expected: [u8; 32],
    pub claim: Option<Claim>,
    pub blocks: usize,
    pub history: usize,
}

fn project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../rdoge")
}
pub(crate) fn fixtures() -> PathBuf {
    project().join("integrations/doge-utreexo/tests/data")
}

pub fn probe(header: &[u8; 80]) -> Case {
    let mut words = scrypt_scratch_buffer().unwrap();
    let expected = SoftwareCrypto.scrypt_1024_1_1_256(header, &mut ScryptScratch::new(&mut words));
    Case {
        input: header.to_vec(),
        expected,
        claim: None,
        blocks: 1,
        history: 0,
    }
}

pub fn parent() -> Result<[u8; 80]> {
    // The fixture documents a 555-byte AuxPoW header, ending with its parent's base header.
    let raw = hex::decode(fs::read_to_string(fixtures().join("1034384-block.hex"))?.trim())?;
    Ok(raw[555 - 80..555].try_into()?)
}

pub fn vectors() -> Result<Vec<[u8; 80]>> {
    let s = fs::read_to_string(project().join("crates/consensus/tests/software_crypto.rs"))?;
    let test = s
        .split_once("const CORE_SCRYPT_PAIRS:")
        .ok_or("no Core pairs")?
        .1
        .split_once("];")
        .ok_or("no end of pairs")?
        .0;
    let encoded: Vec<_> = test
        .split('"')
        .filter(|s| matches!(s.len(), 64 | 160))
        .collect();
    assert_eq!(encoded.len(), 10);
    let mut all = Vec::new();
    for p in encoded.chunks_exact(2) {
        let header = hex::decode(p[0])?.try_into().unwrap();
        let mut expected = hex::decode(p[1])?;
        expected.reverse();
        assert_eq!(probe(&header).expected.as_slice(), expected);
        all.push(header);
    }
    all.extend([
        parent()?,
        [0; 80],
        [0xff; 80],
        std::array::from_fn(|i| i as u8),
    ]);
    let mut state = 0x12f7_849b_fea9_ce02u64;
    for _ in 0..32 {
        all.push(std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        }));
    }
    Ok(all)
}

pub fn block(name: &str, program: Program) -> Result<Case> {
    let make = |context: Context,
                history: &[u8],
                blocks: Vec<&[u8]>,
                witness: Witness<&[u8]>|
     -> Result<Case> {
        let checked =
            rdoge_utreexo::segment::check(history, &blocks, &witness, context.needs_opt_in())
                .map_err(|e| format!("native replay: {e:?}"))?;
        assert_eq!(checked.history_bytes, history.len());
        let claim = Claim {
            context,
            receipt: checked.receipt,
            max_block_time: checked.max_block_time,
        };
        let count = blocks.len();
        let input = encode(&Request {
            program,
            job: Job::Blocks {
                context,
                history,
                blocks,
                witness,
            },
        });
        Ok(Case {
            input,
            expected: claim.seal(program),
            claim: Some(claim),
            blocks: count,
            history: history.len() / 80,
        })
    };
    let (dir, file, field) = match name {
        "37-38" => (
            project().join("integrations/openvm/tests/data"),
            "headers-26-36.hex",
            0,
        ),
        "168" => (fixtures(), "headers-157-167.hex", 0),
        "8193" => (fixtures(), "headers-8182-8192.txt", 1),
        label if label.starts_with("1025-") && label != "1025-1026" => {
            // A real, contiguous batch of early mainnet blocks. This measures how
            // much of the proof cost is shared by several PoW checks in one job.
            let batches = std::env::var_os("RDOGE_BATCHES")
                .map(PathBuf::from)
                .unwrap_or_else(|| project().join("target/utreexo-data/batches"));
            let prev = fs::read(batches.join("00000003.witness"))?;
            let prev: Witness<&[u8]> = decode(&prev)?;
            let raw = fs::read(batches.join("00000004.witness"))?;
            let mut wit: Witness<&[u8]> = decode(&raw)?;
            let last: u32 = label.strip_prefix("1025-").unwrap().parse()?;
            if !(1027..=1280).contains(&last) {
                return Err("choose a prefix of 3 to 256 blocks starting at height 1025".into());
            }
            if prev.before.height != 768
                || prev.blocks.len() != 256
                || wit.before.height != 1024
                || wit.blocks.len() < (last - 1024) as usize
            {
                return Err(
                    "expected 256-block mainnet witness batches at heights 769 and 1025".into(),
                );
            }
            let mut history = Vec::with_capacity(prev.blocks.len() * 80);
            for b in &prev.blocks {
                history.extend_from_slice(b.raw.get(..80).ok_or("invalid base header")?);
            }
            wit.blocks.truncate((last - 1024) as usize);
            let context = Context {
                bootstrap: (wit.before.height, wit.before.tip),
            };
            let blocks: Vec<_> = wit.blocks.iter().map(|b| b.raw).collect();
            // Prefixes spanning a difficulty adjustment can require older headers.
            // Discover the exact suffix by authenticated native replay and check
            // it again inside make() before binding the VM request.
            let used =
                rdoge_utreexo::segment::check(&history, &blocks, &wit, context.needs_opt_in())
                    .map_err(|e| format!("discover batch history: {e:?}"))?
                    .history_bytes;
            return make(context, &history[history.len() - used..], blocks, wit);
        }
        other => {
            // Only read the wire blocks and witness. Re-run native replay and bind the
            // statement to the current program instead of reusing any old seal or proof.
            let path = match other {
                "1025" => "early.work",
                "1025-1026" => "two/00000001.work",
                "1034384" => "aux/00000001.work",
                _ => other,
            };
            let work = std::env::var_os("RDOGE_WORK")
                .map(PathBuf::from)
                .unwrap_or_else(|| project().join("target/stateless-proof/guest-cost-0a7a885"));
            let raw = fs::read(work.join(path))?;
            let (old, prefix, data): (Claim, Option<&[u8]>, &[u8]) = decode(&raw)?;
            assert!(prefix.is_none());
            let Request {
                job:
                    Job::Blocks {
                        context,
                        history,
                        blocks,
                        witness,
                    },
                ..
            } = decode(data)?
            else {
                return Err("expected a segment job".into());
            };
            let case = make(context, history, blocks, witness)?;
            assert_eq!(case.claim.as_ref(), Some(&old));
            return Ok(case);
        }
    };
    let raw = hex::decode(fs::read_to_string(dir.join(format!("{name}.witness.hex")))?.trim())?;
    let witness: Witness<&[u8]> = decode(&raw)?;
    let history = hex::decode(
        fs::read_to_string(dir.join(file))?
            .lines()
            .map(|line| line.split_whitespace().nth(field).unwrap())
            .collect::<String>(),
    )?;
    let context = Context {
        bootstrap: (witness.before.height, witness.before.tip),
    };
    let blocks = witness.blocks.iter().map(|b| b.raw).collect();
    make(context, &history, blocks, witness)
}

/// Independently generated by scripts/oracle.py using hashlib.scrypt.
#[test]
fn native_vectors_match_openssl() {
    let samples = vectors().unwrap();
    assert_eq!(samples.len(), 41);
    let mut pairs = Vec::new();
    for h in samples {
        pairs.extend(h);
        pairs.extend(probe(&h).expected);
    }
    assert_eq!(
        hex::encode(doge_utreexo_core::hash(&pairs)),
        "6ba13c7eb8b009dc7a6459c50c0f79d9181081f4ba22e63304a2ea5463189c0d"
    );
}
