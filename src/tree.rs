//! End-to-end test for one bundled BIP34 prefix and the first AuxPoW suffix.
//! The key comes from the local ELF and VM. A saved segment cannot supply a key.
use crate::{Result, Sdk, input, timing::Times};
use doge_utreexo_core::{
    hash,
    protocol::{Program, decode, encode},
};
use openvm_sdk::{DeferralInput, F, VmStarkProof, openvm_circuit::arch::instructions::exe::VmExe};
use openvm_stark_backend::{codec::Encode, p3_field::PrimeField32};
use openvm_stark_sdk::config::baby_bear_poseidon2::Digest;
use openvm_verify_stark_circuit::extension::{get_deferral_state, get_raw_deferral_results};
use openvm_verify_stark_host::{verify_vm_stark_proof_decoded, vk::VmStarkVerifyingKey};
use rdoge_openvm::{Claim, Context, Job, Request};
use rdoge_utreexo::{Profile, Stateless, guest_key};
use serde_json::json;
use std::{fs, path::PathBuf, sync::Arc, time::Instant};

pub struct Tree<'a> {
    pub arm: &'a str,
    pub sdk: &'a Sdk,
    pub exe: Arc<VmExe<F>>,
    pub program: Program,
    pub vk: &'a VmStarkVerifyingKey,
    pub times: &'a Times,
}

impl Tree<'_> {
    fn verify(&self, claim: &Claim, proof: &VmStarkProof) -> Result<()> {
        verify_vm_stark_proof_decoded(self.vk, proof)?;
        if !proof
            .user_pvs_proof
            .public_values
            .iter()
            .map(|f| f.as_canonical_u32())
            .eq(claim.seal(self.program).map(u32::from))
        {
            return Err("wrong public statement".into());
        }
        Ok(())
    }

    fn compose(
        &self,
        job: Job<&[u8]>,
        claim: &Claim,
        child_vk: &VmStarkVerifyingKey,
        children: &[VmStarkProof],
    ) -> Result<(VmStarkProof, serde_json::Value)> {
        let _ = self.times.take();
        let start = Instant::now();
        let [commit] = self
            .sdk
            .deferral_circuit_cached_commits(0)?
            .try_into()
            .map_err(|_| "expected one deferred verifier")?;
        let cached: Digest = commit.into();
        let req = encode(&Request {
            program: self.program,
            job,
        });
        let mut stdin = crate::stdin_for(self.arm, &req);
        for result in get_raw_deferral_results(child_vk, children, cached)? {
            stdin.write_bytes(&result.input);
        }
        stdin
            .deferrals
            .push(get_deferral_state(child_vk, children, cached, 0)?);
        let def = [DeferralInput::from_inputs(children)];
        let (proof, _) = self.sdk.prover(self.exe.clone())?.prove(stdin, &def)?;
        let elapsed = start.elapsed().as_secs_f64();
        let verify = Instant::now();
        self.verify(claim, &proof)?;
        let verified = verify.elapsed().as_secs_f64();
        let record = json!({"prove_s":elapsed,"verify_s":verified,"children":children.len(),
            "phases_s":self.times.take(),"statement":hex::encode(hash(&encode(claim)))});
        eprintln!(
            "verified {}-child recursion in {verified:.4}s, proved in {elapsed:.3}s",
            children.len()
        );
        Ok((proof, record))
    }

    pub fn join(&self, setup: f64) -> Result<()> {
        let arm = self.arm;
        let proof_dir = PathBuf::from(
            std::env::var_os("SAVE_PROOFS")
                .ok_or("set SAVE_PROOFS to the segment proof directory")?,
        );
        let case = input::block("1034384", self.program)?;
        let name = format!("block-{arm}-{}", hex::encode(&case.expected[..6]));
        let raw = fs::read(proof_dir.join(format!("{name}.proof")))?;
        let (block, encoded): (Claim, &[u8]) = decode(&raw)?;
        if case.claim.as_ref() != Some(&block) {
            return Err("segment differs from native replay".into());
        }
        let part =
            VmStarkProof::decode_from_bytes_using_vk(&self.vk.mvk, &self.vk.baseline, encoded)?;
        self.verify(&block, &part)?;

        let fixture = input::fixtures().join("bip34");
        let receipt = fs::read(fixture.join("final.receipt.json"))?;
        let prefix = fs::read(fixture.join("final.proof"))?;
        let chain =
            Stateless::bootstrap(Profile::Mainnet, &receipt, &prefix).map_err(|e| e.to_string())?;
        let bootstrap = Claim {
            context: Context {
                bootstrap: chain.bootstrap_block(),
            },
            receipt: chain.receipt().clone(),
            max_block_time: 0,
        };
        let children = vec![bootstrap.clone(), block];
        let root = Claim::join(&children)?;
        let (_, source_vk) = guest_key().map_err(|e| e.to_string())?;
        let source =
            VmStarkProof::decode_from_bytes_using_vk(&source_vk.mvk, &source_vk.baseline, &prefix)?;
        let (wrapped, wrap) = self.compose(
            Job::Bootstrap(bootstrap.clone()),
            &bootstrap,
            &source_vk,
            &[source],
        )?;
        let (proof, join) = self.compose(Job::Join(children), &root, self.vk, &[wrapped, part])?;
        let mut encoded = Vec::new();
        proof.encode(&mut encoded)?;
        let envelope = encode(&(&root, encoded.as_slice()));
        let key = crate::export_key(self.program, self.vk)?;
        let pin = hex::encode(hash(&key));
        let dir = proof_dir.join(format!("final-{arm}"));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("app.vk"), key)?;
        fs::write(dir.join("app.pin"), &pin)?;
        fs::write(dir.join("final.proof"), &envelope)?;
        println!(
            "{}",
            json!({"arm":arm,"kind":"tree","mode":"join","case":"1034384",
            "setup_s":setup,"wrap":wrap,"join":join,"key_sha256":pin,"segment":name,
            "program_sha256":hex::encode(hash(&encode(&self.program))),
            "proof_sha256":hex::encode(hash(&envelope)),"proof_bytes":envelope.len(),
            "statement":hex::encode(hash(&encode(&root))),"pvs":hex::encode(root.seal(self.program))})
        );
        Ok(())
    }
}
