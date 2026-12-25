//! CPU benchmarks using rdoge's OpenVM 2.1 stateless verifier profile.
mod input;
mod timing;
mod tree;
use openvm_sdk::openvm_circuit::system::memory::merkle::public_values::extract_public_values;

use doge_utreexo_core::{
    hash,
    protocol::{Program, encode},
};
use openvm_algebra_circuit::ModularExtension;
use openvm_ecc_circuit::{SECP256K1_CONFIG, WeierstrassExtension};
use openvm_sdk::{
    StdIn, VmStarkProof,
    config::{AggregationSystemParams, AppConfig, default_system_params},
    prover::DeferralAggProver,
};
use openvm_sdk_config::{SdkVmConfig, deferral::SupportedDeferral};
use openvm_stark_backend::{codec::Encode, p3_field::PrimeField32};
use openvm_stark_sdk::config::hook_params_with_100_bits_security;
use openvm_transpiler::{elf::Elf, openvm_platform::memory::MEM_SIZE};
use openvm_verify_stark_host::{verify_vm_stark_proof_decoded, vk::VmStarkVerifyingKey};
use serde_json::json;
use std::{fs, time::Instant};
type Sdk = openvm_sdk::GenericSdk<openvm_sdk::DefaultStarkEngine, openvm_scrypt::CpuBuilder>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn bytes(digest: [impl PrimeField32; 8]) -> [u8; 32] {
    digest
        .map(|f| f.as_canonical_u32().to_le_bytes())
        .as_flattened()
        .try_into()
        .unwrap()
}

fn paired_route(arm: &str) -> Option<u8> {
    match arm {
        "internal" => Some(0),
        "guestsha" => Some(1),
        "both" => Some(2),
        _ => None,
    }
}

fn stdin_for(arm: &str, payload: &[u8]) -> StdIn {
    if let Some(route) = paired_route(arm) {
        let mut bytes = payload.to_vec();
        bytes.push(route);
        StdIn::from_bytes(&bytes)
    } else {
        StdIn::from_bytes(payload)
    }
}

fn machine(arm: &str) -> Result<Sdk> {
    let agg = AggregationSystemParams::default();
    let system = SdkVmConfig::riscv32().system.config;
    let def = DeferralAggProver::verify_stark(
        &agg,
        hook_params_with_100_bits_security(),
        system.memory_config.memory_dimensions(),
        system.num_public_values,
    );
    let def_cfg = def
        .multi_deferral_circuit_prover
        .make_config(vec![SupportedDeferral::VerifyStark]);
    let mut vm = SdkVmConfig::builder()
        .system(Default::default())
        .rv32i(Default::default())
        .rv32m(Default::default())
        .io(Default::default())
        .sha2(Default::default())
        .modular(ModularExtension::new(vec![
            SECP256K1_CONFIG.modulus.clone(),
            SECP256K1_CONFIG.scalar.clone(),
        ]))
        .ecc(WeierstrassExtension::new(vec![SECP256K1_CONFIG.clone()]))
        .deferral(def_cfg)
        .build();
    if matches!(arm, "wide" | "perm4") {
        vm.bigint = Some(Default::default());
    }
    let mut vm = vm.optimize();
    vm.system.config.segmentation_max_memory = 4 << 30;
    let adjacent_sha2 = if arm == "unified" || paired_route(arm).is_some() {
        vm.sha2.take().map(|_| Default::default())
    } else {
        None
    };
    let vm = openvm_scrypt::Config {
        sdk: vm,
        adjacent_sha2,
        alu: matches!(arm, "alu4" | "alu8").then_some(openvm_scrypt::BasicAlu256),
        full: match arm {
            "full" | "dual" => Some(openvm_scrypt::Scrypt::Full),
            "split" => Some(openvm_scrypt::Scrypt::Split),
            "shared" => Some(openvm_scrypt::Scrypt::Shared),
            "fused" => Some(openvm_scrypt::Scrypt::Fused),
            "unified" => Some(openvm_scrypt::Scrypt::Unified),
            _ if paired_route(arm).is_some() => Some(openvm_scrypt::Scrypt::Paired),
            _ => None,
        },
        romix: (arm == "romix").then_some(openvm_scrypt::Romix),
        mix: (arm == "blockmix").then_some(openvm_scrypt::BLOCKMIX),
        salsa: matches!(arm, "salsa" | "wide" | "alu8" | "dual").then_some(openvm_scrypt::SALSA),
        perm4: matches!(arm, "perm4" | "alu4").then_some(openvm_scrypt::PERM4),
    };
    Ok(Sdk::builder()
        .app_config(AppConfig::new(vm, default_system_params()))
        .agg_params(agg)
        .deferral_agg_prover(def)
        .build()?)
}

fn export_key(program: Program, vk: &VmStarkVerifyingKey) -> Result<Vec<u8>> {
    Ok(bitcode::serialize(&(
        "rdoge/stateless/openvm-2.1/v2",
        program,
        vk,
    ))?)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let arm = args.next().ok_or(
        "base | sha | salsa | wide | perm4 | alu8 | alu4 | blockmix | romix | full | split | shared | dual | fused | unified | internal | guestsha | both",
    )?;
    let kind = args
        .next()
        .ok_or("probe | block | reuse | bare | mixed | external")?;
    let mode = args.next().ok_or("vectors | meter | prove | join")?;
    assert!(matches!(
        arm.as_str(),
        "base"
            | "sha"
            | "salsa"
            | "wide"
            | "perm4"
            | "alu8"
            | "alu4"
            | "blockmix"
            | "romix"
            | "full"
            | "split"
            | "shared"
            | "dual"
            | "fused"
            | "unified"
            | "internal"
            | "guestsha"
            | "both"
    ));
    let paired = paired_route(&arm);
    if paired.is_some() && kind != "probe" && (kind != "block" || arm == "both") {
        return Err("internal and guestsha support block or probe, both requires probe".into());
    }
    let joint = matches!(arm.as_str(), "shared" | "dual" | "fused" | "unified");
    let probe = matches!(kind.as_str(), "probe" | "mixed" | "external" | "bare");
    if !(matches!(kind.as_str(), "probe" | "block" | "reuse") || (joint && probe)) {
        return Err("bare, mixed and external need a joint VM".into());
    }
    if kind == "reuse" && ((!joint && arm != "alu8") || mode != "prove" || args.len() != 0) {
        return Err("usage: alu8|shared|dual|fused|unified reuse prove".into());
    }
    assert!(matches!(
        mode.as_str(),
        "vectors" | "meter" | "prove" | "join"
    ));
    let times = timing::Times::listen()?;
    let start = Instant::now();
    let sdk = machine(&arm)?;
    // Same guest bytecode isolates the cost of registering extra VM components.
    let guest = match arm.as_str() {
        "alu8" => "wide",
        "alu4" => "perm4",
        "split" | "shared" | "dual" | "fused" | "unified" => "full",
        _ if paired.is_some() => "paired",
        other => other,
    };
    let elf_name = match kind.as_str() {
        "bare" => "probe-bare".to_owned(),
        "mixed" => "probe-mixed".to_owned(),
        "external" => "probe-salsa".to_owned(),
        "reuse" if joint => "reuse-salsa".to_owned(),
        _ => format!("{kind}-{guest}"),
    };
    let raw = fs::read(format!("target/elf/{elf_name}.elf"))?;
    let elf = Elf::decode(&raw, MEM_SIZE as u32).map_err(|e| e.to_string())?;
    let exe = sdk.convert_to_exe(elf)?;
    if mode == "vectors" {
        assert!(probe);
        let vectors = input::vectors()?;
        for h in &vectors {
            let case = input::probe(h);
            assert_eq!(
                sdk.execute(exe.clone(), stdin_for(&arm, &case.input))?,
                case.expected
            );
        }
        println!(
            "{}",
            json!({"arm":arm,"vectors_checked":vectors.len(),"elf":hex::encode(hash(&raw))})
        );
        return Ok(());
    }
    let prover = sdk.prover(exe.clone())?;
    let baseline = prover.generate_baseline();
    let reuse_reference = if kind == "reuse" {
        // Derive the regular rdoge program commitment using the *same*
        // SDK instance. It must match the independent metering manifest.
        let raw = fs::read(format!("target/elf/block-{guest}.elf"))?;
        let elf = Elf::decode(&raw, MEM_SIZE as u32).map_err(|e| e.to_string())?;
        let reference = sdk.prover(sdk.convert_to_exe(elf)?)?;
        let vm = bytes(prover.app_vm_commit());
        assert_eq!(vm, bytes(reference.app_vm_commit()));
        let rdoge = Program::OpenVm {
            exe: bytes(reference.generate_baseline().app_exe_commit()),
            vm,
        };
        Some(json!({"rdoge_program": hex::encode(hash(&encode(&rdoge))),
            "vm_commit": hex::encode(vm), "n": 16, "r": 2, "p": 2}))
    } else {
        None
    };
    let program = Program::OpenVm {
        exe: bytes(baseline.app_exe_commit()),
        vm: bytes(prover.app_vm_commit()),
    };
    let vk = VmStarkVerifyingKey {
        mvk: sdk.agg_vk().as_ref().clone(),
        baseline,
    };
    let names: Vec<_> = prover
        .app_prover
        .vm()
        .air_names()
        .map(String::from)
        .collect();
    let vm = prover.app_prover.vm();
    let setup = start.elapsed().as_secs_f64();
    eprintln!("setup {setup:.3}s");
    if mode == "join" {
        if kind != "block" || args.next().is_some() {
            return Err("usage: <arm> block join".into());
        }
        drop(prover);
        return tree::Tree {
            arm: &arm,
            sdk: &sdk,
            exe,
            program,
            vk: &vk,
            times: &times,
        }
        .join(setup);
    }
    let mut labels: Vec<_> = args.collect();
    if probe && labels.is_empty() {
        labels.push("parent".into());
    }
    if kind == "reuse" {
        labels.push("scrypt-16-2-2".to_owned());
    }
    if labels.is_empty() {
        return Err("select a block fixture".into());
    }
    for label in labels {
        let case = if probe {
            input::probe(&input::parent()?)
        } else if kind == "reuse" {
            input::Case {
                input: vec![],
                // Python OpenSSL check in scripts/reuse.sh.
                expected: hex::decode(
                    "69937e11ccbbc735b9b4a3c83e357f1df41c3b8a8ebe2b91bc910a29c09a133b",
                )?
                .try_into()
                .unwrap(),
                claim: None,
                blocks: 0,
                history: 0,
            }
        } else {
            input::block(&label, program)?
        };
        let stdin = || stdin_for(&arm, &case.input);
        let (segments, state) = vm
            .metered_interpreter(&exe)?
            .execute_metered(stdin(), vm.build_metered_ctx(&exe))?;
        let pvs = extract_public_values(32, &state.memory.memory);
        assert_eq!(pvs, case.expected);
        drop(state);
        let (cost, state) = vm
            .metered_cost_interpreter(&exe)?
            .execute_metered_cost(stdin(), vm.build_metered_cost_ctx())?;
        assert_eq!(extract_public_values(32, &state.memory.memory), pvs);
        drop(state);
        let (cells, insns) = (cost.cost, cost.instret);
        assert_eq!(insns, segments.iter().map(|s| s.num_insns).sum::<u64>());
        let part: Vec<_> = segments.iter().map(|s| s.num_insns).collect();
        let rows: Vec<_> = names
            .iter()
            .enumerate()
            .filter_map(|(idx, name)| {
                let sum: u64 = segments.iter().map(|s| s.trace_heights[idx] as u64).sum();
                (sum != 0).then_some((idx, name, sum, cost.widths[idx]))
            })
            .collect();
        let mut record = json!({"arm":arm,"kind":kind,"case":label,"mode":mode,
            "elf":hex::encode(hash(&raw)),"program_sha256":hex::encode(hash(&encode(&program))),
            "blocks":case.blocks,"history":case.history,"setup_s":setup,
            "statement":case.claim.as_ref().map(|c|hex::encode(hash(&encode(c)))),
            "pvs":hex::encode(&pvs),"insns":insns,"cells":cells,"segments":part,"rows":rows});
        eprintln!(
            "{arm} {kind} {label}: {insns} instructions, {cells} cost, {} segments",
            segments.len()
        );
        if let Some(route) = paired {
            record["route"] = json!(route);
            record["payload_sha256"] = json!(hex::encode(hash(&case.input)));
        }
        if joint || paired.is_some() {
            record["vm_commit"] = json!(hex::encode(bytes(prover.app_vm_commit())));
            record["exe_commit"] = json!(hex::encode(bytes(vk.baseline.app_exe_commit())));
            record["air_names"] = json!(&names);
        }
        // A SHA-256 compression has 17 trace rows. Each periphery is
        // padded independently in each segment, including the last one.
        if kind == "block" || paired.is_some() {
            let sha_rows: Vec<_> = names
                .iter()
                .enumerate()
                .filter(|(_, name)| name.as_str() == "Sha2BlockHasherVmAir<Sha256Config>")
                .map(|(i, _)| {
                    segments
                        .iter()
                        .map(|s| s.trace_heights[i])
                        .collect::<Vec<_>>()
                })
                .collect();
            record["sha256_rows_by_air"] = json!(sha_rows);
        }
        if let Some(info) = &reuse_reference {
            record["reuse"] = info.clone();
        }
        if mode == "prove" {
            let _ = times.take();
            let t = Instant::now();
            let mut pr = sdk.prover(exe.clone())?;
            let (proof, _) = pr.prove(stdin(), &[])?;
            let prove = t.elapsed().as_secs_f64();
            let mut encoded = vec![];
            proof.encode(&mut encoded)?;
            let t = Instant::now();
            let decoded =
                VmStarkProof::decode_from_bytes_using_vk(&vk.mvk, &vk.baseline, &encoded)?;
            verify_vm_stark_proof_decoded(&vk, &decoded)?;
            assert!(
                decoded
                    .user_pvs_proof
                    .public_values
                    .iter()
                    .map(|f| f.as_canonical_u32())
                    .eq(case.expected.map(u32::from))
            );
            let verify = t.elapsed().as_secs_f64();
            record["prove_s"] = json!(prove);
            record["phases_s"] = times.take();
            record["verify_s"] = json!(verify);
            record["proof_bytes"] = json!(encoded.len());
            record["proof_sha256"] = json!(hex::encode(hash(&encoded)));
            eprintln!("verified in {verify:.4}s, proved in {prove:.3}s");
            if let Some(dir) = std::env::var_os("SAVE_PROOFS") {
                let dir = std::path::PathBuf::from(dir);
                fs::create_dir_all(&dir)?;
                let id = format!("{kind}-{arm}-{}", hex::encode(&case.expected[..6]));
                let bundle = if let Some(claim) = &case.claim {
                    encode(&(claim, encoded.as_slice()))
                } else {
                    encoded
                };
                let key = export_key(program, &vk)?;
                let pin = hex::encode(hash(&key));
                record["key_sha256"] = json!(pin);
                record["output_id"] = json!(id);
                fs::write(dir.join(format!("{id}.proof")), bundle)?;
                fs::write(dir.join(format!("{id}.vk")), key)?;
                fs::write(dir.join(format!("{id}.pin")), pin)?;
            }
        }
        println!("{record}");
    }
    Ok(())
}
