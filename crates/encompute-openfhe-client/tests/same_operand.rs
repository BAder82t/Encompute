//! One ciphertext as both operands of a multiplication. In OpenFHE v1.5.1,
//! the pinned version, `EvalMultMutable(a, a)` rescales `a` twice under some
//! CKKS scaling modes: the result, or a later use of `a`, is wrong
//! (openfhe-development#1339). Encompute calls `EvalMult`, which works on
//! copies.

use encompute_backend::{CkksClient, CkksEvaluator, ExactClient, ExactEvaluator};
use encompute_ckks::select_params;
use encompute_ir::Elem;
use encompute_openfhe::{BgvEvaluator, OpenFheEvaluator};
use encompute_openfhe_client::{BgvClient, OpenFheClient};

/// x^2, x^4 and x^8 by squaring one ciphertext each time, fresh and with a
/// rescaling pending, and each operand still right afterwards.
#[test]
fn a_ckks_ciphertext_multiplied_by_itself() {
    let params = select_params(4, 4.0, 1e-3, 8).unwrap();
    let client = OpenFheClient::generate(&params, &[]).unwrap();
    let mut ev = OpenFheEvaluator::new(&params).unwrap();
    ev.load_keys(&client.evaluation_keys().unwrap()).unwrap();
    let x: Vec<f64> = (0..client.slots())
        .map(|i| 1.1 - 0.1 * (i % 23) as f64)
        .collect();
    let check = |c: &encompute_openfhe::OpenFheCiphertext, power: i32| {
        let got = client.decrypt(&ev.store_ciphertext(c).unwrap()).unwrap();
        for (i, (g, v)) in got.iter().zip(&x).enumerate() {
            let want = v.powi(power);
            assert!(
                (g - want).abs() < 1e-4,
                "x^{power}, slot {i}: {g} vs {want}"
            );
        }
    };
    let mut c = ev.load_ciphertext(&client.encrypt(&x).unwrap()).unwrap();
    for power in [1, 2, 4] {
        let squared = ev.mul(&c, &c).unwrap();
        check(&squared, 2 * power);
        check(&c, power);
        // The operand is still usable, not only decryptable.
        check(&ev.mul_const(&c, 1.0).unwrap(), power);
        c = squared;
    }
    // Zero is the case that raises no error when it goes wrong.
    let one = ev.load_ciphertext(&client.encrypt(&x).unwrap()).unwrap();
    let zero = ev.sub(&one, &one).unwrap();
    ev.mul(&zero, &zero).unwrap();
    let later = ev.add_const(&zero, -1.234375).unwrap();
    let got = client
        .decrypt(&ev.store_ciphertext(&later).unwrap())
        .unwrap();
    assert!(got.iter().all(|g| (g + 1.234375).abs() < 1e-4), "{got:?}");
}

#[test]
fn a_bgv_ciphertext_multiplied_by_itself() {
    let client = BgvClient::generate(2).unwrap();
    let mut ev = BgvEvaluator::new(2).unwrap();
    ev.load_keys(&client.evaluation_keys().unwrap()).unwrap();
    let sent = client.encrypt(Elem::U16, 13).unwrap();
    let x = ev.load(Elem::U16, &sent).unwrap();
    let value = |c| {
        let bytes = ev.store(c).unwrap();
        client.decrypt(Elem::U16, &bytes).unwrap()
    };
    let squared = ev.mul(&x, &x).unwrap();
    let fourth = ev.mul(&squared, &squared).unwrap();
    assert_eq!((value(&squared), value(&fourth)), (169, 28561));
    assert_eq!(
        (value(&x), value(&squared)),
        (13, 169),
        "an operand changed"
    );
}

/// No call to OpenFHE's functions that change their operands
/// (`EvalMultMutable` and the like).
#[test]
fn no_call_changes_its_operands() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut read = 0;
    for dir in ["encompute-openfhe/cpp", "encompute-openfhe-client/cpp"] {
        for f in std::fs::read_dir(crates.join(dir)).unwrap() {
            let f = f.unwrap().path();
            let text = std::fs::read_to_string(&f).unwrap();
            assert!(!text.contains("Mutable"), "{}", f.display());
            read += 1;
        }
    }
    assert!(read >= 8, "only {read} files");
}
