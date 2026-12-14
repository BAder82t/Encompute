//! Production deployments should read the root key provider token from a
//! mounted file. The keybroker does not know the deployment mode, so it
//! reports which source it would use and the caller warns.

use encompute_keybroker::{plain_token_warning, TokenSource};

fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k| {
        pairs
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| (*v).to_owned())
    }
}

#[test]
fn a_plain_token_is_reported_by_name_without_its_value() {
    let env = env_of(&[("BAO_ADDR", "http://x"), ("BAO_TOKEN", "s.very-secret")]);
    let (src, w) = plain_token_warning(&env);
    assert_eq!(src, TokenSource::Plain);
    let w = w.unwrap();
    assert!(
        w.contains("BAO_TOKEN") && w.contains("BAO_TOKEN_FILE") && w.contains("0.4"),
        "{w}"
    );
    assert!(!w.contains("s.very-secret") && !w.contains("s.very"));
    let (_, w) = plain_token_warning(&env_of(&[("VAULT_TOKEN", "v")]));
    assert!(w.unwrap().contains("VAULT_TOKEN_FILE"));
}

#[test]
fn a_file_token_gives_no_warning_and_a_plain_one_beside_it_is_ignored() {
    let (src, w) = plain_token_warning(&env_of(&[("BAO_TOKEN_FILE", "/run/secrets/t")]));
    assert_eq!(src, TokenSource::File);
    assert!(w.is_none());
    let (src, w) = plain_token_warning(&env_of(&[
        ("BAO_TOKEN_FILE", "/run/secrets/t"),
        ("BAO_TOKEN", "s.x"),
    ]));
    assert_eq!(src, TokenSource::FileOverPlain);
    assert!(w.unwrap().contains("ignored"));
    let (src, w) = plain_token_warning(&env_of(&[]));
    assert_eq!(src, TokenSource::Unset);
    assert!(w.is_none());
}
