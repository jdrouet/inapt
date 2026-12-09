use sequoia_openpgp::{
    cert::{Cert, CertBuilder},
    serialize::Serialize,
    types::KeyFlags,
};

const DEFAULT_USER_ID: &str = "inapt <inapt@localhost>";
const USAGE: &str = "usage: inapt-genkey [--user-id \"Name <email>\"]";

fn user_id_from_args(mut args: impl Iterator<Item = String>) -> anyhow::Result<String> {
    let Some(flag) = args.next() else {
        return Ok(DEFAULT_USER_ID.into());
    };
    match (flag.as_str(), args.next(), args.next()) {
        ("--user-id", Some(value), None) if !value.is_empty() => Ok(value),
        _ => anyhow::bail!("{USAGE} (bad argument: {flag})"),
    }
}

fn build_cert(user_id: &str) -> anyhow::Result<Cert> {
    let (cert, _) = CertBuilder::new()
        .set_validity_period(None)
        .add_userid(user_id)
        .add_subkey(
            KeyFlags::empty().set_transport_encryption().set_group_key(),
            None,
            None,
        )
        .add_signing_subkey()
        .add_certification_subkey()
        .add_storage_encryption_subkey()
        .generate()?;
    Ok(cert)
}

fn main() -> anyhow::Result<()> {
    let cert = build_cert(&user_id_from_args(std::env::args().skip(1))?)?;

    let mut output = std::io::stdout();
    cert.armored().serialize(&mut output)?;

    cert.as_tsk().armored().serialize(&mut output)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args<'a>(list: &'a [&str]) -> impl Iterator<Item = String> + 'a {
        list.iter().map(|s| s.to_string())
    }

    #[test]
    fn build_cert_uses_given_user_id() {
        let cert = build_cert("inapt test <test@localhost>").unwrap();
        let ids: Vec<Vec<u8>> = cert
            .userids()
            .map(|u| u.userid().value().to_vec())
            .collect();
        assert_eq!(ids, vec![b"inapt test <test@localhost>".to_vec()]);
    }

    #[test]
    fn user_id_from_args_reads_flag_and_rejects_bad_input() {
        assert_eq!(
            user_id_from_args(args(&[])).unwrap(),
            "inapt <inapt@localhost>"
        );
        assert_eq!(
            user_id_from_args(args(&["--user-id", "a <a@localhost>"])).unwrap(),
            "a <a@localhost>"
        );
        for bad in [
            &["--user-id"][..],
            &["--bogus"],
            &["--user-id", ""],
            &["--user-id", "x", "extra"],
            &["--user-id=x"],
        ] {
            assert!(user_id_from_args(args(bad)).is_err(), "{bad:?}");
        }
    }
}
