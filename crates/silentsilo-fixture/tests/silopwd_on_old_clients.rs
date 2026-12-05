//! What the releases that read password exports (core 1.10.1 and later)
//! make of one written from core 1.13: sealed with the unlock password's
//! parameters (256 MiB) instead of the recovery code's, and with the
//! password in NFC. Answered by their own code, 1.10.4 and 1.11.8.

/// Typed with the breve as one character, as Windows, Linux and phones do.
const PASSWORD: &str = "Parol\u{0103} de export, lung\u{0103}";

fn entries() -> Vec<String> {
    vec![
        r#"{"id":"e1","service":"GitHub","username":"you@example.com","password":"correct horse","created_at":0,"updated_at":0}"#.to_string(),
        r#"{"id":"e2","type":"card","service":"Visa","card_number":"4111111111111111","created_at":0,"updated_at":0}"#.to_string(),
    ]
}

fn written_now() -> Vec<u8> {
    silentsilo_vault::passwords_export::write(PASSWORD, &entries(), None, &[]).unwrap()
}

fn as_json(entries: impl IntoIterator<Item = String>) -> Vec<serde_json::Value> {
    entries
        .into_iter()
        .map(|e| serde_json::from_str(&e).unwrap())
        .collect()
}

#[test]
fn core_1_10_4_opens_an_export_written_today() {
    silentsilo_fixture::sqlite_ready();
    let file = written_now();
    let opened = silentsilo_vault_v1_10_4::passwords_export::read(PASSWORD, &file)
        .unwrap_or_else(|e| panic!("1.10.4 refused the export: {e}"));
    assert_eq!(
        as_json(opened.entries.iter().map(|e| e.to_string())),
        as_json(entries())
    );
}

#[test]
fn core_1_11_8_opens_an_export_written_today() {
    silentsilo_fixture::sqlite_ready();
    let file = written_now();
    let opened = silentsilo_vault_v1_11_8::passwords_export::read(PASSWORD, &file)
        .unwrap_or_else(|e| panic!("1.11.8 refused the export: {e}"));
    assert_eq!(
        as_json(opened.entries.iter().map(|e| e.to_string())),
        as_json(entries())
    );
}

#[test]
fn this_build_opens_what_1_11_8_wrote() {
    silentsilo_fixture::sqlite_ready();
    let file =
        silentsilo_vault_v1_11_8::passwords_export::write(PASSWORD, &entries(), None, &[]).unwrap();
    let opened = silentsilo_vault::passwords_export::read(PASSWORD, &file).unwrap();
    assert_eq!(
        as_json(opened.entries.iter().map(|e| e.to_string())),
        as_json(entries())
    );
}
