//! One event, sealed to the log's public key.
//!
//! Sealed on its own the moment it happens, with HPKE (RFC 9180): the device
//! that writes it holds only the public key, so on an organisation's silo it
//! cannot read back what it wrote, and nothing it queues is readable on its
//! disk. The suite is written into every record, so a later version can move
//! to another and still read these.
//!
//! Two suites. The classic one, which every release since 1.9 reads, uses
//! X25519 alone: the public key sits in storage, so a large quantum computer
//! could open records sealed with it. From core 1.13 a personal log moves to
//! X-Wing, the hybrid of ML-KEM-768 and X25519, which stays closed unless
//! both fall. Which suite a key is for follows from its public key's length,
//! so the pin a device keeps needs no new field.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AuditError, Event};

type Kdf = HkdfSha256;
type Aead = AesGcm256;

/// The classic suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM,
/// by their RFC 9180 identifiers. Still written to an organisation's log,
/// whose key every device keeps for good, and read everywhere.
pub const SUITE: [u16; 3] = [0x0020, 0x0001, 0x0002];

/// The hybrid suite, from core 1.13: X-Wing (ML-KEM-768 with X25519),
/// HKDF-SHA256, AES-256-GCM. Releases before 1.13 refuse a key or a record
/// of this suite by name.
pub const SUITE_HYBRID: [u16; 3] = [0x647a, 0x0001, 0x0002];

/// Public key lengths, which name the suite a key is for.
const CLASSIC_PUBLIC_LEN: usize = 32;
const HYBRID_PUBLIC_LEN: usize = 1216;

/// The suite a public key is for, by its length.
pub fn suite_of_public(public_key: &[u8]) -> Option<[u16; 3]> {
    match public_key.len() {
        CLASSIC_PUBLIC_LEN => Some(SUITE),
        HYBRID_PUBLIC_LEN => Some(SUITE_HYBRID),
        _ => None,
    }
}

const RECORD_MAGIC: &[u8; 4] = b"SSAR";
const RECORD_VERSION: u8 = 1;
const INFO: &[u8] = b"silentsilo audit v1";

/// The largest event a record holds. Events are ids and short labels.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;

/// Which key a record was sealed to: the first eight bytes of the BLAKE3 of
/// its public key.
pub type KeyId = [u8; 8];

pub fn key_id(public_key: &[u8]) -> KeyId {
    let hash = blake3::hash(public_key);
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash.as_bytes()[..8]);
    id
}

/// A key pair for a log. The private half never leaves the holder of the
/// log, wrapped (`keyring`); devices get the public half only.
pub struct KeyPair {
    pub public: Vec<u8>,
    pub private: Zeroizing<Vec<u8>>,
    pub suite: [u16; 3],
}

impl KeyPair {
    /// A key of the hybrid suite: what a personal log uses from 1.13.
    pub fn generate() -> Self {
        Self::generate_with::<XWing>(SUITE_HYBRID)
    }

    /// A key of the classic suite, for an organisation's log: its devices
    /// pin the key for good, and one on a release before 1.13 could not
    /// read a hybrid key and would write nothing.
    pub fn generate_classic() -> Self {
        Self::generate_with::<X25519HkdfSha256>(SUITE)
    }

    fn generate_with<K: KemTrait>(suite: [u16; 3]) -> Self {
        let (private, public) = K::gen_keypair();
        Self {
            public: public.to_bytes().to_vec(),
            private: Zeroizing::new(private.to_bytes().to_vec()),
            suite,
        }
    }

    pub fn id(&self) -> KeyId {
        key_id(&self.public)
    }
}

/// The public half of `private` as a key of `suite`, or `None` when it is
/// not one. Both suites' private keys are thirty-two bytes, so the suite is
/// asked for, never guessed.
pub(crate) fn public_of(suite: [u16; 3], private: &[u8]) -> Option<Vec<u8>> {
    fn with<K: KemTrait>(private: &[u8]) -> Option<Vec<u8>> {
        let private = K::PrivateKey::from_bytes(private).ok()?;
        Some(K::sk_to_pk(&private).to_bytes().to_vec())
    }
    match suite {
        SUITE => with::<X25519HkdfSha256>(private),
        SUITE_HYBRID => with::<XWing>(private),
        _ => None,
    }
}

/// What the record is bound to besides its plaintext: the device that wrote
/// it and the key it was sealed to. A record moved under another device's
/// name does not open.
fn aad(device: Uuid, key: &KeyId) -> Vec<u8> {
    let mut out = b"silentsilo-audit-record-v1".to_vec();
    out.extend_from_slice(device.as_bytes());
    out.extend_from_slice(key);
    out
}

/// Seals `event` to `public_key` as written by `device`.
pub fn seal_event(public_key: &[u8], device: Uuid, event: &Event) -> Result<Vec<u8>, AuditError> {
    let plain = Zeroizing::new(serde_json::to_vec(event)?);
    if plain.len() > MAX_EVENT_BYTES {
        return Err(AuditError::TooLarge("event"));
    }
    let suite = suite_of_public(public_key).ok_or(AuditError::BadKey)?;
    let id = key_id(public_key);
    let aad = aad(device, &id);
    let (enc, ciphertext) = match suite {
        SUITE => seal_with::<X25519HkdfSha256>(public_key, &plain, &aad)?,
        _ => seal_with::<XWing>(public_key, &plain, &aad)?,
    };

    let mut out = Vec::with_capacity(4 + 1 + 6 + 8 + 2 + enc.len() + 4 + ciphertext.len());
    out.extend_from_slice(RECORD_MAGIC);
    out.push(RECORD_VERSION);
    for id in suite {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.extend_from_slice(&id);
    out.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn seal_with<K: KemTrait>(
    public_key: &[u8],
    plain: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AuditError> {
    let recipient = K::PublicKey::from_bytes(public_key).map_err(|_| AuditError::BadKey)?;
    let (enc, ciphertext) =
        hpke::single_shot_seal::<Aead, Kdf, K>(&OpModeS::Base, &recipient, INFO, plain, aad)
            .map_err(|_| AuditError::Crypto)?;
    Ok((enc.to_bytes().to_vec(), ciphertext))
}

fn open_with<K: KemTrait>(
    private_key: &[u8],
    enc: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuditError> {
    let private = K::PrivateKey::from_bytes(private_key).map_err(|_| AuditError::BadKey)?;
    let enc = K::EncappedKey::from_bytes(enc).map_err(|_| AuditError::Crypto)?;
    hpke::single_shot_open::<Aead, Kdf, K>(&OpModeR::Base, &private, &enc, INFO, ciphertext, aad)
        .map(Zeroizing::new)
        .map_err(|_| AuditError::Crypto)
}

/// The key a record names, read without opening it.
pub fn record_key(record: &[u8]) -> Result<KeyId, AuditError> {
    Ok(parse(record)?.key)
}

struct Parsed<'a> {
    suite: [u16; 3],
    key: KeyId,
    enc: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse(record: &[u8]) -> Result<Parsed<'_>, AuditError> {
    let mut r = crate::Reader::new(record);
    if r.take(4)? != RECORD_MAGIC {
        return Err(AuditError::Malformed("not an audit record"));
    }
    if r.u8()? != RECORD_VERSION {
        return Err(AuditError::Newer("record"));
    }
    let suite = [r.u16()?, r.u16()?, r.u16()?];
    let mut key = [0u8; 8];
    key.copy_from_slice(r.take(8)?);
    let enc_len = r.u16()? as usize;
    let enc = r.take(enc_len)?;
    let ct_len = r.u32()? as usize;
    if ct_len > MAX_EVENT_BYTES + 64 {
        return Err(AuditError::TooLarge("record"));
    }
    let ciphertext = r.take(ct_len)?;
    r.end()?;
    Ok(Parsed {
        suite,
        key,
        enc,
        ciphertext,
    })
}

/// Opens a record written by `device` with the log's private key.
pub fn open_event(private_key: &[u8], device: Uuid, record: &[u8]) -> Result<Event, AuditError> {
    let parsed = parse(record)?;
    let aad = aad(device, &parsed.key);
    let plain = match parsed.suite {
        SUITE => open_with::<X25519HkdfSha256>(private_key, parsed.enc, parsed.ciphertext, &aad)?,
        SUITE_HYBRID => open_with::<XWing>(private_key, parsed.enc, parsed.ciphertext, &aad)?,
        _ => return Err(AuditError::Newer("cipher suite")),
    };
    Ok(serde_json::from_slice(&plain)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codes;

    #[test]
    fn a_sealed_event_opens_with_the_private_key_only() {
        let keys = KeyPair::generate();
        let device = Uuid::new_v4();
        let event = Event::new(codes::SECRET_COPIED, 42).on("e1", "Bank");
        let record = seal_event(&keys.public, device, &event).unwrap();

        assert_eq!(record_key(&record).unwrap(), keys.id());
        assert_eq!(open_event(&keys.private, device, &record).unwrap(), event);

        let other = KeyPair::generate();
        assert!(open_event(&other.private, device, &record).is_err());
    }

    #[test]
    fn a_record_moved_under_another_device_does_not_open() {
        let keys = KeyPair::generate();
        let record = seal_event(&keys.public, Uuid::new_v4(), &Event::new(1, 1)).unwrap();
        assert!(matches!(
            open_event(&keys.private, Uuid::new_v4(), &record),
            Err(AuditError::Crypto)
        ));
    }

    #[test]
    fn a_changed_byte_does_not_open() {
        let keys = KeyPair::generate();
        let device = Uuid::new_v4();
        let mut record = seal_event(&keys.public, device, &Event::new(1, 1)).unwrap();
        let last = record.len() - 1;
        record[last] ^= 1;
        assert!(open_event(&keys.private, device, &record).is_err());
    }

    #[test]
    fn both_suites_seal_and_open_and_name_themselves() {
        for keys in [KeyPair::generate(), KeyPair::generate_classic()] {
            let device = Uuid::new_v4();
            let event = Event::new(codes::SECRET_COPIED, 42).on("e1", "Bank");
            let record = seal_event(&keys.public, device, &event).unwrap();
            let parsed = parse(&record).unwrap();
            assert_eq!(parsed.suite, keys.suite);
            assert_eq!(suite_of_public(&keys.public), Some(keys.suite));
            assert_eq!(
                public_of(keys.suite, &keys.private),
                Some(keys.public.clone())
            );
            assert_eq!(open_event(&keys.private, device, &record).unwrap(), event);
        }
        assert_eq!(KeyPair::generate().suite, SUITE_HYBRID);
        assert_eq!(KeyPair::generate().public.len(), HYBRID_PUBLIC_LEN);
        assert_eq!(KeyPair::generate_classic().public.len(), CLASSIC_PUBLIC_LEN);
    }

    /// A private key of one suite, tried on a record of the other, opens
    /// nothing, and the public half is never derived under the wrong suite.
    #[test]
    fn a_key_of_one_suite_does_not_open_the_other() {
        let hybrid = KeyPair::generate();
        let classic = KeyPair::generate_classic();
        let device = Uuid::new_v4();
        let to_hybrid = seal_event(&hybrid.public, device, &Event::new(1, 1)).unwrap();
        let to_classic = seal_event(&classic.public, device, &Event::new(1, 1)).unwrap();
        assert!(open_event(&classic.private, device, &to_hybrid).is_err());
        assert!(open_event(&hybrid.private, device, &to_classic).is_err());
        assert_ne!(
            public_of(SUITE, &hybrid.private),
            Some(hybrid.public.clone())
        );
        assert!(seal_event(&[0u8; 33], device, &Event::new(1, 1)).is_err());
    }

    #[test]
    fn the_suites_are_the_identifiers_written_into_records() {
        assert_eq!(SUITE, [0x0020, 0x0001, 0x0002]);
        assert_eq!(SUITE_HYBRID, [0x647a, 0x0001, 0x0002]);
        assert_eq!(<XWing as KemTrait>::KEM_ID, 0x647a);
        assert_eq!(<X25519HkdfSha256 as KemTrait>::KEM_ID, 0x0020);
    }

    #[test]
    fn a_later_suite_is_named_not_misread() {
        for keys in [KeyPair::generate(), KeyPair::generate_classic()] {
            let device = Uuid::new_v4();
            let mut record = seal_event(&keys.public, device, &Event::new(1, 1)).unwrap();
            // The KEM id, just after the magic and the version: one no
            // suite here uses.
            record[5] = 0xff;
            record[6] = 0xfe;
            assert!(matches!(
                open_event(&keys.private, device, &record),
                Err(AuditError::Newer(_))
            ));
        }
    }
}

/// A hybrid record as core 1.13 first sealed it, with a fixed key. Whatever
/// the code becomes, and whichever `hpke` it is built with, a later build has
/// to open exactly this. Generated once; never regenerate it.
#[cfg(test)]
mod hybrid_vectors {
    use super::*;

    /// The X-Wing private key: a 32-byte seed.
    const PRIVATE_KEY: [u8; 32] = [0x42; 32];
    const PUBLIC_KEY: [&str; 26] = [
        "60bace5f448d7598320e15a4875a82ac788c61886595d20438a1818d52149de5842e396aa3664d803268b3d0b04aaa1f",
        "c6974882fc9a3a64afcf60413ceb6692a03f85fb58e7941813e8c08490405f22ba4f176415a0b69ca56cc846b5d380b0",
        "f8189060230f28c041f18c0ff77286773391a46cbceeaab194a44f901a620784cf7bb157774b148ea462a42c9036fc2f",
        "d1aa072e4b54b8281695071a22cbaa9b641a8d2cbdf9fb0f01dbc9530382f5509b88b14200dbba80f18433f170e48971",
        "790aaa2aa591dae23f235c500229b855ba65a49230db0a86ad706220d99939db406453c0fc8160fd618b5822a57fbcbe",
        "ced9953a9934930439c8fb98bec1460ba934c66938ca107fd5140c4eac180c7ac62e15848f9072a91197c5276ffa8c58",
        "64ca76e807bec0c8bddecb372780bc13776087a909eb62a398810cea11b2e0fb0af7e7487cf1299930385fb69f08138b",
        "d02103a429053aa6091c25573e059a432840d673a2e70055a838a7efa340a6335c8c76b33cf9c217381c6eb86842c46b",
        "c6c3ac10985fdc87926bbc93c978c2b27091770c5551519d5523ba1d7a0e238689ade4aa27b0008909b835e081717b96",
        "ca36079a2773712c5eb198165905174e0aaf8233cd188c649afba18bf00b4f299a9d8c4d0179312c5612d7016d6d2835",
        "b527289e5542906b15275c07e3c22b35504050f4837dda64529b0368b66547e518e23a45a94b7ba1d308465a8f24c186",
        "f5881910ca6644c9bd440c40933781fee13addbc3a58c77a9b487ece783b616c07e507047aca305ed29ef66b9c637c2e",
        "42da3f0cc49b8c6b4440f73a24f7aef0d72850ebbaf6c23195145836f6adfbba197844cfa8109c8ba50eeaeab3913145",
        "33b64f3f7cc70090b986940af33b24af241ce8126591c7cd03b063b3d47a1fb7b5bcc900c755297613ab6ef1636550b2",
        "21319eb1e62f78995c47d82c59f0952015859d45833a6583e59a002f8722cbd154298499853613e71c243cc0ce7ae288",
        "92e06f21d2313c0491e2541c51c4aabc3bc86a65c4291154b3032080901890a63fc9f08a455781579a954937cb50a088",
        "3837566782919b070d417767d8334ed6d118a1b891f4fc0b078482a26a71a0ca98e30097b2261ae0d191e06976253b03",
        "cc6c39e277824aca67fdba6974279aeee5597dc97ac5d485dd17629d447d39ea70e2890a78a9a4f4a20bfb71195822c4",
        "9fa77b199235b2ebcc794759e553a8c86193d57a5a3ea6aa6168631001a574348411d624e0f42c80d3ca8ec886b8e537",
        "92e39473d1424a9176d3721856b68b05e151e045a224967373436d119a0ad8895d0a4582f1301778853222667910582c",
        "d6252c3a4898494904e6118e3bfc7e7a3837a7629f0466c08a88c93b93c15e56960b0192c30a47a26073b165bee6db66",
        "a01a7ae329a7ef93b77eb617ba3082bac2665bf701b4035821684dbf09344f46cd4d0563a64c29a6f5c037884403bb58",
        "7610124fa998af7b30fc827d0a3251b8f02016f3b5c4288c1ea85128008158d0a484e7c9375bcd95b59b31fa2f494a1d",
        "95833085371d67d19b1bf77219b07d7e30400e587e61c109032306a0fb3b4bf4a39f6267e9857a0935505ebb897803b3",
        "cef5f84faec6bcfbe1af3aa8ddd57b056fb466d0e6327b56b33c315a1ab51401393af45f850ebe5b319e3001e3b65ada",
        "92bebe28ebfc5980cce5a3c5a77e6946",
    ];
    const RECORD: [&str; 26] = [
        "5353415201647a000100024c41787b4adeff820460419ee4d00aa82b354c25a1589730a51e6f771ac038f2949014424c",
        "ce45aeb7b4fba3dadb23f1424de57f79f3dae10acbd998d116cb1e7e1385b17bc60305647820fdd8a33051c3733af0aa",
        "04ae77bc3aba368144ad3d4ff271e27f84ad5c5200901d9398f390dd58eaa5428ef56b2b2fbaeaeba84bd372e550aeda",
        "e6cadc976f8d0ea0fa5f4cdb862d69a4443b611efdbee266784e5c113d68e8d792d80f7c274d59cf21c31784ccf5824a",
        "51f4bf65f33ed7cbe263d3939ecd4a08ed02c3739f6d1d3a054333541c2790927e2e02eb84603f523039819d0b6dfcf4",
        "44d45c3b030dd0dfe7bce55509490edf62d44a1d3a5cfbb4e613aad347088e43c56344d5e5ac1e656baa4a594c1f6bda",
        "6455806b415c707aaa63e7dc549391bdb8461c036158e49ef32a062df9d02675a7e29687117027971c24c9762f5914fd",
        "b45dc4b90027abf9349e1daf4825d49f2e58dcc0aa1b5e8727d19e66365f774758f65d7472a405f5619851552085488d",
        "38e9c133e2a92a526ceb18838904e397c242a2504ed9ffd3e41b7cfbc7539ce1d017210e702cbb887a46b25b8c07e8ca",
        "c98c91e0d792471ed94252d909f90d5a43c86f3cc7625e64af4fa4a4ef9996e226905d6d4e6f34602a90de5a7a954455",
        "58e3e6d8069a401a0bc519a5b66202c2b8baad1655c80caac4204f61699ad476079595c7082fb36bf066c9f458143c96",
        "d3814bf2487ff86c1a680e5397762bd6e6e8a41894afc3b68bd96c970ed237ef609fce347dadf1ec4795dc0ea3daa9fa",
        "17af72e848625e53b7d05096bd4fbfdd5850c8fecf5aa86c2d6b9d2e870eed086e8a53f71449e27fbce5f05f310adc7e",
        "5e04ee532874050c0068bc4022e060e47792ddea068fe0e9d044cb324fb053fa1e36c1ceda3fb4ff1348b9ee06b459a0",
        "250285b80b42062d8a46478a99c1c455fa175760b3b518a3d7d1be3dddaeb8f18d441175b2d6d5f5bfdbc43857e9df87",
        "b0cd0615b8df267cb9e5b749a3e61bf5a7cb170ca2414d124fb40a5823d1120708ec7613e73f4f6183438d74e3aec0c2",
        "60bfd533ecf1086827aaef09850fdd630583cbcd0b6c900942e05cbc24f5a6bbd997d82efccdde0540542a5c1b3569d8",
        "407ec1fe677d59fadd1a3446b03c813f782ab122d6e3362bb1e14b35134f487dbc0adc1a512c91ef2ec11273e232f026",
        "c6f29db576defb9367f0a67ab646045e0a06c290d74143438b4fbcf622243f1e6d7ad67ada1df3a4f6ac9e5167fd7d3d",
        "889bda74562058ef6f83b28e4cd4927c78ba4e1c6d047425064e43fd2087f3873f61e1b08339deb0d7cd232c4f9b2de4",
        "a980a642045626ae5ef82556bab14769c0a0ca1b9202a3419e49df72b5f4188245d70a204ccfd2bb7db072140d2b8998",
        "8fd96d112993956d23d746ebb0176fd1cbd2226ef1a69e18b8ddd87f470646f92f63949b92d12f095636116359ccccc1",
        "d9b790f3af31a335b53e40de036737244fb464ebe9124d12688594ab14ac358559b71a930c31c069dd0d99ed8b705319",
        "e0e5788869aa6072c969c82ee28a8ca08a0ee2ef20f50cfb43400f66dbe317ba5a1d2a371f00000066301576fd17b9fb",
        "69a5a8c6a70c28357ccc80acafd41b70d8ab5ac18095d35785cccfbcc26ae8e89dad03c1dc08b29ecee689b888410904",
        "a51e8a48e746d5bea447b5070d19a50ca9f3ff2f34f0401a269cbc139fd9892a21e8b9b119ddef0df54792467ace89",
    ];

    #[test]
    fn a_1_13_hybrid_record_opens_as_it_was_sealed() {
        let public = hex::decode(PUBLIC_KEY.concat()).unwrap();
        assert_eq!(public_of(SUITE_HYBRID, &PRIVATE_KEY), Some(public.clone()));
        assert_eq!(suite_of_public(&public), Some(SUITE_HYBRID));

        let record = hex::decode(RECORD.concat()).unwrap();
        assert_eq!(&record[5..11], &[0x64, 0x7a, 0x00, 0x01, 0x00, 0x02]);
        assert_eq!(record_key(&record).unwrap(), key_id(&public));
        let device = Uuid::parse_str("0190a0a0-0000-7000-8000-00000000a0d2").unwrap();
        let event = open_event(&PRIVATE_KEY, device, &record).unwrap();
        assert_eq!(event.i, 9);
        assert_eq!(event.t, 1_790_000_000_000);
        assert_eq!(event.c, crate::codes::SECRET_COPIED);
        assert_eq!(event.o.as_deref(), Some("e2"));
        assert_eq!(event.l.as_deref(), Some("Ștampile SRL"));
        assert_eq!(event.x["field"], "password");
    }
}
