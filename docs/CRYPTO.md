# SilentSilo Cryptography Specification (v1)

Public reference for auditors and contributors. Describes what the core
engine does on every client (desktop and phones). Everything below happens
on the user's device: there is no server component and no account. The
engine's only network calls are the optional backup and sync against
storage the user configures (OneDrive, Dropbox, Google Drive, iCloud Drive,
an S3-compatible bucket, WebDAV, SFTP or a folder), which carry the same
ciphertext described here, plus the sign-in and token calls of the three
account providers. What an app adds on top (the update check, the breach
check, site icons) is in its own SECURITY.md. The
storage provider sees opaque blobs, encrypted operation records, per-key
envelopes whose wrapped DEK is ciphertext but whose surrounding fields are
not, and one small manifest naming a random vault id. "What the storage
provider learns" below is the full list, and it is longer than the sentence
above suggests.

## Threat model (summary)

| Asset | Location | At rest |
|-------|----------|---------|
| File names, folder tree | `vault.db.enc` in the silo, plus the working copy `vault.sqlcipher` on the machine, kept across locks | AES-256-GCM; the working copy SQLCipher 4, per page |
| File content | `.sslo` blobs under the vault directory | AES-256-GCM, chunked |
| Master DEK | `master.dek.enc`, `keys/fido.json`, `keys/recovery.json` | Wrapped separately under each key that can produce it |
| Security-key secret | Hardware token (any FIDO2 key with hmac-secret) | Never leaves the device |

An attacker with the vault directory but no enrolled security key has
ciphertext only. A working copy of the index stays on disk across locks,
so the next unlock reuses it instead of exporting a new one. It is ciphered
page by page under a random key that is itself sealed under the DEK, so a
lock, a crash, a kill or a power cut leaves nothing readable without the DEK.
It lives outside the vault directory, under the machine's local application
data, and so does the fallback file holding the device secret when the OS
keyring will not take it. Neither travels with the folder. Files the user
opens are decrypted there too, under random names, and overwritten and
deleted when the viewer lets go of them, at the lock or at the next start
(see [Files opened in another application](#files-opened-in-another-application));
on a Mac and an iPhone that folder is excluded from Time Machine and device
backups (`NSURLIsExcludedFromBackupKey`). On Windows the
keyring entries (the device secret and the storage settings with their
secrets) are written with `CRED_PERSIST_LOCAL_MACHINE`, so a roaming domain
profile does not copy them to other machines; an entry an earlier build
wrote with the roaming `CRED_PERSIST_ENTERPRISE` is rewritten local on its
next save. On an iPhone they are written
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so an iCloud or computer
backup does not carry them to another phone; an entry an earlier build wrote
with the default class is moved to it on its first read.

The fallback files are sealed: DPAPI on Windows, the client's protector on
a phone (a Keystore key on Android, a Keychain key on an iPhone). A
protector that fails refuses the write. Where there is none, Linux or a Mac
without a usable keyring, a secret is written in the clear (0600, outside
the folder) only after the user agrees to it (`allow_unprotected_secrets`);
until then the write fails with `err.secrets_unprotected` and the app asks.

Two limits of that sentence:

**A removable key and its PIN are enough on their own.** Since 1.10.1 a key
without a PIN is not enrolled, and every platform verifies a key that has
one, so an unlock takes a touch and the PIN. A silo enrolled earlier with a
key that had no PIN can still open with one touch. The credential id and the
salt (`silentsilo-dek-v1:{vault_id}`) are both readable from `keys/fido.json`
and from storage, so a program running as the user that also learns the PIN
can talk CTAP2 to the key directly and derive the wrap key on the next touch.
Someone who holds the folder, the key and its PIN, even for a few seconds,
opens the vault.

**Removing a key does not change the key.** Removing a security key or a
recovery code deletes its envelope. The DEK itself is untouched, so anyone who
already derived a wrap key, or who kept a copy of the vault directory or of
the bucket, can still decrypt everything that existed then and everything
written afterwards. On its own, removal is effective against someone who has
to come back for the data, not against someone who already took it.

Rotating the vault key is what closes that, and it is implemented. It gives
every object in storage a new envelope and re-wraps the key under only the
credentials carried through, so a removed key stops opening anything written
before or after. Three things it still cannot do: reach a target that refuses
overwrites, where the old objects keep their old envelopes; take back what
someone has already copied; and reach what is sealed under the content KEK
rather than the DEK.

The content KEK does not rotate. Anyone who once held the DEK can unwrap it,
and after a rotation it still opens the inbox keys (`inbox/keys/`), so items
phones send afterwards, and the sender records and revocation markers, which
it could also write. A client refuses to follow revocation markers that would
leave no key at all, so a forged set cannot lock every device out; it can
still remove some keys, or register a sender. On a device the unlock
password also opens, a set that takes the last key is followed only when
every marker in it carries a proof under the current vault key (from core
1.12, a tag earlier readers skip): a forged set would otherwise swap every
key for a typed password. Moving these under a key that
rotates is a format change and is not done in v1. The same holder still
reads a personal activity log, whose private key is wrapped under the KEK,
and can tag activity segments. The activity log's policy is the exception:
from core 1.10 it carries a tag under a key derived from the DEK, and a
device that has seen a tagged policy follows no other (see "The activity
log" below).

Replacing or disabling the recovery code deletes or replaces its envelope in
storage but does not rotate the DEK either. Disabling also leaves a marker
sealed under the KEK, so a 1.4.0 device that still holds the envelope drops
it instead of publishing it again; an older client does not read the marker. Whoever kept the old
`recovery.env` (bucket versioning keeps it too) and has the old code can
still unwrap the current DEK. Rotate the key after replacing a code that may
have been exposed.

## Key hierarchy

```
Security key (hmac-secret) ─┐
Device secret ─────────┼─► wrap_key [32] ──► sealed envelope wraps master.dek.enc
Recovery code ─────────┘

Master DEK [32]  ──► sealed envelope: vault.db.enc, operation records,
                  │    snapshots
                  ├► wraps the content KEK
                  └► derives the activity log policy's tag key

Content KEK [32] ──► wraps one content key per blob, carried inside the
                  │    operation record that names the blob
                  ├► seals password entries, inbox keys, inbox senders,
                  │    revocation markers, the activity log policy
                  ├► wraps a personal activity log's private key
                  └► derives the activity segment tag key and the
                       activity queue's check key

Content key [32] ──► AES-256-GCM chunked blob encryption (.sslo)
```

Content is not encrypted under the Master DEK directly. Each blob has a key
of its own, wrapped under the content KEK, which is itself stored wrapped
under the DEK (`content.kek.enc`). That indirection is what makes rotating
the vault key affordable: the ciphertext never changes, the KEK is re-wrapped
and the records re-sealed, and the old key stops reaching any content key.
See [FORMATS.md](../FORMATS.md), section "Per-blob content keys".

Three keys can produce the Master DEK, each wrapping the same value
independently: the key derived from an enrolled authenticator, the one derived
from this machine's device secret, and the one derived from the written-down
recovery code. Any of them opens the vault on its own, and none can be derived
from another. The device secret only until the first key is enrolled: it is
deleted then (below).

### Device provisioning secret

Until security-key enrollment completes, the **device secret** (32 bytes of OS randomness, generated locally at vault creation) derives a local wrap key via **Argon2id**:

| Parameter | Value |
|-----------|-------|
| Algorithm | Argon2id v0x13 |
| Memory (m) | 19 456 KiB |
| Iterations (t) | 2 |
| Parallelism (p) | 1 |
| Output | 32 bytes |

Salt: 16-byte random per vault (`vault.salt` file). This derived key wraps the Master DEK (it no longer keys `vault.db` directly; see below).

After security-key enrollment, `master.dek.enc` is re-wrapped to the FIDO-derived key, and the device secret is deleted from this machine (`retire_device_secret`): the credentials record stays, with an empty secret, so the silo still reads as set up here. Deleting it matters because the old `master.dek.enc` can outlive the re-wrap: a synced folder keeps earlier versions of a file, and so does a backup. That copy and the secret together would open the silo with no key. Without the secret it opens nothing. A silo whose first key an earlier release enrolled has its secret deleted on the first unlock with a key.

## Security-key unlock (FIDO2, CTAP2 hmac-secret)

Vendor does not matter. Any FIDO2 authenticator that implements the
`hmac-secret` extension can be enrolled: YubiKey 5, the Yubico Security Key
series, Nitrokey 3, SoloKeys, Token2 and Feitian keys among others, plus
Windows Hello as a platform authenticator (which needs the PRF support
added to Windows 11 25H2 in February 2026). On Windows the app goes through
`webauthn.dll`, the same service the browsers use, so transports and PIN
prompts are the OS's business. U2F-only keys do not work: they have no
`hmac-secret`. Phones reached over the QR-code flow work when their
passkey provider offers the extension over hybrid transport: Android with
Google Password Manager and iPhone with iCloud Keychain both do (tested on
Windows 11 on 15 October 2026); a phone that does not is refused at
enrollment with a message saying why. Windows runs that flow itself from
WebAuthn API 6 (Windows 11 22H2 with KB5030310), and `Authenticator::Phone`
asks it for the QR code first; Windows 10 has no such flow, and no other
backend reaches a phone. A phone is stored and unlocked as a security key
(`platform: false`). The gate is the
capability, checked in the attestation, never the device type. Note the
trust model: a phone passkey syncs with the account behind it rather than
staying pinned to the hardware, and every unlock runs the Bluetooth
ceremony with the phone present.

| Field | Value |
|-------|-------|
| RP ID | `silentsilo.com` |
| Extension (make credential) | `hmac-secret: true` |
| Extension (get assertion) | `hmac-secret` with salt string |
| Salt string | `silentsilo-dek-v1:{vault_uuid}` |

Flow:

1. **Enrollment**: `makeCredential` with hmac-secret extension; store `credential_id` + COSE public key locally (`keys/fido.json`).
2. **Unlock**: `getAssertion` with hmac-secret salt; the key returns 32-byte HMAC output.
3. **wrap_key**: `BLAKE3(hmac_output)` → 32-byte AES-256 key.

For Windows Hello, enrollment is a single ceremony: the salt goes in with
`makeCredential` (`pPRFGlobalEval`, raw-salt flag) and the HMAC output comes
back attached to the attestation (`pHmacSecret`, structure version 7), so the
wrap key exists before any assertion runs. Safe there because Hello verifies
the user on every ceremony, so both of CTAP's per-credential secrets collapse
into one. A removable key still derives through step 2 at enrollment too: its
unlock asks for verification `discouraged`, and a key that verified at
creation would otherwise hand back the other secret, wrapping the DEK under
a value no unlock ever reproduces.

Slots are assigned in enrollment order (`0` for the first key), but carry no
privilege difference: every enrolled key wraps the same DEK and can unlock the
vault on its own. Enrolling a second key is redundancy against losing the first.

## Touch ID unlock (Secure Enclave, ECDH)

The macOS build's platform authenticator is not a FIDO2 credential. What a
Mac has is a P-256 key in the Secure Enclave whose private half never
leaves the chip and whose use is gated on Touch ID
(`kSecAccessControlBiometryCurrentSet`: adding or removing a fingerprint
invalidates it). There is no `hmac-secret` to ask for, so the wrap key comes
from a key agreement instead.

| Field | Value |
|-------|-------|
| Kind / derivation | `secure-enclave` / `ecdh-p256-hkdf-sha256-v2` from core 1.13, `-v1` before |
| Enclave key | P-256, `kSecAttrTokenIDSecureEnclave`, data-protection keychain |
| Agreement | ECDH, raw x coordinate (`kSecKeyAlgorithmECDHKeyExchangeStandard`) |
| Device secret (v2) | 32 random bytes drawn at enrolment, kept in the keychain item beside the enclave key ("this device only"), never written anywhere else |
| KDF | HKDF-SHA256, salt `silentsilo-dek-v1:{vault_uuid}`; v2: input the shared secret then the device secret, info `silentsilo secure-enclave wrap key v2`; v1: the shared secret alone, info `silentsilo secure-enclave wrap key v1` |
| Credential id | 16-byte keychain tag, then the 65-byte uncompressed ephemeral public key |
| `public_key` | The enclave key's uncompressed point |

Flow:

1. **Enrollment**: generate the enclave key; generate an ephemeral P-256 pair in software; ECDH between the ephemeral private key and the enclave public key; draw the device secret; HKDF the shared secret and the secret into `wrap_key`; store the point binding and the secret in one keychain item; keep the ephemeral public key in the credential id and discard its private half. One ceremony, no prompt: the enclave signs nothing here.
2. **Unlock**: split the credential id, find the enclave key by its tag, read the keychain item beside it and check the point against its binding; hand the ephemeral public key to the enclave; ECDH with the enclave private key runs behind the Touch ID sheet; the same HKDF reproduces `wrap_key`, with the secret when the item holds one (64 bytes: v2) and without it when it holds only the binding (32 bytes: a v1 key).

The ephemeral public key is stored in the clear, and against a classical
computer that is fine: recovering the shared secret from it and the
enclave's public half is the computational Diffie-Hellman problem, and the
enclave key is the only thing that can compute it. Shor's algorithm solves
that problem, so a large quantum computer and a copy of storage would give
a v1 wrap key, and with it the DEK and the KEK. That is what the v2 device
secret is for: it is in no copy of storage, so the agreement alone gives
nothing. A v1 key keeps working; the app asks the person on the device that
holds one to add a new key and remove the old one, and a rotation of the
silo key afterwards closes what is written from then on. A copy of storage taken while a v1 envelope was in it stays as
exposed as it was: the KEK never rotates (see the threat model above).

The enclave's own public key goes into `public_key`.
It is public by definition and a new one is made for every enrolment, so it
links nothing across silos. The salt is the vault id, so two silos on
one machine never share a wrap key. The agreement and the KDF are plain Rust
and tested on every platform; only the calls into the enclave are macOS
code. A client on another platform carries the envelope and skips it,
exactly as it would any kind it does not know.

The stored point is not signed, and the enclave agrees with any valid point
on the curve. Before core 1.10 that was a forgery, not only a denial of
service: storage holds the enclave's public key, so it could put in a point
of its own, compute the agreement from that public key, and wrap a DEK of its
choosing under the result. A Mac or an iPhone joining from that storage, or
unlocking a silo folder someone could write to, would take that DEK as the
silo's and seal everything new under a key the attacker holds.

So the point is bound on the device. At enrolment the device stores the
SHA-256 of the ephemeral point in its own keychain, beside the enclave key
(service `com.silentsilo.enclave-point`, account the tag in hex, "this device
only"), and before any agreement it checks the point in the credential id
against it. A point it did not enrol is refused without a prompt
(`err.touchid_point_changed`), and unlock falls through to another key or the
recovery code. A key enrolled by an earlier release has no binding: it is
bound to the point it is first used with after the update, which on that
device is normally its own silo's, and checked from then on. Removing the key
removes its binding.

The iOS build uses the same kind and the same scheme, behind Face ID or
Touch ID.

## Android unlock (Keystore, AES-GCM)

| Field | Value |
|-------|-------|
| Kind / derivation | `android-keystore` / `keystore-aes-256-gcm-v1` |
| Device key | AES-256, Keystore, StrongBox when the phone has it and the TEE otherwise; one operation per `BIOMETRIC_STRONG` authentication; invalidated when biometrics are enrolled |
| Wrap key | 32 random bytes chosen at enrolment |
| Stored | AES-256-GCM of the wrap key under the device key, 12-byte nonce, associated data `silentsilo-dek-v1:{vault_uuid}` |
| Credential id | 16-byte tag naming the Keystore key, the nonce, then the 48-byte ciphertext and tag |

Flow: enrolment makes the Keystore key, draws the wrap key, and encrypts it
behind one biometric prompt; unlock decrypts it behind another. The biometric
is bound to that single operation through the prompt's crypto object, which
Android offers for ciphers, signatures and MACs but not for key agreement.
That is why this kind does not reuse the enclave's derivation.

The ciphertext rides in the credential id, in the clear in storage like the
enclave's ephemeral point. It is useless without the Keystore key, which
never leaves the phone. Altering it gives denial of service and nothing
else: GCM refuses it, and unlock falls through to the recovery code.

## Inbox (write without read)

A device that cannot open the silo, a phone backing up photos in the
background, adds to it without holding any key that opens anything. The
layout is in `FORMATS.md`, "The inbox".

| Field | Value |
|-------|-------|
| Inbox key | P-256, one or more per silo, secret sealed under the content KEK |
| Item key | HKDF-SHA256 of ECDH(ephemeral, inbox key), salt `silentsilo-inbox-v1:{vault_uuid}`, info `silentsilo inbox item key v1` |
| Item seal | AES-256-GCM, 96-bit random nonce, the item header as AAD |
| Sender signature | ECDSA P-256 over SHA-256, raw `r` then `s`, low `s`, over the header and the sealed bytes. From core 1.13 a high `s` is refused too: every sender has written low `s` since the inbox came (1.2) |
| Content | An ordinary `.sslo` blob under a fresh content key carried inside the seal |

The sender's signing key is not gated on a biometric, because it has to sign
in the background. On a phone it stays in the Keystore or the Secure Enclave
and cannot be exported.

| Who | Can | Cannot |
|-----|-----|--------|
| The thief of a locked phone | Send items until the phone's key is removed from the silo | Read anything, including what the phone itself sent |
| Malware on an unlocked phone without the biometric | The same; and the photos, which were in the clear on the phone anyway | Open the silo |
| Anyone with write access to storage | Delete items not yet imported; put back a copy of an item already imported, which is skipped, or of one imported and since purged from the trash, which reappears; put back a removed device key's envelope, which lets that device send again | Forge an item without a sender key; register a sender without the content KEK |
| The storage provider | See how many items wait, their sizes, and when they arrived | See their contents, or which device sent them |

A sender is expected to keep each item marked sent until it sees the file in the silo,
and to send it again when it disappears unimported, because the photo is
still on the phone.

## The activity log

Devices write the log; only its reader opens it. The layout and every rule
are in `FORMATS.md`, "The activity log".

| Field | Value |
|-------|-------|
| Record | HPKE (RFC 9180) base mode, HKDF-SHA256, AES-256-GCM; KEM X-Wing (ML-KEM-768 with X25519, `0x647a`) for a personal log from core 1.13, DHKEM(X25519, HKDF-SHA256) for an organisation's and before; info `silentsilo audit v1`; AAD the writing device's id and the key id |
| Log key | A random key pair of that KEM; the private half wrapped under `derive_key("silentsilo audit private key v1", wrap key)`, once per organisation key's wrap key, or under the content KEK on a personal silo |
| Segment tag | Keyed BLAKE3 over the whole segment before the tag, key `derive_key("silentsilo audit segment v2", content KEK)`. From core 1.10 |
| Policy | Sealed payload under the content KEK; `auth` is keyed BLAKE3 over its fields, key `derive_key("silentsilo audit policy auth v1", DEK)`. From core 1.10 |
| Queue check | Keyed BLAKE3 over the pin and the kept policy in the silo folder, key `derive_key("silentsilo audit queue check v1", content KEK)`. From core 1.10 |

A record alone says nothing about who sealed it: the public key is in
storage. The segment tag is what does, and every device of the silo holds
its key, so it proves a segment came from the silo, not from which device.
It is under the KEK because a segment is never rewritten and has to check
after a key rotation. The policy's tag is under the DEK because the DEK
rotates: whoever was removed from the silo keeps the KEK and can seal a
policy, but cannot tag one. The queue's check keeps whoever can write to
the silo folder from pinning a key of their own there.

| Who | Can | Cannot |
|-----|-----|--------|
| Anyone with write access to storage | Delete segments: the newest leave no hole, and the oldest look like a retention; put back an old copy of the policy | Add, change or move a segment without it being named; hide a real segment behind its own on another copy (from core 1.13 the tagged one wins); write a policy that opens |
| A former member, after a rotation, with storage access | Seal a policy, which devices that hold a tagged one ignore; tag segments under any device's name; read a personal log | Tag a policy; read an organisation's log without one of its keys |
| A current member | Tag segments under another device's name; tag a policy, which an organisation's devices do not follow to another key | Read an organisation's log without one of its keys |
| Whoever can write to the silo folder | Add records to this device's queue before they are sealed into a segment | Choose the key this device seals to |

## Enrolled key records (`keys/fido.json`)

One record per enrolled credential, stored locally alongside the vault:

| Field | Content |
|-------|---------|
| `kind` | `fido2`, `secure-enclave` or `android-keystore`. A client that does not know the value carries the record and never offers the key |
| `derivation` | `hmac-secret-v1`, `ecdh-p256-hkdf-sha256-v1` or `keystore-aes-256-gcm-v1`, how `wrap_key` is reached |
| `credential_id` | Hex. A FIDO credential id; for `secure-enclave` the 16-byte tag and the 65-byte ephemeral point; for `android-keystore` the tag, nonce and wrapped key |
| `wrapped_dek` | Sealed envelope (below) holding the Master DEK under that key's wrap key |
| `key_slot` | Enrollment order, `0` for the first key |
| `public_key` | Hex. COSE/DER for `fido2`, the enclave key's uncompressed SEC1 point for `secure-enclave`, empty for `android-keystore` |
| `policy` | Empty, or `org` for a key an organisation administers |
| `rp_id` | The FIDO relying party the credential was made for |
| `label` | The name the user typed, in the clear |
| `platform` | Whether it is a built-in authenticator (Windows Hello, Touch ID, a phone), which goes with the device |
| `revoked` | A removed key, kept as a tombstone so every sync pass retries deleting its envelope from storage until storage confirms it; it opens nothing here |
| `unconfirmed` | Local only, never published: taken in from storage and not yet used to unlock on this device, so it does not count as a way in |
| `followed` | Local only, on a tombstone: removed because a marker without a proof under the current DEK said so. Its marker is never written back with this device's proof (core 1.14) |

Each record independently wraps the same Master DEK, which is what lets any
enrolled key open the vault on its own. Removing a key marks its record
revoked and drops its envelope, so that key can no longer unwrap the DEK
from this device.

`policy` is the one field here that is not about cryptography, and it is worth
being precise about what it does and does not do. It does not restrict what a
key can decrypt: an `org` key wraps the same DEK as every other and opens the
vault identically. What it constrains is administration, enforced by the app
rather than by the mathematics. On a silo whose first key was enrolled as
organisation-administered, retiring such a key, regenerating or disabling the
recovery code, or rotating the vault key (which is both of those in one
operation) requires a fresh assertion against one of those keys, verified by
unwrapping its envelope.

The honest limit follows from that: the guarantee is only as strong as the copy
of the data an organisation controls. Someone who edits `keys/fido.json` by hand
or runs a modified build can clear the field locally, because it is their disk.
What they cannot do is remove the key from a backup target the company owns and
has marked append-only, which is where the escrow actually lives. Treat the
field as a rule the honest client enforces and the company's own storage backs
up, not as a cryptographic lock. See [FORMATS.md](../FORMATS.md) for the exact
rules.

The file itself is written inside the settings envelope described in
[FORMATS.md](../FORMATS.md), so a build meeting a file it cannot read reports a
version rather than reporting no enrolled keys.

## Sealed payload envelope

One shape for every small payload encrypted under a 32-byte key: the wrapped
Master DEK, the `vault.db` snapshot, each operation record leaving the machine,
and each password entry.

```
[ magic "SSEA" (4) ][ version (1) ][ nonce (12) ][ ciphertext ][ tag (16) ]
```

| Field | Value |
|-------|-------|
| Cipher | AES-256-GCM |
| Key | Master DEK, or a 32-byte wrap key |
| Nonce | 12 bytes from the OS CSPRNG, fresh per payload |
| AAD | The 5 header bytes (magic and version) |
| Version | `1` |

The header is authenticated, so a payload cannot be relabelled as an older
version to make a reader interpret it under weaker rules. A version this build
does not know is refused by name rather than guessed at.

The AAD does not bind the payload's role or its name in storage.
Anyone who can write to storage can put a real sealed object under the name
of another, of the same kind (another record, snapshot or marker) or of
another kind (a record where the KEK envelope goes), and it still opens. They
cannot read it or make one. This is closed without a format change, because
data already written stays version 1 for good and a version 2 would read to
older devices as a rotation: every reader binds the name to the content
itself. A record's name must be its own Lamport value, device and op id; a
snapshot's its horizon; a marker's, inbox key's or sender's the id inside;
the KEK envelope must hold a 32-byte key; a log key's entry must hold the
private half of its own public key. Each reader has a test that moves a real
object under a name of its own kind and of another kind and shows it is
rejected or ignored, never applied. The list, with the tests, is in
[ARCHITECTURE.md](ARCHITECTURE.md), "Sealed objects and their names". A new
reader of a sealed object comes with the same test.

During a rotation the new key is staged sealed under the old one, so any
credential of the silo can carry an interrupted rotation on. From core 1.10
that sealed key stays on the machine that started the rotation
(`staged/<id>.dek` in the local work folder) and the silo folder's
`master.dek.enc.next` only names it. In the folder it would reach exactly the
people the rotation is meant to shut out: a removed key or an old recovery
code still opens the old key, and a synced folder keeps every version of
every file. A rotation an earlier release staged keeps its key in the folder
and is still carried on and finished. The cost is that a rotation can only
be finished on the computer that started it (`err.rotation_other_computer`
elsewhere).

Two 32-byte keys share the DEK during a rotation: the KEK envelope
(`content.kek.enc`) and the staged key. Nothing in them says which is which,
so each reader refuses a key equal to the other. Wrapped DEKs need no such
rule: each is under a wrap key of its own.

A fixed nonce was used here in a pre-release version and is no longer accepted.
It offered no protection against a later re-wrap reusing a (key, nonce) pair,
which for AES-GCM leaks the XOR of both plaintexts and the authentication
subkey. Payloads in that form are rejected on read.

### Local DEK wrap

| Field | Value |
|-------|-------|
| Plaintext | 32-byte Master DEK |
| Key | 32-byte `wrap_key` (device secret, FIDO-derived, recovery code, or unlock password) |
| Format | Sealed envelope, above |
| Output file | `{vault_root}/master.dek.enc` |

## Recovery code (`keys/recovery.json`, `recovery.env` in storage)

The written-down alternative to an enrolled authenticator, generated by the
app and never chosen by the user. From core 1.12 a silo can also have an
unlock password the user chose (next section), which is weaker and held to a
floor; the recovery code stays mandatory beside it.

| Field | Value |
|-------|-------|
| Code | 160 bits from the OS CSPRNG, shown as 32 Crockford Base32 characters |
| KDF | Argon2id v0x13, m = 65 536 KiB, t = 3, p = 1, 32-byte output |
| Salt | 16 bytes, random per envelope, stored with it |
| Wrapped DEK | Sealed envelope, above |
| Envelope version | `1` |
| `auth` | BLAKE3 keyed by `derive_key("silentsilo recovery envelope auth v1", content KEK)` over the fields above, hex. Optional, added in core 1.6.0 |
| `auth_dek` | The same tag keyed by the content KEK and the Master DEK together. Optional, added in core 1.10.0 |

The tag is not what protects the code: the wrapped DEK is already AEAD
ciphertext, and a wrong envelope simply fails to open. What it protects is the
decision every device makes about *which* envelope is the silo's. That
decision ran on `created_at`, a number whoever can write to the bucket
chooses, so they could bring back a code that had been turned off, or replace
the envelope each device keeps locally with one that opens nothing, found out
only when someone reached for it. The content KEK never leaves a device and
never rotates, so `auth` is something storage alone cannot produce. A former
member who kept the KEK still can after a rotation, which is why `auth_dek`
also takes the Master DEK, which a rotation does replace.
Untagged envelopes still open, and a device adopts one only while its own is
untagged too. [FORMATS.md](../FORMATS.md), "The recovery envelope", has the
exact rules and what an older client does with the field.

The KDF parameters are **stored in the envelope** rather than assumed by the
code that reads it. Retuning them, which a security audit is a likely reason to
do, must not invalidate codes already written on paper.

Heavier than the device secret's parameters because this envelope is published
to storage. Not because the code needs it: 160 bits is beyond brute force
whatever the provider does with the envelope.

The generated code exists in readable form exactly once, when it is created.
Nothing derived from it is kept except the envelope, so it cannot be shown
again, and replacing it invalidates the previous one.

The envelope's date decides which code wins, and storage can write any date
into an envelope it strips of its tags. From core 1.13 a date more than 30
days ahead is never believed, kept, adopted or used to date a new code, and
an untagged envelope's date is never believed over a device's own (see
`FORMATS.md`, "The recovery envelope"). Before, keyless storage could stick
the code at the end of time, so later regenerations and a "turned off" no
longer reached the other devices.


## Unlock password (`keys/unlock-password.json`, `unlock-password.env` in storage)

From core 1.12, optional, chosen by the user, with the same rights as a key.
Its envelope is published to storage so the password opens the silo on every
device. That is also its weakness: whoever copies the envelope can guess
offline, without limit and unseen. The design takes this seriously rather
than pretending a local attempt limit helps; the defences are the cost of a
guess and the number of guesses a password needs.

| Field | Value |
|-------|-------|
| Password | Chosen by the user, Unicode NFC, nothing trimmed; empty, over 1024 characters, a space at either end or a control character refused |
| Floor | zxcvbn estimate in core: under 10^10 guesses refused, under 10^14 accepted only after the user confirms a warning |
| KDF | Argon2id v0x13, m = 262 144 KiB, t = 3, p = 1, 32-byte output (the ceiling every reader since 1.10 accepts) |
| Salt | 16 bytes, random per envelope, stored with it |
| Wrapped DEK | Sealed envelope, above |
| Tags | `auth` keyed from the content KEK, `auth_dek` from the KEK and the vault key; both required. See FORMATS.md |
| Envelope version | `1` |

One guess at these parameters moves about 2.3 GB through memory, so a
current GPU manages a few hundred per second. At 1000 per second, the floor
of 10^10 costs an attacker months on one GPU (a few thousand dollars rented),
and 10^14 thousands of years. zxcvbn is an estimate: it overrates phrases
made of words its lists do not hold, so three random dictionary words can
pass as strong while having about 39 bits. The apps generate four.

Keyloggers and malware on an unlocked device are outside the model, as for
every way in; a hardware key is the recommendation for anything of high
value.

Whoever learns the password can do what the owner can: add a key, change
the password, turn the recovery code off. Every such change is in the
activity log. On a device with a usable key, those changes still ask for the
key, not the password. Removing the password stops new devices from joining
with it, but a copy of the old envelope (a versioned bucket, a provider's
history) still opens the vault key it wrapped; if the password may have
leaked, rotate the vault key and choose a new password. A rotation that
keeps the same password lets in again whoever knows it.

The password is normalised to NFC before the KDF. A character that shows
nothing (a zero-width space, a direction mark, a soft hyphen) or that passes
for a space (a non-breaking space, an ideographic space) is refused when
the password is set: typed on one keyboard and not another, it would make
the password fail on the next device. The zero-width joiner stays, for
emoji.

On a silo no key opens on a device, the local DEK envelope (`master.dek.enc`)
is wrapped under the password's key and the device secret is retired, so an
old copy of the folder plus the keyring does not open it without the
password. The extraction tool takes the password too (`--password`).

## Blob format (`.sslo` v1)

On-disk layout:

```
[ header 82 bytes ]
[ chunk 0: ciphertext | tag(16) ]
[ chunk 1: ... ]
...
```

Chunks carry no per-chunk nonce material on disk: the nonce is derived from
the header's random prefix plus each chunk's position in the stream, so both
encrypt and decrypt reconstruct it from a simple running counter.

### Header (big-endian)

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Magic `SSLO` |
| 4 | 2 | Version `1` |
| 6 | 4 | Chunk size: always 4 194 304 in version 1; any other value is refused |
| 10 | 16 | `file_id` UUID |
| 26 | 16 | `blob_id` UUID |
| 42 | 32 | BLAKE3 content hash (plaintext) |
| 74 | 8 | Random nonce prefix (unique per file) |

The version is compared exactly, and anything else is refused by name. Two
earlier pre-release layouts existed and were retired before anything shipped;
the numbering restarted at 1 for release, so no data in the world carries
another number. The check stays exact rather than a floor because both retired
layouts were weaker in ways an attacker could ask for by relabelling a header.

One had no nonce prefix, so the chunk nonce was the chunk index alone. Every
file then shared one key, which made that nonce collide across every file at
the same chunk position, and reusing an AES-GCM (key, nonce) pair breaks both
confidentiality and authentication.

The other bound nothing into the AAD. A party with write access to storage
could move a chunk from one blob to another and it would still decrypt and
authenticate, because nothing tied the ciphertext to the file it claimed to
be.

### Chunk encryption

| Field | Value |
|-------|-------|
| Cipher | AES-256-GCM |
| Key | The blob's own 32-byte content key (see the key hierarchy above) |
| Nonce | 12 bytes: random 8-byte per-file prefix (from header) + `chunk_index` as u32 BE |
| AAD | `blob_id` (16 bytes), so a chunk cannot be substituted from another blob |
| Plaintext | Up to 4 MiB per chunk |

Content hash in header is BLAKE3 of concatenated plaintext chunks, computed
during encryption and written back into the header. Both decryption and
verification recompute it and refuse a mismatch. Each chunk authenticates on
its own, so a file cut at a chunk boundary would otherwise decrypt cleanly
and come out silently shorter; the hash is what catches that. The header is
not authenticated, but the hash covers plaintext an attacker never sees, so a
matching value cannot be written in for tampered content.

## What deleting does not remove

The app uses the word "permanently". This is what it does not cover.

Deleting a file and purging it removes the blob the index points at, which is
its current content. Replacing a file's content writes a **new** blob. The
previous one stays until the sweep collects it: a device holding the whole
log deletes content nothing references once it has gone unreferenced for 30
days, from copies that accept deletes. Until then it is readable with the
Master DEK, and on a never-delete copy, or in anything copied before, it
stays for good.

So a file edited three times and then deleted leaves two earlier versions
behind for a month, and for good on a never-delete copy. Someone who
replaces a document to remove something from it, then deletes the file, has
not removed what they thought they had.

An edit another device made to the file before it received the purge is not
removed either. It comes back as a new file at the top of the silo, because
the device that purged never had it.

The password store behaves the same way for a different reason: replacing a
password writes a new operation record, and the previous value stays in the
log until compaction prunes records older than 30 days into a snapshot of
the current state. A never-delete copy keeps every record, and the entry's
own history keeps earlier passwords if history is on.

| Action | Removed | Left behind |
|--------|---------|-------------|
| Purge a file | Its current blob | Blobs superseded by earlier content replacements, until the 30-day sweep and for good on a never-delete copy; an edit another device made before it received the purge, kept as a new file |
| Change a password | Nothing at once | The previous value, in the operation log until compaction (30 days) and for good on a never-delete copy; in the entry's history if history is on |
| Revoke a security key | Its envelope | The DEK it wrapped, unchanged |
| Disable the recovery code | Its envelope, locally and in storage | The DEK it wrapped, unchanged |

The last two rows are the ones that read as stronger than they are. Deleting an
envelope removes one way in; the DEK stays the same. Whoever derived the wrap
key while the key was enrolled, or kept a copy of the vault directory or the
bucket from before, still holds a working path to the DEK and therefore to
everything in the silo, past and future. See the threat model above.

Revocation also depends on reaching storage. Removing a key marks it locally
straight away and keeps retrying the deletion of its published envelope on
every sync pass until storage confirms it; the app says so when the first
attempt does not get through. Until it does, that key still opens the silo from
another machine. The removal also leaves a marker in storage
(`keys/revoked/<credential_id>.sealed`, sealed under the content KEK), so the
other devices drop the key too instead of publishing its envelope again. A
1.0.0 client does not read the markers and can still publish it.

On storage that keeps what it is asked to delete, revocation does not happen
at all. A versioned S3 bucket answers a DELETE by writing a delete marker and
keeping the previous version, readable by anyone holding
`s3:GetObjectVersion`; object lock refuses the DELETE outright until the
retention expires. So exactly in the configuration recommended against
ransomware, deleting an envelope is not revocation, and the revoked key still
opens the silo for anyone who can read that storage. The only real revocation
there is rotating the DEK, which re-wraps it under new envelopes and makes
every old one useless.

SilentSilo does not paper over this. A target marked append-only is never
sent the delete, and the app reports which target withheld it rather than
saying the key was revoked. Setup guidance is in [STORAGE.md](https://github.com/silentsilo/desktop/blob/main/docs/STORAGE.md).

Rotating the vault key is implemented, and on any target that accepts writes
it is a real revocation: every object in storage is re-sealed under the new
key, so a security key that was not carried through stops opening the silo
even though no content was re-encrypted. Content is under per-blob keys
wrapped by a content KEK, and re-wrapping that one key is the whole of the
work, which is why the size of the silo does not matter.

Two limits of that sentence, stated because they decide what it is worth.
On an append-only target the old objects cannot be overwritten, so they keep
their old envelopes and stay readable with the old key; the app names those
targets in the result rather than reporting a clean sweep. And rotation
protects what an attacker has not already taken: anyone who copied the
ciphertext while they had the key still holds it, which no key change
anywhere can undo.

Blob garbage collection and log compaction are implemented too. The
collector runs only from a device holding the whole log, and deletes only
what was unreferenced on the previous pass as well, because a blob reaches
storage before the record that names it and deleting on first sight would
remove content that is about to be referenced.

## Files opened in another application

A file opened from a silo has to exist as a file for another program to
read it, so it is decrypted into the machine workdir, under `open/` in the
silo's scratch directory. Tested on Windows 11 in November 2026 against an
undelete-style read of the raw volume, with Word, Acrobat, Photos and
Notepad as viewers.

- **A random name.** Sixteen random characters and the original extension
  (`workdir::opened_file_name`), so the system still picks the right
  application. NTFS writes a name into its change journal (`$UsnJrnl`) when
  the file is created and keeps it for weeks, and viewers keep paths in
  their recent lists, so the original name never reaches the file system.
  Renaming the file before deleting it would not hide it.
- **EFS on Windows.** The `open/` folder is marked encrypted
  (`workdir::encrypt_scratch_dir`, `EncryptFileW`), so the copy and what a
  viewer writes beside it (Word's `~$` owner file) are encrypted on disk
  under the user's account. The viewers read the file as usual. Windows Home
  cannot encrypt, and there nothing changes. The first use may show the
  Windows notice about backing up the file encryption key.
- **Overwritten before it is deleted.** Random bytes over the whole length,
  flushed to the disk, then the delete (`workdir::shred_file`). A plain
  delete left the content readable in its clusters, and a small file whole
  in its MFT record, on an unencrypted NTFS volume on SSDs; TRIM did not
  clear them. This defeats recovery through the file system, not a lab
  reading the flash chips. A link in the folder (symbolic, junction) is
  removed and never followed, and a file with a second hard link only loses
  its name, so nothing outside the folder is overwritten. On Windows the
  file is opened with no sharing, so a copy any other application has open
  is left as it is, even when that application lets others write.
- **Deleted when the viewer lets go, on Windows.** Every two seconds the
  Restart Manager is asked which processes hold the file
  (`workdir::holders`), which looks without opening it: probing with an
  exclusive open could make a viewer opening it at that instant fail. A copy
  seen held and then released is shredded at once (Word). A viewer that
  reads the file and closes it never holds it (Acrobat, Photos and Notepad
  in the test), and its copy waits for the lock.
- **At lock, at unlock and at start.** Everything readable in the workdir is
  shredded. A copy another application still holds is reported, and
  shredded once that application lets go.

What none of this covers, stated so the claim stays exact:

- Code running as the user while the silo is open reads the copy whatever
  its name and whether EFS is on (see [Malware on the user's
  machine](#malware-on-the-users-machine)).
- What the viewer keeps of its own: recent lists (with the random name and
  the time), AutoRecover when a document is edited, a copy the user saves
  elsewhere.
- Memory Windows writes to disk (the paging file, hibernation, crash dumps),
  and shadow copies or backups taken while the copy existed.
- macOS and Linux: no EFS, and no "held" to ask, so copies wait for the
  lock, and the lock overwrites them even if a viewer still shows one. On
  APFS an overwrite is not guaranteed to land on the same blocks.
- The phone apps hand a copy to another app through the share sheet or a
  content provider, and that app may keep it.

Full-disk encryption (BitLocker or Device Encryption, FileVault, LUKS)
covers the disk-level part of that list against someone holding the disk.
The desktop app's Settings, General says when the volume opened files land
on is not encrypted.

## Local metadata (`vault.db`)

`vault.db` holds folder/file names, blob references and the password store, in a SQLite database.

At rest, the vault's state lives in `vault.db.enc`: a whole plain SQLite file image in one sealed envelope under the Master DEK, single shot, no chunking. Written through a temporary file and a rename, so a crash mid-write cannot leave a half-encrypted snapshot where the vault used to be. A local shadow copy, `vault.db.enc.bak`, is refreshed alongside it and used if the primary is missing or fails to decrypt (wrong key, truncated write, tampering).

While a silo is open the database lives in a **working copy** on the machine, outside the silo folder, ciphered by SQLCipher 4 with its default settings (AES-256-CBC per page, HMAC-SHA512 per page, the WAL ciphered the same way). Since core 1.5.0 the decrypted image never touches the disk:

| File, in the work directory | What it is |
|---|---|
| `vault.sqlcipher` (+ `-wal`, `-shm`) | The working copy, under a raw 256-bit page key, random per working copy |
| `vault.key` | The page key, sealed under the DEK with the same envelope as `vault.db.enc` |
| `vault.key.next` | The page key sealed under a rotation's new DEK, written with `vault.db.enc.next` |

- **A snapshot** (lock, flush, rotation) exports the working copy into an attached in-memory plain database, serializes it and seals those bytes. The result is the same plain image as before, so every release reads it. The copy then records the BLAKE3 of the sealed bytes in its own table, `working_copy_state`, which is dropped from the image first.
- **A snapshot is skipped** when nothing wrote to the copy since the snapshot on disk was written, exported or adopted: the connection's count of changed rows, the schema cookie and the user version are as they were, and `vault.db.enc` and its shadow copy still have the recorded fingerprint. The note lives in a TEMP table, so it dies with the connection and no file holds it.
- **A lock** writes the snapshot, marks the copy as exactly that snapshot, folds the WAL into the file and removes everything else in the work directory: opened files, a plaintext copy of an older release, anything not on the list of ciphered files. `vault.sqlcipher` and `vault.key` stay.
- **Unlock** opens `vault.key` (or `vault.key.next`) with the DEK and reuses the copy when a fingerprint it recorded matches `vault.db.enc` on disk. A marked copy is used as it stands. An unmarked one never locked (a crash, a kill): it gets `PRAGMA quick_check` and the snapshot is rewritten from it, so the changes since the last snapshot are kept. With no copy, or one that does not match, does not open or belongs to another silo, unlock decrypts `vault.db.enc` into memory, loads it into an in-memory database and exports it into a new ciphered copy (`sqlcipher_export`) under a new page key. A wrong DEK opens nothing and leaves the files alone.
- **A marked copy skips `quick_check`.** Nothing wrote it since the lock exported every table from it, and SQLCipher verifies each page's HMAC-SHA512 when it reads the page, so a changed or damaged page fails on first use rather than being read.
- **A plaintext `vault.db`** left by a crash of a release before 1.5.0 is adopted once the way those releases did, snapshotted, and replaced by a ciphered copy.
- **Downgrading** to a release before 1.5.0 is safe: those releases look only for `vault.db`, never see the ciphered copy, and open the snapshot. They lose only what a crashed newer session had not yet snapshotted. The ciphered copy is deliberately not called `vault.db`: an older release would decrypt the snapshot over a file of that name while a ciphered WAL still sits beside it, and nothing should depend on SQLite discarding that WAL.

The page key and the SQLCipher pages add no persisted format: the files are local, and rebuilt from `vault.db.enc` whenever they do not open or no longer match it. A kept copy gives someone with the disk what `vault.db.enc` gives them: pages under a random key that only the DEK unseals. With the DEK they read the same index, newer at most by what a crashed session wrote. The copy is deleted with the silo, not at lock. Temporary tables and sorts are kept in memory (`temp_store=MEMORY`), so SQLite writes no plain temporary files either. What stays out of reach is process memory: the decrypted image, the in-memory databases and the page cache are plaintext while the silo is open, and SQLCipher wipes them as it frees them (`cipher_memory_security`, see "Zeroization").

### The password store

Logins live as rows in `vault.db` rather than as a file in the tree. Each entry, including its TOTP secret, is one row.

Unlike the rest of the index, an entry is **sealed individually** with the content KEK (AES-256-GCM, random nonce, base64 in the column) rather than relying only on the encryption of the database as a whole. The KEK and not the DEK, so a key rotation never has to re-seal every entry. The reason was the working copy: until core 1.5.0 it was a plaintext file on the local disk while a silo was unlocked, a reasonable place for file names and not one for credentials. The working copy is ciphered now, and per-entry sealing stays: an entry is still ciphertext in the in-memory database, in the snapshot image and in every record, and plaintext only in process memory while the panel holds it.

| Where | Password entries |
|-------|------------------|
| Working copy (unlocked) | Sealed under the content KEK, inside SQLCipher pages |
| `vault.db.enc` at rest | Sealed, inside the encrypted database |
| Operation records in storage | Sealed, then sealed again by sync |
| Process memory, panel open | Plaintext |

Changes travel as `UpsertPassword` / `DeletePassword` operation records carrying the already-sealed entry, so every device stores identical bytes and replay is a pure copy. Sync therefore merges per entry: two devices adding different logins offline both keep them.

One consequence to know: replacing a password writes a new record, and the previous value remains in the operation log until log compaction removes records below a snapshot horizon. See [What deleting does not remove](#what-deleting-does-not-remove).

## Malware on the user's machine

Code running as the user, while a silo is unlocked, can read this process's memory, and the Master DEK has to be there for anything to decrypt at all. No user-space application defends against that, and this one does not claim to. What it does is remove the cheap paths and shorten the window.

| Measure | What it stops |
|---------|---------------|
| Locking on workstation lock, disconnect and suspend | The common case: the user locks the screen and leaves, while the idle timer still has minutes to run |
| Per-entry sealing of passwords | Reading credentials out of the database, in memory or in any copy of it, without also holding the KEK |
| SQLCipher working copy, key sealed under the DEK | Reading names or structure out of the working copy a lock keeps, or one a crash, a kill or a power cut left behind |
| Clipboard opt-out (`CanIncludeInClipboardHistory`, `ExcludeClipboardContentFromMonitorProcessing`) plus a 45-second clear | Copied passwords being retained by Clipboard History, which persists to disk, and by Cloud Clipboard, which syncs them off the machine. User names, emails and public keys take the same opt-out without the clear |
| `ProcessExtensionPointDisablePolicy` | AppInit_DLLs, `SetWindowsHookEx` and other injection paths the system performs on an attacker's behalf, needing no exploit |

One mitigation is deliberately absent. `ProcessSignaturePolicy` with
MicrosoftSignedOnly refuses every non-Microsoft DLL loaded into the process,
and the file dialogs run in this process: any network provider registered on
the machine is loaded by `mpr.dll` into anything that asks about a network
path, and shell extensions arrive the same way. Windows refuses those with
STATUS_INVALID_IMAGE_HASH and shows "Bad Image" once per process, which lands
on the screen where a new user chooses where their silo goes, and leaves the
file picker quietly missing those integrations afterwards. What it bought was
thin: it names a DLL dropped beside the executable, but the install is
per-user, so whoever can drop one there can replace the executable instead,
against which no policy a process sets for itself does anything. Search-order
hijacking from a writable directory was the rest, and `SafeDllSearchMode`
already covers it.

The remaining path worth naming is a **tampered binary**, which can wait for the next unlock and take the key. Nothing inside the program can detect that reliably. Releases are code-signed, which ties a download to its publisher; reproducible builds are the other half, so that a user can check the binary against the published source, and they are not done.

Deliberately not attempted: anti-debugging, obfuscation and similar. They add complexity and would not slow down anyone reading published source.

## Test vectors

Run blob round-trip tests:

```bash
cd silentsilo.core
cargo test -p silentsilo-crypto roundtrip_small_file
```

Expected: encrypt `hello silentsilo` → decrypt matches; header `content_hash` stable for same plaintext.

A stronger check is the compatibility suite, which rebuilds a silo committed by
a past release from its storage using only a recovery code, and compares the
result against what that release produced:

```bash
cargo test -p silentsilo-fixture
```

Every format on this page is exercised by it. See [FORMATS.md](../FORMATS.md)
for what is versioned and what an older build does when it meets a newer
one.

## What the storage provider learns

Encryption hides the contents, not the shape. A provider, or anyone who
obtains a copy of the bucket, reads all of the following without any key:

| Object | What it reveals |
|--------|-----------------|
| The silo folder | Its name, which the user types (`Silo` unless changed), in the clear at OneDrive, Dropbox and Google Drive; an S3 prefix or a folder path the same way. The account provider also knows the account uses SilentSilo, since the app signs in to it |
| `vault.json` | The vault id, which is random and says nothing else |
| `ops/<lamport>-<device_id>-<op_id>.op` | How many operations exist, their order, when they were made, and how many devices the vault has, from the device ids in the key names |
| An operation body | Its length, which bounds the size of the file name inside and hints at the kind of operation |
| `blobs/<uuid>.sslo` | How many files there are and the size of each, to within a fraction of a percent, since there is no padding |
| A blob header | The BLAKE3 hash of the plaintext, in the clear: a provider holding a candidate file can confirm it is stored, and the same file stored in two silos carries the same hash. Also the file id, a UUIDv7 whose leading bits are the time it was first added, which links the versions of one file |
| `keys/<credential_id>` | The credential id, the public key, the slot, whether it is a platform authenticator, and **the label the user typed**, all in the clear around the wrapped DEK |
| `recovery.env` | That a recovery code exists, and when it was created |
| `inbox/items/<item_id>.*` | How many items wait to be imported, their sizes and when they were sent; not which device sent them |
| `inbox/senders/`, `inbox/keys/` | How many devices may send, and how many inbox keys exist |
| `snapshots/<horizon>.snap` | That the log was compacted, when, and the Lamport value it was compacted at, which bounds how many operations came before; the snapshot's size |
| `keys/revoked/<credential_id>.sealed` | The credential id of every key removed from the silo, and when; `keys/revoked/recovery.sealed` says the recovery code was turned off |
| `keys/content.kek` | When it was last written, which a rotation of the silo key does |
| `keys/rotated/<fingerprint>.sealed` | That the silo key was rotated, and when |
| `audit/<device>/<seq>.seg` | That the silo keeps an activity log, which device ids write to it, and per segment, in its header: the device id, the number, the hash of the one before, when it was closed to the millisecond, how many events it holds and the length of each. Each record names the 8-byte id of the key it was sealed to and its cipher suite. Not what the events are |
| `audit/keys/<key id>.json` | The log's public key, its suite (X25519 or X-Wing), when it was made, whether it is an organisation's or a personal log (`scope`), and on an organisation's the credential ids of the keys that read it (`by`) |
| `audit/policy.sealed` | That a policy exists, and when it changes; not what it says |
| `versions/<uuid>.sslo` | An earlier version of a file, the same blob that was under `blobs/`: how many earlier versions are kept and the size of each, for as long as the silo keeps them. Its header carries the file id, which links it to the file's other versions |
| `versions/policy.sealed` | That the silo has a policy for earlier versions, and when it changes; not the count or the age limit it sets, though storage can infer both over time: the most versions any file holds is the count, and versions of one age going together give the limit |

None of this breaks the encryption, and none of it is unusual for a design
that stores one object per change. It is listed because "the provider sees
opaque blobs" is not the whole truth, and because a label like "Sam's work
YubiKey" is the user's own words leaving their machine unencrypted.

Reducing the exposure is possible and is not done today: sealing labels under
the DEK, using a per-pass pseudonym instead of a stable device id, padding
blobs to a fixed granularity, and keying the header hash with the content key
(a new blob format version, which readers have to know before writers use it). None is implemented in v1.

Anyone using plain HTTP for S3 or WebDAV also exposes the access key and the
signature on the wire, on top of everything above. Use TLS.

## Zeroization

Everything that can open the vault is wiped when it goes out of scope:

- `MasterDek`, the key everything is encrypted under.
- `VaultKey`, derived from the device secret, and `UnlockMaterial.wrap_key`,
  derived from a security key's `hmac-secret` output. Either unwraps
  `master.dek.enc` on its own.
- The device secret itself, in `LocalVaultAuth`.
- The buffer `unwrap_dek_bytes` unseals the DEK into on its way to `MasterDek`,
  the decrypted index `decrypt_vault_bytes` returns and the image a snapshot
  serializes. Those two are the whole tree of names. The working copy's page
  key and the hex literal built from it are wiped too.
- The `hmac-secret` output Windows hands back, a content key on its way out
  of its envelope, the recovery code once normalised, the buffers DPAPI
  returns, and the credentials and storage settings as JSON on their way to
  and from the keyring.
- Inside the cipher and KDF crates: `argon2`, `aes`, `aes-gcm` and `blake3`
  are built with their `zeroize` feature, so Argon2's H0 and last block
  (either gives the password's key for one pass) and the AES round keys
  (the first two are the key itself) are wiped when they are dropped.
- The unlock password, as typed, normalised and estimated, in buffers sized
  up front so none is left behind when one grows.
- What SQLite and SQLCipher allocate: `cipher_memory_security` is on, so
  SQLCipher wipes every allocation it frees (the in-memory database, the page
  cache, the SQL text a key pragma is sent as) and asks the system to keep
  it out of swap, which a small locked-memory quota can refuse. Its own log
  is off, since a refused lock would log on every allocation.

`harden_process`, which each app and the extraction tool call at startup,
turns off core dumps on Linux, macOS and Android and marks the process not
dumpable on Linux, so a crash while a silo is open does not write its keys
to disk. The access tokens
of cloud targets are dropped when the silos lock, unless a transfer still
holds one.

A test asserts each of those types still carries `ZeroizeOnDrop`, because what
happens in practice is a derive disappearing during a refactor, not someone
deciding to remove it.

What is not covered: plaintext chunk buffers are dropped after write without
an explicit wipe, strings the keyring crate and the platform APIs copy are
theirs, and no platform here guarantees the pages never reached swap. The
unlock password also passes through copies nobody here can wipe: the app's
web view and the IPC message that carries it to Rust, and the pieces the
strength estimate (zxcvbn) cuts it into. The extraction tool reads it
through the standard input's buffer, which lives as long as the process.

Zeroization is a hardening measure against memory disclosure, not a defence
against code running as the user: see [Malware on the user's
machine](#malware-on-the-users-machine).

## Quantum computers

A large quantum computer breaks P-256, X25519, Ed25519 and RSA (Shor) and
halves the strength of symmetric keys (Grover). What matters here is a copy
of storage taken today and opened later.

| What | Algorithm | From a copy of storage |
|------|-----------|------------------------|
| File content, names, the index, records, snapshots, password entries | AES-256-GCM under keys from BLAKE3, HKDF and Argon2id | Closed: symmetric only |
| Security key, Android Keystore, recovery code, unlock password | hmac-secret through BLAKE3, AES-256-GCM, Argon2id | Closed: symmetric only. A weak password is as guessable as ever |
| Touch ID and Face ID keys enrolled from 1.13 (v2) | ECDH P-256 and a device secret, HKDF-SHA256 | Closed: the secret is not in storage |
| Touch ID and Face ID keys enrolled before 1.13 (v1) | ECDH P-256, both points in the envelope | **Open**: wrap key, DEK, KEK. The app asks for a new key and for the old one to be removed |
| A personal activity log from 1.13 | HPKE with X-Wing | Closed unless ML-KEM-768 and X25519 both fall |
| An organisation's activity log, and personal records sealed before the move | HPKE with X25519 | **Open**: event names and labels, not content |
| The inbox | ECDH P-256 to a key whose public half is only on the senders; ECDSA P-256 senders | Closed to reading: the public key is not in storage. A sender's key can be recovered from its signatures, but sealing an item still needs the inbox key |
| TLS to S3, WebDAV, OneDrive, Dropbox, Google Drive | rustls with X25519MLKEM768 offered first (`prefer-post-quantum`, asserted by a test) | Closed when the server agrees to it; a server that does not falls back to X25519 |
| SFTP | russh, `mlkem768x25519-sha256` first | As TLS |
| The phone over QR on Windows | The operating system's tunnel, classical ECDH | A recording of that traffic could give the wrap key; not this code's |

Signatures (inbox senders, release `minisign`, SSH keys) matter at the
moment they are checked, not years later, and stay classical for now.

## Out of scope (v1)

- Post-quantum signatures, an organisation's log on X-Wing, and a KEK that
  rotates, which is what would close a copy of storage taken while a v1
  Touch ID or Face ID envelope was in it
- Rotation without a security-key touch. Rotating asks for a touch from each
  credential carried through, which is what proves the person doing it still
  holds them.
- Rotation on a target that refuses overwrites. The objects in an append-only
  bucket keep their old envelopes, so a revoked key still opens the copies
  someone already took. The storage guide in the desktop repository says
  which targets behave this way.
- Refusing an unlock from a key enrolled before 1.10.1 without a PIN. Such a
  key still opens with one touch; keys enrolled since must have a PIN (see
  the threat model).
- Padding, label encryption and device-id pseudonyms, which are what would
  narrow "What the storage provider learns".

## Related files

| Component | Path |
|-----------|------|
| Blob encrypt/decrypt | `crates/silentsilo-crypto/src/blob.rs` |
| Sealed payload envelope | `crates/silentsilo-crypto/src/sealed.rs` |
| Master DEK | `crates/silentsilo-crypto/src/dek.rs` |
| DEK wrapping | `crates/silentsilo-vault/src/dek_store.rs` |
| Recovery code | `crates/silentsilo-vault/src/recovery.rs` |
| Key derivation parameters | `crates/silentsilo-vault/src/kdf.rs` |
| Settings file envelope | `crates/silentsilo-vault/src/format.rs` |
| Format versions and rules | `FORMATS.md` |
| vault.db at-rest encryption | `crates/silentsilo-vault/src/vault_file_crypto.rs` |
| Working copy (SQLCipher), page key | `crates/silentsilo-vault/src/session.rs` |
| FIDO hmac-secret (Windows) | `crates/silentsilo-fido/src/backend/win.rs` |
| FIDO hmac-secret (Linux/macOS) | `crates/silentsilo-fido/src/backend/ctap.rs` |
| Secure Enclave agreement and KDF | `crates/silentsilo-fido/src/enclave.rs` |
| Secure Enclave calls (macOS) | `crates/silentsilo-fido/src/backend/enclave_mac.rs` |
| Activity log records, segments, key, policy, queue | `crates/silentsilo-audit/src/` |
| Secure Enclave point binding | `crates/silentsilo-fido/src/enclave.rs` (`point_binding`), `backend/enclave_mac.rs` (`bind`) |
| Local secret files, sealing and consent | `crates/silentsilo-vault/src/dpapi.rs` |
| Keyring writes (Windows, iOS) | `crates/silentsilo-vault/src/keychain.rs` |
| Rotation staging | `crates/silentsilo-vault/src/rotation.rs` |
