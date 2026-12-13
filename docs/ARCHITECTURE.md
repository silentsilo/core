# Architecture map (core)

The working map of how a silo is built: the key hierarchy, the persisted
state, the operation log, and the invariants every change has to preserve.
Written for whoever changes this code next, human or tool.

This repository holds the domain crates, the persisted formats and the
standalone extraction tool. It knows nothing about a user interface. The
desktop application lives in
[silentsilo/desktop](https://github.com/silentsilo/desktop), and the parts of
the picture that belong to it, the sync pass order and the session and lock
lifecycle, are in that repository's own architecture map.

The other documents each own one slice: [FORMATS.md](../FORMATS.md) owns the
persisted bytes and [CRYPTO.md](CRYPTO.md) owns the cryptography as an
auditor reads it. This page owns the moving parts and the reasoning.

**Keep it true.** A change that alters anything described here updates this
page in the same commit.

## The one-paragraph model

SilentSilo is a local-first encrypted vault. There is no server. Every
change to the tree is an immutable, encrypted operation record appended to a
log; devices converge by exchanging records through dumb storage the user
owns (S3, WebDAV, SFTP, a folder, iCloud Drive, OneDrive, Dropbox, Google Drive). File content lives beside the log as
encrypted blobs, each under a key of its own. Everything a device shows is a
disposable cache rebuilt from the log; the log and the blobs are the only
things that matter, and the whole design bends around never losing either.

## Crate map

```mermaid
flowchart TD
    subgraph domain["domain crates"]
        VFS["silentsilo-vfs<br/>oplog, tree, names, snapshots"]
        VAULT["silentsilo-vault<br/>sessions, keys on disk, cache"]
        SYNC["silentsilo-sync<br/>transport: bucket layout, passes"]
        CRYPTO["silentsilo-crypto<br/>seal/unseal, blob format, keys"]
    end
    subgraph edge["edge crates"]
        STORE["silentsilo-store<br/>ObjectStore: folder, iCloud Drive, S3, WebDAV, SFTP"]
        CLOUD["silentsilo-cloud<br/>OneDrive, Dropbox, Google Drive:<br/>sign-in, tokens, stores"]
        S3C["silentsilo-s3"]
        FIDO["silentsilo-fido"]
        AUDIT["silentsilo-audit<br/>activity log: sealed events, segments"]
        CORE["silentsilo-core<br/>shared types"]
    end
    APP["silentsilo-app<br/>sessions, sync pass order"]
    EXTRACT["silentsilo-extract<br/>standalone recovery binary"]
    FIXTURE["silentsilo-fixture<br/>format compatibility corpus"]
    TESTKIT["silentsilo-testkit<br/>dev-only: hostile conditions, skip detector"]
    CLIENT["client applications<br/>(silentsilo/desktop, silentsilo/mobile)"]

    CLIENT --> APP & VFS & VAULT & SYNC & FIDO
    APP --> SYNC & VFS & VAULT & STORE & AUDIT
    SYNC --> VFS & VAULT & CRYPTO & STORE & AUDIT
    AUDIT --> CRYPTO
    VFS --> VAULT & CRYPTO & CORE
    VAULT --> CRYPTO & CLOUD
    CLOUD --> STORE & S3C
    STORE --> S3C
    EXTRACT --> SYNC & VFS & VAULT & CRYPTO & STORE & AUDIT
    FIXTURE --> SYNC & VFS & VAULT & AUDIT
    VAULT & STORE & SYNC & S3C -.dev.-> TESTKIT
```

Dependency direction is the rule worth defending: nothing here knows about a
user interface, `silentsilo-sync` is transport and knows no UI,
`silentsilo-vfs` owns the model and knows no network, and
`silentsilo-crypto` knows nothing above bytes. Nothing in this repository may
depend on a client application or on its OS integration crate. CI enforces
that with the `no-ui-deps` job.

`silentsilo-app` is the application logic every client shares, moving in
from the desktop's command layer one area at a time: so far the session map,
closing a silo, the sync pass, the recovery and device key flows, and file
previews. A client gives it a `Host` for events, diagnostics and its saved
storage settings. The order and invariants of the pass are described in the
desktop repository's `docs/ARCHITECTURE.md` until the move is done, with two
steps that exist only here so far: before pushing, the pass reconciles
the enrolled keys with `keys/` (`silentsilo-sync/key_sync.rs`, `FORMATS.md`),
and after pulling it imports the inbox (below). It also delivers the
activity log after its own records ("Activity log" below).

The extract binary deliberately reuses the same crates rather than
reimplementing the read path: a second interpretation of the log is a second
thing that can be wrong.

## Activity log

- **Delivery.** The sync pass delivers the log after its own records
  (`deliver_audit`): it reads the log's policy every ten minutes and pins
  the key the policy names, closes a segment once the oldest queued event is
  fifteen minutes old, and sends what waits to every copy. A segment leaves
  the device only once every configured copy holds it, as a record does, so
  a copy in a drawer keeps it queued; a failure warns and never stops the
  sync.
- **Policy.** A policy that later names another key than an organisation's
  pinned one is not followed, and nothing of it is taken in: the device goes
  on sealing to the key it pinned, with the setting, scope and retention it
  had, and says so. A personal log follows the newest policy. A policy from
  a copy is taken in only when it is dated at most a day ahead of this
  computer's clock, is an organisation's only on a silo an organisation
  administers and names one of its keys, and, once the device trusts a
  policy (`Pinned::proven`: made here, or read with an `auth` that checks
  under the current DEK), carries an `auth` that checks. A device that
  trusts its policy writes it tagged, puts it back over a copy holding one
  it refused, dated after that one, and tags again a copy holding it with a
  tag from before a key change. FORMATS.md, "The activity log", has the
  rules.
- **An organisation's log.** An organisation's log (`audit_admin`) is
  started and given another reading key with the wrap key a touch of one of
  its keys gave, which the client asks for; core checks each touch against
  the silo's enrolled organisation keys (`OrgProof`), so the log starts only
  on a silo an organisation administers. Changing its retention and removing
  old segments need the organisation's key pinned on this device; the client
  asks for a touch before either. A retention under 90 days
  (`MIN_RETENTION_DAYS`) is refused when set, and removal never goes below
  it whatever a policy says, since anyone with the content key can seal a
  policy. Removal leaves a segment whose tag does not check.
- **The queue's integrity.** The queue's pin and kept policy carry a check
  under a key from the content KEK, so whoever can write to the silo folder
  cannot choose the key events are sealed to. The first open by a build that
  checks takes in a queue as 1.9 left it, and notes that in the index
  (`vault_meta`, `audit_queue_checked`, `state::queue_unchecked`); after
  that a pin without its check is made again from the checked policy, or
  dropped until the next pass. Segments are tagged as they close.
- **A personal log.** A personal log is turned on and off on the device
  (`AppState::set_audit_log`), copies or not: the queue keeps the key and
  the policy, and the pass writes the newest policy, by `changed_at`, to
  every copy that lacks it (`settle_audit_policy`), so turning it on never
  waits for storage. It is on by default: when neither this device nor any
  copy holds a policy, and every copy the silo has answered (`required`,
  those resting after a failure included), the pass starts it
  (`start_silo_log`); a silo with no copies starts it when opened
  (`AppState::start_audit_by_default`, which the client calls). Waiting for
  every copy is what keeps a new device from starting a log over a copy's
  "off" with a newer "on", and a copy holding a policy whose key did not
  read counts as holding one. Off chosen before the log ever started is
  written as a policy saying off. A policy read from the copies is not
  applied over one changed on this device while they were being read: the
  newer local one is spread at the next pass instead. A key file is merged
  with the one on this device, never written over it, so a reading key added
  meanwhile stays.
- **The move to X-Wing.** From core 1.13 a personal log's key is X-Wing,
  the hybrid of ML-KEM-768 and X25519; an organisation's stays X25519,
  because its devices pin it for good and an earlier release could not read
  an X-Wing key. A device that trusts its policy and finds its personal log
  pinned to an X25519 key moves it in `settle_audit_policy`
  (`move_silo_log_to_hybrid`): a new key and a newer tagged policy with the
  same setting and retention, which the same pass spreads to every copy. The
  queue keeps the key it replaced in `previous-keys/`, so a silo with no
  copies still reads what was sealed to it. A silo with no copies has no
  pass and moves when opened (`AppState::start_audit_by_default`); the pass
  writes the kept keys to any copy that lacks them, so a copy added after
  the move carries every key its records name. A release before 1.13 cannot
  read the new key; the pass that asks for it skips it and the device goes
  on sealing to its X25519 key, whose records every reader opens.
- **Reading.** Gathering is the caller's and reading is shared: the app and
  the extract tool both hand their segments to
  `silentsilo_audit::reading::read_log`. Reading
  (`audit_read::read_audit_log`) takes every segment from the cache beside
  the silo, this device's outbox and its pending records, and every copy it
  can reach, keeping what it fetched. It checks each device's chain and
  event count from the oldest segment present (a retention may have removed
  what came before) and names what is missing, records that do not open with
  the log's key, and copies it could not read. It refuses by name a segment
  whose tag does not check under the content KEK, and an untagged one after
  a device's first tagged one; untagged segments no tagged one vouches for
  through an unbroken chain are read and named unproven. A gap in the
  numbering is named up to 10,000 numbers and counted past that. A cached
  segment that does not read or whose tag does not check is removed and
  fetched again; a forged one is never cached. A personal silo's log opens
  with the content key, with every personal key in `audit/keys/` it unwraps:
  two devices that started the log at once each sealed some records to their
  own key. An organisation's opens only with an organisation key's wrap key.
  The cache is never pruned to match storage: a segment deleted from every
  copy stays readable here, so whoever can delete in storage cannot erase
  what this computer already read. A personal log also opens with the keys
  the queue kept when it moved to another (`Spool::previous_keys`). Opening
  a record is about 150 microseconds of X25519 and AES-GCM (an X-Wing record
  costs more, for the ML-KEM half), so records are opened on every core
  (`reading::read_log_with`), and what was opened is kept in `AppState` per
  silo (`audit_opened`), matched by each segment's bytes: the next read
  opens only new segments. That is the log in clear, so it stays in memory
  and is dropped by every path that closes the silo (`forget_audit_read`,
  which a client with its own close path calls too). 100,000 events read in
  about half a second the first time on 28 threads, and in a tenth of that
  after.
- **The queue's lock.** The device's queue (`Spool`) is held under a file
  lock while it is open, so a command recording an event and the pass
  closing a segment take turns instead of numbering two events alike. The
  pass opens it for each local step and never across a network call, which
  keeps a recording command's wait short.

## Key hierarchy

```mermaid
flowchart TD
    FIDO2["FIDO2 hmac-secret<br/>(per enrolled key)"] -->|"wraps"| DEK
    SE["Secure Enclave ECDH + device secret / Android Keystore AES<br/>(macOS, iOS, Android, per enrolled key)"] -->|"wraps"| DEK
    DS["device secret<br/>(keyring, per device)<br/>Argon2id + vault.salt"] -->|"wraps, until a key is enrolled"| DEK
    RC["recovery code<br/>(160-bit, on paper)<br/>Argon2id + salt in envelope"] -->|"wraps"| DEK
    PWD["unlock password<br/>(user-chosen, from 1.12)<br/>Argon2id 256 MiB + salt in envelope"] -->|"wraps"| DEK
    DEK["vault DEK (32B)<br/>one per silo, shared by devices"]
    DEK -->|"seals"| OPS["operation records (ops/*.op)"]
    DEK -->|"seals"| SNAP["snapshots (snapshots/*.snap)"]
    DEK -->|"seals"| DB["vault.db.enc (+ .bak, .next)"]
    DEK -->|"seals"| KEKENV["keys/content.kek"]
    KEKENV --> KEK["content KEK (32B)<br/>one per silo, never rotates"]
    KEK -->|"wraps"| CK["per-blob content keys<br/>carried inside records / entry JSON"]
    KEK -->|"seals"| PW["password entry JSON<br/>(rows + UpsertPassword records)"]
    CK -->|"AES-256-GCM, AAD = blob_id"| BLOB["blobs/*.sslo"]
```

Why two layers under the DEK: a record's fingerprint covers its body, so
nothing inside a record can ever be rewritten. Content keys therefore hide
behind the KEK, and rotating the vault key re-wraps one KEK envelope plus
the DEK envelopes, touching no record and no blob. That is what makes
rotation affordable on a terabyte. The KEK itself never rotates; the DEK
does. Password entries seal under the KEK for the same reason: the
ciphertext travels inside records.

A security key's wrap key is BLAKE3 of its `hmac-secret` output for the
silo's salt. `hmac-secret` keeps two secrets per credential, one for
assertions verified with the key's PIN and one without, and Windows verifies
every ceremony on a key that has a PIN. So every platform does the same: a
key with a PIN is asked for it, one without never is. Windows does this in
its own dialog; Linux and macOS speak CTAP2 over USB HID through
`silentsilo_fido::ctap2` (`ceremony.rs`, the code Android uses over NFC and
USB) and ask through the prompt the client registers with
`set_pin_prompt`. A silo made by a Linux build before core 1.9.0 on a key
with a PIN holds the unverified secret: over CTAP2 it opens through the
second secret described below, and on Windows the key has to be enrolled
again.

The same split is why a key without a PIN is not enrolled (core 1.10.1):
the day it gets one, every platform verifies and derives the other secret,
and Windows 11 asks for a PIN at the first passkey on any site. On Windows
`derive_enrolment_material` refuses the second ceremony when it was not
verified; over CTAP2 `enrol_on` refuses a key with no PIN set. A silo
enrolled before that still opens over CTAP2: the client passes
`derive_unlock_material_opening` a check against its envelopes, and only
when the verified secret opens nothing does the ceremony ask the key, in the
same touch, for its unverified secret. Every other unlock is the single
assertion it always was.
Windows cannot ask for it, so there the client says to use another key or
the recovery code and enrol the key again.

Rotation state machine (`silentsilo-vault/rotation.rs`, driven by the
client application):

```mermaid
stateDiagram-v2
    [*] --> Staged: stage_rotation writes .next key files
    Staged --> Resealed: reseal_under_new_key per deletable target (idempotent, resumable)
    Resealed --> Committed: commit_rotation_with (keys and recovery staged, KEK renamed, the rest renamed)
    Staged --> Staged: crash → resume with any enrolled key, on this machine
    Committed --> [*]: new recovery code shown, silos locked
```

`commit_rotation_with` takes the re-wrapped `fido.json` and the new
`recovery.json` and writes them as `.next` beside their targets before it
moves the KEK. Moving the KEK is the point of no return; everything after is
renames, and `finish_interrupted_commit` (called by `load_fido_keys` and
`rotation_pending`) finishes them with no key. Writing the keys after the
commit, as the app used to, left a window where the new key was in force and
nothing on disk opened it. Past the KEK the commit reports success whatever
the renames do: an error there hid the new recovery code while the old one
no longer worked. A rename refused because something holds the file falls
back to writing it in place, as every other key file does.
`commit_rotation_with_password` stages the unlock password sealed under the
new key the same way, or drops the local copy when the user chose not to
keep it. A rotation by a release without passwords leaves the envelope
under the old key; the next pass on a current client drops it and says so
(`PasswordChange::DroppedAfterRotation`).

A rotation reaches every target or does not start: a target whose settings
will not open stops it before the first touch, since one skipped keeps the
old key readable there. An object that opens under neither key does not stop
it (`ResealOutcome.unreadable`): nobody could read it before either, and one
corrupt record otherwise blocked every rotation and resume for good. The KEK
envelope is the exception and still fails it.

The staged key is sealed under the old DEK, so any enrolled key can resume,
and kept outside the silo folder (`staged/<id>.dek` under the work base):
the folder's `master.dek.enc.next` only names it. In the folder, or in a
synced folder's history of it, it would give the new key to whoever still
holds the old one, which is who a rotation is for. A rotation staged by core
1.9 or earlier has the key in the folder and is still resumed from there,
but anyone who held the old key and could write the folder could have put
their own key there (`staged_by_earlier_release`). So the client finishes
it and at once rotates again, to a key made on the spot.
The price: a rotation finishes only on the computer that started it.

The order is forced: the staged key is durable on disk before any object in
storage is re-sealed, because an object under a key that existed only in
memory is one nothing opens. Going backwards is never attempted; a second
rotation cannot be staged over a pending one. A device that was not kept in
the rotation is detected on its next pass, before it pushes: the published
KEK envelope only opens under the current DEK, and `kek_envelope_state` turns
that into `needs_rejoin`. Without that gate, the stale device pushed records
nobody could read and overwrote the rotated KEK envelope with its own.

That device is set up again where it is (`flows::rejoin_in_place`), with a
current key or the recovery code, and keeps what it had not sent, as a
rebuild does: `unsent_before_rejoin` reads its unsent records and the content
only it holds and seals its state; the new silo is made beside the old one,
the content and the activity-log queue copied in, the records written again
under the new identity, and only then do the folders trade places, so a stop
before leaves the old silo whole and one after the new one. The content KEK
does not change with a rotation, so content sealed before opens after. Storage
that now holds another silo reads to the pass the same way, so the rejoin
refuses a join of another silo before it touches anything. Before
core 1.15.0 the apps said to remove the silo and set it up again, which lost
every change made offline since the key was replaced.

The same check answers a second question, because that envelope alone cannot
tell a rotation from someone putting an old copy of it back. The reseal works
through `ops/` and `snapshots/` and writes `keys/content.kek` last, so an
envelope under a newer key always has records under that key beside it. A
device that cannot open the envelope therefore reads the newest records: when
they open under its own key, no rotation happened and the object was replaced
(`KekState::Replaced`), reported as storage having been written to rather
than as `needs_rejoin`. Rejoining reads the same object, so the old answer
sent a whole fleet round a loop with no way out.

When the newest records do not open either, or there are none, the answer is
`Rotated` only if the proof a rotation leaves first opens under the device's
key (`keys/rotated/<fingerprint>.sealed`, sealed under the retired key; see
FORMATS.md). Otherwise it is `RotatedUnproven`, decided like a rotation and
reported with `rotation_unproven`: a release before core 1.10.0 rotates
without a proof, and garbage written over the envelope and the newest record
needs no key at all, so the screen has to name both. The join flows say the
same things (`flows::kek_refusal`).

A join whose credential opens a key the proof names gets as far as the open
and stops there (`RecoveryJoin::retired_by_rotation`). A rotation that
stopped part way leaves exactly that, and so does storage put back from an
older copy by someone who still holds the old key, who would then read all
the joined device adds. Only the user can tell, so the client asks rather
than refuses. Whoever can write storage can also delete the proof, so this
catches a careless rollback, not every one.

With several copies, every copy that answers is asked and the gravest answer
decides (rotated, then replaced, then current): a copy that missed a rotation
still says current, and letting the first answer decide pushed its stale
envelope over the rotated one. A copy whose answer cannot be read is left
out of the pass, not only of the vote: a fault that passed before the pull
let a device on a retired key read records it cannot open, as unreadable
rather than as a reason to rejoin. Never-delete copies vote only on a silo that
has no working copy: a rotation leaves them on the old key, so a device on
the new key reads them as rotated, and letting them decide sent it to rejoin
in a loop, or whenever the working copy was unplugged. Such a copy, one that
reads as rotated beside working copies, is retired: the pass leaves it out
with `RETIRED_COPY` as its status and does not count it as a copy to reach.
Counting it held the inbox, the sweep and compaction for as long as it stayed
configured, since it can never be reached under the new key. The retirement is
kept in `vault_meta` (`target:<id>:retired`) and cleared when the copy next
reads as current, so a pass that does not reach it still leaves it out of
`required`, the copies a record or a blob has to reach before it counts as
backed up (`settle_delivery_among`, `settle_blob_delivery_among`).

A working copy can miss a rotation the same way: one only this device lists,
or a drive that was unplugged while another device rotated. To a device the
rotation kept, it reads as rotated, and voting it sent the device to rejoin,
which reseals nothing on that copy, so the loop never ended. It is told apart
from a device whose own key was retired by age. When working copies disagree,
the newest record this device can open on a current copy is compared with the
newest record a rotated-looking copy lists: older means that copy stopped
before the rotation, and it is left out with `MISSED_ROTATION` as its status;
newer means another device rotated after everything this one wrote, and the
gravest answer still sends this device to rejoin. Only records that open
under their own name count on the current side, so a name planted in
storage, or a genuine record copied under a newer name, cannot tip the
answer towards pushing on a retired key; a name planted on the rotated side
only makes it more careful. The witnesses `kek_envelope_state` reads are
held to the same rule.

### The unlock password

From core 1.12 a silo may have an unlock password, with the rights of a key,
and may have it and the recovery code alone, with no key at all. The
envelope is published to the root of storage (`unlock-password.env`), which
no release lists, so an older client never meets it. FORMATS.md has the
format and the tests on older releases.

- The flows are in `silentsilo_app::flows` so the desktop and the phones do
  the same thing: `set_unlock_password`, `remove_unlock_password`,
  `open_with_password`, `password_join_begin`, `check_password`.
- "A key opens the silo here" is `flows::key_opens_here`: a key usable on
  this platform, enrolled or unlocked with on this device, holding an
  envelope. A key that only came down from storage (another phone's, or one
  a join brought) does not count until it unlocks this device.
- On a silo no key opens here, setting or adopting a password puts
  `master.dek.enc` under it and retires the device secret
  (`guard_with_password`), as a first key does. The pass does it again
  whenever `master.dek.enc` is not the password's
  (`password_guard_missing`), so a set that stopped half way is finished.
  A key, once enrolled, takes `master.dek.enc` over as before.
- Removing the password is refused while no key opens the silo here: a silo
  keeps a key or a password on top of the recovery code. The app's answer
  (`key_usable_here`) and `key_opens_here` both have to say yes. Removal
  writes a dated marker on every copy
  (`keys/revoked/unlock-password.sealed`), so a device that has not heard
  drops its copy at its next pass. A device no key opens keeps its copy,
  stops publishing it and says so (`PasswordChange::KeptAfterRemoval`).
- A silo with a password takes the keys other devices add even without a
  keys file, starting from an empty list, and follows a key removed
  elsewhere even when it was this device's last: the password stays a way
  in (`reconcile_key_envelopes_with`). Only for markers that carry a proof
  under the current vault key, though: the content key they are sealed
  under never rotates, and a forged set would swap every key for a typed
  password. A device that follows a marker without a proof (one that is not
  its last key) marks the tombstone `followed` and never writes that marker
  back with its own proof; before 1.14 it did, and a forged marker for the
  phone's only key came out proven from the laptop that followed it.
  "A password here" is an envelope in the silo folder that passes
  its tags, so one planted there counts for nothing. An empty keys file is
  never written; it reads as broken. One that cannot be read is left alone,
  not taken for empty.
- A session opened with a key that a removal from storage takes in this pass
  gets `SyncReport::opened_key_removed`, and the client locks the silo. A
  removal made here is a tombstone before the pass and is not reported: the
  user just proved they are there. Nor is a session the password or the
  recovery code opened. A device that has not synced still opens with the
  removed key once; the pass after that unlock is where it learns, since
  opening offline is the point.
- The pass settles the password after the recovery code and before the
  records, and publishes it after them. Nothing there fails the pass: a copy
  that refuses the envelope still takes the records.
- Only an envelope carrying `auth_dek`, which only a holder of the current
  vault key can make, is adopted, joined with or opened with, the copy in
  the silo folder included, and its tags are checked before a session
  opens. A locked device that tries the copy in storage
  (`open_with_stored_password`) takes it only when it is newer than its own
  and no removal marker on that store covers it.
- Dates: an envelope dated more than 13 hours ahead is not adopted or joined
  with; one dated ahead but within 30 days (`HOLD_AHEAD_SECS`) is not written
  over either, since a device whose clock is behind sees every later change
  that way. A removal marker dated ahead is not followed, and the envelope it
  would cover is not published again.
- A key change on a silo the password opens here must carry the password
  (`commit_rotation_with` refuses otherwise, and
  `commit_rotation_with_password` refuses to drop it): after it, only the
  recovery code would open the silo here.
- On an organisation's silo a password needs the touch of one of its keys
  (`Authority::Organisation`): it is a way in the organisation did not hand
  out.

How a session was opened is `silentsilo_app::Unlocked`, kept in `AppState`
and reset on every open (`forget_unlocked`, public for a host that keeps its
own sessions). A session the password opened on a device with no usable key
asks for the password typed again even when the file holding it is gone. `confirmation_for` decides what a lasting change
asks for: a device with a usable key asks for the key, whatever opened the
session, since a typed password is something a keylogger can replay; a
device without one asks for the password typed again; the recovery code
asks for nothing, as before, since it is what someone who lost every key
has. The phone's two minutes after an unlock are `within_grace`, with the
app's own grace (none on the desktop).

## Data at rest

Three distinct places, and the boundary between them is a security
property:

- **The silo folder** (user-chosen, portable, safe in a synced directory):
  only ciphertext. `vault.db.enc` and `.bak` (the index, sealed under the
  DEK), `vault.db.enc.next` (mid-rotation only), `blobs/*.sslo`,
  `vault.salt`, `master.dek.enc`, `keys/` (fido.json, recovery.json).
  Every irreplaceable file here is written atomically, temp then sync then
  rename (`workdir::write_private`), and a blob is synced to disk before the
  import returns: the record naming it can reach the bucket within seconds,
  and a truncated key file or a hollow blob after a power cut is a lockout
  or a permanently unopenable file.
- **The local secrets** (outside the folder): device credentials, storage
  settings and the silo list. Kept in the OS keyring where there is one,
  else in files. On Windows those files are DPAPI-wrapped; elsewhere a client
  may register a `LocalProtector` (Android: a Keystore key, iPhone: a
  Keychain key). A protector that fails refuses the write. Without one, a
  secret goes to a plaintext file (0600) only after the user agreed
  (`allow_unprotected_secrets`); until then the save fails with
  `VaultError::SecretsUnprotected` (`err.secrets_unprotected`), which the app
  turns into that question. On an iPhone the keychain entries are "this
  device only" (`keychain.rs`). The device secret is emptied once a key is
  enrolled (`retire_device_secret`), the record kept, and so is it on a
  join that saves a published key's envelope. A client saves the
  credentials before `recovery_join_provision`, never after.
  Backup targets of a kind core 1.7.2 does not know live in
  `targets.more.config.json`, never in the list or the single slot an older
  release reads (FORMATS.md). Test runs use the keyring service
  `com.silentsilo.test`, never the app's (`keychain::service`).
  The refresh token of each OneDrive, Dropbox or Google Drive target is kept
  the same way, under `cloud-token:<target id>` (FORMATS.md). The access
  token is never stored.
- **The machine workdir** (keyed by silo path, outside the folder): the
  working copy `vault.sqlcipher` with its WAL, ciphered by SQLCipher under a
  random page key, that key sealed under the DEK as `vault.key` (and
  `vault.key.next` mid-rotation), and decrypted files the user opened
  (`open/`, random names, EFS-encrypted on Windows; CRYPTO.md, "Files opened
  in another application"). A lock and the sweeps shred the plaintext
  (`workdir::shred_file`: overwritten, then deleted) and keep the ciphered
  copy and its key (`workdir::KEPT_ACROSS_LOCKS`); the next unlock reuses the
  copy while it still stands for `vault.db.enc`, and exports a fresh one
  otherwise. Only removing the silo deletes the copy. Unlock and snapshots
  move the decrypted index through memory only (CRYPTO.md, "Local
  metadata"). Beside it, kept across locks, the cache
  directory: `cache.db` (blob bookkeeping), and the protected folders'
  list and import ledger (`protected.enc`, `protected.sqlcipher` and its
  key `protected.key`), which between them name every mirrored file by its
  full local path and are therefore encrypted, under the content KEK so a
  rotation cannot strand them. Nothing here may ever land in the silo folder.
  The folder holding every silo's scratch (`open/`) is excluded from Time
  Machine and iPhone backups (`workdir::exclude_from_backup`). A pending
  rotation's staged key sits under `staged/`, kept across locks and sweeps.
- **The bucket** (per target): `vault.json` (the only plaintext object, one
  random UUID), `ops/`, `blobs/`, `snapshots/`, `keys/*.env`,
  `keys/content.kek`, `recovery.env`. Layout and versions are FORMATS.md's
  jurisdiction.

Object keys sort meaningfully: op keys are
`ops/{lamport:020}-{device_id}-{op_id}.op`, so a plain listing is already in
apply order and both the Lamport value and the op id can be read without
downloading. Snapshot keys are the zero-padded horizon. Only `blobs/` keys
are immutable-by-key; everything else may be rewritten in place (rotation
re-seals, envelopes re-wrap), which is why seeding size-skips blobs alone.
The app seeds with `seed_target_checked`: records, snapshots and the KEK
envelope are copied only when they open under the current key, and key
envelopes and the manifest only where the destination has none, so an
append-only copy that missed a rotation cannot undo it on another target.
Key envelopes go only for keys this device holds as in use: a never-delete
copy keeps the envelope of a removed key, and nothing would delete it from
the copy it was seeded into. The pass after the seed publishes every key this
device knows. Names the source lists that this app could not have written
(`is_safe_key`) are never copied, and SFTP and WebDAV refuse them outright:
on a server with real paths, `blobs/../..` from one copy would otherwise be
written outside the silo of another.

Keys taken in from storage are unconfirmed until this device unlocks with
one (`confirm_key`), and only confirmed keys this device can use count when
deciding whether a set of revocation markers may be followed. The markers
are sealed under the content KEK, which never rotates, so a former holder
could otherwise plant one envelope, mark every real key and leave each
device with only the planted one. Tombstones of removed keys are kept for
the same reason: dropped, the key came back when its envelope was put back
and its marker deleted.

## The operation log

State is a pure function of the record set. The total order is
`(lamport, device_id, op_id)`; replay sorts, so arrival order is
irrelevant. Alongside the Lamport value every record carries `seq` and
`prev`: a per-device hash chain that makes silently dropped or replaced
records detectable (`verify_chains`; see the gotchas for why it is not
wired). `emit` runs local changes through the same `apply_op` as remote
ones, inside one transaction with the Lamport reservation and the log row,
so the write path cannot drift from the replay path and a crash cannot
leave an effect without its record.

`replay` takes one transaction for the whole batch, with a savepoint around
each record. A record still stands or falls on its own, and everything
applied before a record this build refuses is committed before the refusal
goes up, so a device keeps what it could read rather than meeting the same
wall from further back every pass. When the caller already holds a
transaction, that one decides, and each record and each `emit` still gets a
savepoint inside it: a rebuild that keeps this device's unsent changes
carries on past one that fails, and without the savepoint it committed half
of it. A failure that rolls the caller's whole transaction back (a full
disk) stops the batch rather than carry on in autocommit.

An object that does not open with the silo's key holds back everything at
or above it for a week from the first pass that met it (dated in
`vault_meta`, `UNOPENED_HOLD_SECS`), then no longer. The week also runs per
copy: from the first pass that met one there without a pass free of them
since, so a new name every few days does not hold changes back for good. Anyone with write access
to storage can put one at a low number, and holding for good stopped
incoming changes for good; a week leaves an interrupted upload or a damaged
record time to be sent again or repaired. One that opens and is no record at
all (the KEK envelope or a snapshot copied there) counts the same way: anyone
who can write to storage can copy one. One that opens and still cannot be
used (a newer build's, or a Lamport value at or above `LAMPORT_CEILING`,
2^53) holds back for as long as it is there. The ceiling itself counts: the
clock would sit on the last number and refuse every later change, so
`observe_lamport` never follows a value that high either (core 1.13). That
includes a record naming an operation this build does not know and may not
skip: replay refuses it, and before the pass held it back that refusal failed the whole pass on every pass,
with nothing marked delivered and no inbox import. The report says
`needs_update`. Either kind keeps the pass from compacting and sweeping, since
the device's view of the silo is then short.

Name resolution is the subtle part. Uniqueness is per folder,
case-insensitive and Unicode-composed (`names::fold`). The `name_claims`
table records which operation claimed which name; ranks within a claim
group assign `name`, `name (2)`, and so on, as a pure function of the
record set. A suffixed name that another entry in the folder asked for
outright is skipped, so `report (2).pdf` given to a second `report.pdf`
never meets a file really called that. Subtree queries use `GLOB`, not
`LIKE`: `LIKE` folds ASCII case and would treat `x (2)` and `X (2)` as one
subtree. Typed names are validated (`names::check`) and NFC-composed at
the boundary; replayed names are repaired (`names::sanitize`) because a
record can never be refused. A direction override or isolate (U+202A to
U+202E, U+2066 to U+2069) becomes `_` there, so a name cannot make an
`.exe` read as a `.pdf`; plain direction marks stay. A snapshot's names go
through the same repair on restore, and its folder paths are rebuilt from
them: the snapshot is sealed under a key every former member had. Concurrent edits of one file resolve by total
order, with the loser preserved as a deterministic conflict copy (id
derived from the losing record via UUIDv5, carrying the losing content's
wrapped key).

## Compaction

A snapshot at a chosen Lamport horizon stands in for every record at or
below it. `choose_horizon` keeps a time margin (30 days, from untrusted
timestamps) and a count margin (500 records, which holds when a clock
lies), never splits a Lamport value, and only the device that has just
synced everything may compact. Order, one way only: capture, publish the
snapshot to every target, read it back and refuse to prune unless the bytes
in storage are the bytes written (it is about to become the only copy of
everything below the horizon), delete covered ops from targets that allow
it. "Covered" means held in this device's log or named by
the listing its pass already read (`sync::Covered`): a record a device
back from a long time offline pushed under the horizon after that listing
is in no snapshot, so it is kept, and while one is there compaction waits
for the next pass to fetch it (`uncovered_below`). Then prune locally (unpushed records are never dropped and are reported as
stranded). A snapshot is captured from this device's base plus its log,
never from the log alone: after a rebuild or an earlier compaction the log
starts at the base, and a snapshot of the log alone left out everything
below it. A device that falls below the horizon gets `needs_rebuild` and
comes back via the snapshot with a fresh device id, because its old chain
positions died with the log. Append-only targets keep their whole log and
still receive the snapshot, which is what a joining device replays from.

Whether a device is behind is judged against the lowest horizon across the
targets that answer. A target below the highest horizon counts only when its
records reach that horizon: a drive left in a drawer since before the others
were compacted has a low horizon because it is stale, and it does not hold
what they pruned. A folder target whose root is gone (an unplugged drive)
is `Unreachable` for every call, never an empty listing and never a write
that recreates the root and fills it as a new copy; a missing prefix under
an existing root is still an empty listing. WebDAV and SFTP do the same for
their base folder (a share renamed, a disk the server no longer mounts) on
listings and writes. Only `check`, which runs while the user adds or tests
the place, creates the root.

The received mark alone cannot see one case. A device that wrote offline for
a month sends records whose Lamport values the others passed long ago; they
are older than the policy's month by their own clock, so the first
compaction folds them in and prunes them, possibly in the same pass that
sent them. A device whose mark is above the horizon then never fetches them
and never counts as behind. So once per new horizon each device replays its
own log to that horizon (`vfs::state_at`) and holds it against the snapshot
(`vfs::holds_more`): anything the snapshot has that it lacks, or has
differently, sends it to rebuild. That check runs when any copy's horizon
is above this device's base, not only the lowest: with devices on
different copies, a copy with no snapshot holds the lowest horizon at zero
because its own devices' records reach past the others' horizon, yet it
never had what a device writing only to the compacted copy sent just before
compacting (core 1.15.0; before, such a change was lost for good on the
device that wrote to both). Only that direction counts, so a snapshot
short of state, as 1.6.1 published after a rebuild, is not rebuilt from. The
horizon that agreed is kept as `snapshot_checked_through`. When no target answers, the pass marks each
one failed and backs off instead of stopping with an error.

## Blob lifecycle

```mermaid
stateDiagram-v2
    [*] --> LocalOnly: import (encrypt_file, record_blob_present)
    LocalOnly --> Delivered: put_from_file per target, record_blob_delivered
    Delivered --> Synced: settle_blob_delivery (every target still taking content has it)
    Synced --> Evicted: cache limit (LRU, never full-copy silos, never unsynced)
    Evicted --> LocalOnly: fetch_blob on open/export (from any copy)
    Synced --> Candidate: sweep sees it unreferenced
    Candidate --> Deleted: still unreferenced on a later sweep, 30 days on
    Candidate --> Synced: a record referencing it arrives
    Deleted --> Synced: a row points at it and a device holds it (restored)
```

The referenced set is `files.blob_id` (trash included, a restore needs the
bytes) plus password attachment blobs parsed out of the decrypted entries,
because attachments have no row anywhere; the sealed entry is their only
reference (`Vfs::referenced_blobs_with_attachments`). Entries in the password
trash count too, so a restore within its 30 days brings the attachments back. Purge and attachment
removal clean the local cache only, and a purge leaves content no copy holds
yet until a push has sent it (`files::release_purged_blobs`): a device that
has not seen the purge may keep an edit pointing at it. The pass drops such
content once every copy has it (`drop_delivered_unreferenced`). The bucket
copy is always the sweep's to delete, because the sweep re-asks after the ops have converged, and a
row written concurrently on another device may still need the bytes. All
transfers stream through disk (`put_from_file`/`get_to_file`); nothing
holds a whole blob in memory.

A blob is written under `<id>.sslo.part`, flushed to disk and renamed when
whole, both by an import (`encrypt_stream`) and by a download (`fetch_blob`),
so nothing reads a half-written file as stored content; before core 1.15.0
a download was renamed unflushed, and a power cut left zeros under the name.
A cached blob that will not decrypt is fetched again from a copy, which
replaces it only once whole and checked (`files::decrypt_to_file`), so a
cache that is the content's only home is never thrown away. A download, and a seed before it
writes, also checks the header names that blob (`check_blob_header`): other
bytes under its name never reach the cache, where they would be opened and
sent to the copies that lack it, and the next copy is tried. A header of a
version this build does not know passes. A push that finds the blob on a
copy at another size than its own sends it again; a size of 0 is a server
that did not say. A WebDAV HEAD without Content-Length asks a depth-0
PROPFIND for the size, so an upload cut short reads as short. A `.part` older than a day is what a
closed app left behind, and opening the silo deletes it
(`cache_store::sweep_partial_blobs`). The day is for another process that
opens the silo while the app is still writing one: AutoFill on a phone.

Every backend also answers the same two transfers with a byte count as it
goes: `put_from_file_reporting` and `get_to_file_reporting` take a callback
that receives the bytes moved since the last call and answers whether to
carry on. A `ControlFlow::Break` stops the transfer and the call returns
`StoreError::Cancelled`, which `SyncError` carries through as `Cancelled`.
The default implementations move the whole file and report it once at the
end, so a backend that has not been taught to stream still answers. That is
what lets a seed put a number on one large blob instead of a counter that
sits still for minutes, and what lets Stop land inside an object rather than
after it.

An ordinary pass says the same thing: `push_blobs_reporting` names each blob
before it looks at it, then reports how much of it has gone up, at most every
250 ms, ending with all of it. The pacing is the point as much as the number:
a client turns each report into an event, and a gigabyte at 512 KiB a report
would be two thousand of them. Nothing stops a pass inside a blob, because no
client has a stop for a pass to answer; that callback always says carry on,
and a cancel would be one argument on the call.

The sweep keeps a candidate for 30 days after this device first saw it
unreferenced (`snapshot::gc_first_seen`). Graces count by the sweep's
clock (`snapshot::sweep_clock`), the wall clock never earlier than the
previous sweep of that copy and at most two days past it: a device clock
that jumps a month ahead would otherwise end every grace at once. A move records the file again over
the content its device holds, and a device that has not synced for days can
make one on top of an edit or a purge it has not received: without the grace
the others had already deleted that content. The same listing puts back
content a row here points at and the target lacks, from the local cache or
another copy (`sync::restore_missing_blobs`), at most 100 a sweep. Content
no copy had on an earlier sweep (`blob_absent`) goes after the rest, the
one asked longest ago first: taken in id order, lost content took the same
share every day and content that could come back never did. A 1.0.0 device
sweeps after two sightings and has no row for some content this build keeps
(below), so beside one the content goes and comes back until it updates.

A never-delete copy is swept the same way and nothing is deleted there: the
listing puts back what it lost and copies the earlier versions it lacks. No
grace is counted there either, so a copy set back to ordinary deletes
nothing at once: what it kept waits the whole grace from then.

Content a file references that the listing does not name is no longer
counted as delivered there (`forget_lost_blobs`): this device keeps its copy
out of eviction and the next push sends it. A sweep that used its whole
share (100 put back, 200 versions copied or deleted) with more waiting runs
again on the next pass instead of the next day, and what is still missing
is recorded per copy (`snapshot::copy_missing`) for the app to show the
copy as behind.
Content is noted as found nowhere (`blob_absent`) only when every copy was
reached that pass; the rest is tried in an order that changes every day
(`restore_order`), so lost content cannot hold the share for good when it
cannot be noted.

A copy emptied at the provider, or removed and added back at the same place,
is found by its records: those this device noted as held there and the
listing no longer names (`delivered_but_unlisted`). They are sent again on
the next pass, and with them this device forgets which content it held
there (`forget_blob_deliveries`) and makes the copy's sweep due
(`snapshot::sweep_now`), so content comes back on the next pass rather than
the next day.

### Earlier versions

An edit leaves the old content unreferenced, and the sweep above deletes it
from `blobs/` after its grace. Before that, the same sweep copies it to
`versions/<blob id>.sslo` on every copy that allows deletes. The sweep is
daily, and due again an hour after the last one when an edit has left an
earlier version since (`snapshot::sweep_due_or_edited`, compared with the
newest edit recorded at that sweep): a version reaches every copy within
the hour rather than living on the editing device alone until the next day
(`keep_earlier_versions` in `silentsilo-app`, `silentsilo_sync::versions`):
the same bytes under the same id, so the header and the key in that
version's record still open it. Nothing about a version is new state: which
content a file held, when and from which device, is `content_versions`,
which survives compaction for edited files.

- What to keep is a pure function of the record set and the policy: each
  file's newest earlier contents, as many as the silo's count (10 by default,
  `VERSIONS_KEPT`; one of `VERSIONS_KEPT_CHOICES`), never one still
  referenced (a conflict copy), and none written before the silo's age limit
  when it has one. An
  edit made on a device of an older release is kept the same way, by the
  first device of this release whose sweep sees its record.
- The copy comes from this device's cache when it holds the blob, else from
  `blobs/` on that copy (`ObjectStore::copy`: in place on S3, WebDAV and a
  folder, through this device elsewhere), else from another copy's
  `versions/` or `blobs/`, through this device (`keep_versions_from`). The
  last one is how a copy added after the device let go of its earlier
  contents gets them; a fetched object whose header names another blob is
  not written. Content gone from all of them is reported unavailable, not
  invented.
  Copies go newest first, at most 200 a sweep: an upgraded silo has many
  versions an older release already swept, wanted and in no copy, and tried
  first they would take every sweep's share for good.
- The blob sweep that follows never deletes from `blobs/` a version the
  copy should keep and does not hold under `versions/` yet (a copy that
  failed, one past the sweep's share), and deletes nothing when that set
  could not be worked out: `blobs/` is then its only place.
- A version no longer wanted goes after the blob sweep's grace, counted per
  copy in `version_gc_seen` (local bookkeeping, like `blob_gc_seen`). The
  sweep never deletes a wanted one, never one a file points at again (a
  stale device's record naming an earlier edit), and never touches `blobs/`
  for it. Content a file points at that `blobs/` lacks is fetched and put
  back from `versions/` too (`fetch_blob`, `restore_missing_blobs`).
- The count and the age limit are the silo's, in `versions/policy.sealed`:
  sealed under the content KEK, tagged under a key derived from the vault
  DEK, newest believable one wins across copies and this device's remembered
  one. One that does not check is none, and none means the defaults (10, no
  age limit). A choice set on a device reaches every copy on its next pass. A
  lower count deletes nothing at once: the versions past it wait the grace
  like any other.
- A policy of this kind in a later `version` (`CopyPolicy::Later`) is left on
  the copy, and the sweep deletes no version there while it stands: that
  release may keep more than this one would. A build that read it as none
  would delete down to its own default. It counts only with `later_auth`
  under the current DEK, or whoever once held the content key could stop
  every deletion for good. A copy whose policy cannot be read (an error, not
  an absence) is held the same way for that sweep: it may be one of these.
  An object too large to be a policy is none, or a storage writer could
  hold every copy for good. While a copy is held no grace is counted there,
  so when the hold lifts (a rotation the later release has not caught up
  with) every candidate waits the whole grace from then.
- A policy this device chose with its clock far ahead is dated now, once,
  when next read with the clock right (`local_policy`): every other device
  reads one dated more than a day ahead as none, and the copies went back
  and forth between it and theirs. Dated now, it wins over a choice made
  elsewhere in between; the real order is not known. A choice made while a pass reads the copies is not written
  over by what the pass found.
- The age limit compares each version's date, by the clock of the device
  that wrote it, with the sweeping device's clock. A device whose clock is
  far behind writes versions that look old at once, and one far ahead
  sweeps early; only with a limit set, and only after the grace.
- A version is deleted from `versions/` only when this device's own
  `content_versions` names it: a device that joined from a snapshot an
  older release wrote may lack earlier edits another device still lists.
- A move records the file again under a new id over the content it held, so
  the history follows that content back (`versions::lineage`): the file
  that held a file's first content before it is where it was moved from
  (nothing else gives two files one blob), worked out from the records and,
  for a file a snapshot carried without them, from the file rows. The list,
  the count and the keep set all count the whole line, so a move, or
  emptying the trash after one, loses no version.
- A copy that cannot copy in place stages each version beside the silo
  (`.version-*`, cleared after a day if left), not in the system temp
  folder, which a version of several GB could fill.
- A silo with no backup storage keeps every earlier content in this
  device's cache, since nothing else deletes it there. A list that reads
  empty counts as no storage only a week after a pass last saw one
  (`cache_store::has_storage`): a keyring that answers nothing for a moment
  must not read as "no other device", which prunes there and drops what a
  purge left before it was sent. Once a day the pass
  (`prune_local_versions`, run where it would return early for want of a
  copy) applies the same count and age limit there, with the same grace,
  counted in `version_gc_seen` under the nil target. Only blobs in
  `content_versions` are considered, never a referenced one (a file in the
  trash, a conflict copy, an attachment). With no copy there is no other
  device, so the local record set is the whole view. Storage added later
  takes the versions left, copied from the cache by the first sweep.
- Restoring decrypts the version and seals it again as new content, recorded
  with `ReplaceFileContent` over the current content (`Vfs::replace_content`).
  A restore that cannot be recorded removes what it sealed.
  Reusing the old blob id would make A→B→A read as an edit on stale content
  on every device, and the old id is bound to the old record's AAD.

Why the root, and not `blobs/kept/`: every backend in every release lists
`blobs/` recursively, so an older release would have shown kept versions as
leftover files in its check, and a folder there that a server refused to
list would have failed its whole pass. No release lists the root.

### Destinations: the copies a silo writes to

Each device keeps its own list of copies, and every one of them takes
everything that device writes and relays: records from any device go to
every copy of a device that holds them (`pending_ops_for`). Devices with
different lists stay consistent only while **one copy is common to all of
them**. Without one, a device bridging two islands carries everything
between them, and with the bridge off for longer than the compaction margin
an island can compact over records it never saw. Nothing in a copy can make
that safe, so the app finds it and says so.

- **Marks.** Once a day each device writes `destination/devices/<device
  id>.sealed` to each copy it writes to and reads the others' there
  (`destination::mark_presence`, remembered locally per copy). A mark is
  never copied by a seed or a relay, so it means the device uses the copy.
  `destination::islands` asks whether one copy of this device holds a fresh
  mark (30 days) of every device seen on any of them; a device that left no
  mark (an older release) does not count, so the answer can miss an island
  but never makes one up. The same question without one copy is asked
  before that copy is removed.
- **Role.** Never-delete is a property of the copy for every device:
  `destination/role.sealed` (`never_delete`, `set_at`), sealed under the
  KEK and tagged under the DEK. For deleting content (sweep, compaction,
  versions) a device uses the stricter of it and its own setting (`destination::with_roles` outside a pass,
  `settle_role` in it). A device that joined from a never-delete copy, which
  records it as ordinary, therefore deletes nothing there. What a device
  read is remembered until a newer role that checks says otherwise: a role
  that stops checking after a key rotation is written again under the new
  key, not taken as "ordinary". A copy marked never-delete on a device
  before 1.14 gets the role on that device's first pass. A role in a later
  version counts only with `later_auth`; it and a never-delete role dated
  more than a day ahead read as never-delete and are never written over
  (`set_role` refuses). The key vote after a rotation and the rotation
  itself keep to each device's own role: a shared role there could take
  every working copy out of the vote and bring a retired copy back. So does
  removing a dead recovery or password envelope: the shared role keeps
  content, and a code turned off left on a copy one device keeps never-delete
  would still open for releases that do not read the marker. Roles
  and marks are written only after that vote, and only to copies whose
  content key opens under this device's (`current_key`), so a device on a
  retired key writes nothing; `set_role` refuses the same way. A role set
  here is dated after any role on the copy that checks, however far ahead
  (`role_written_at`), so one written from a clock that is ahead cannot win
  once the clocks agree. The role lives in the copy, so a copy duplicated
  by hand at the provider carries it; a seed never does.
- **Content passed on.** A device whose host relays (the desktop) brings
  down content other devices wrote that one of its copies lacks and another
  holds (`content_arrived_after`: in the order it arrived here, from a
  cursor kept in `relay_cursor`, at most 200 a pass, the rest on the next
  one; by arrival, since a device back from weeks offline writes under
  Lamport stamps below what this one applied; content whose record came
  before it reached any copy is asked again for up to 10 passes,
  `relay_waiting`), and sends
  it on in the next pass, which starts at once: after the records that name
  it, so no copy holds content with no record. A phone leaves it to the
  daily sweep, which also refills `versions/` from another copy
  (`keep_versions_from`).
- **Markers passed on.** The markers for a recovery code turned off and a
  password removed carry, from 1.14, a proof under the vault key
  (`mark_recovery_disabled_by`, `remove_password_by`), and only a proven
  one is copied, as it is, to every copy that lacks it or holds an older one
  (`key_sync::settle_marker`). The content key a marker is sealed with never
  rotates, so an unproven one could come from anyone who once held it, and
  copying it would reach every copy. One that does not open or is dated
  ahead is never written over. Before this, a device on another copy never
  saw them and put its envelope back on every pass. An envelope is deleted
  only on a copy whose own marker covers it: an unproven marker (from 1.12
  or 1.13) acts on its own copy, where every device follows it, and a
  device on another copy alone keeps that copy's envelope rather than
  publishing it again on every pass after a bridge deleted it.
- **Reading the recovery code from storage** takes every copy
  (`stored_recovery_envelopes`, newest first) and refuses an envelope a
  marker on any copy turned off (`recovery_turned_off_since`): a
  never-delete copy keeps the envelope of a code since turned off. A proven
  marker counts whatever this clock says; an unproven one within the usual
  slack. A join with the code (`recovery_join_begin`) checks the same, on
  the copy it joins from.

### The inbox

A device that cannot open the silo sends content to `inbox/`, and an
unlocked device imports it (`silentsilo-sync/src/inbox.rs`, formats in
`FORMATS.md`). The import copies the item into `blobs/` before it records
the file and deletes the item only after. Nothing waiting may live under
`blobs/`: the sweep would delete it after two passes, on any version.

In `silentsilo-app` the import runs after the pull and the content push, and
before housekeeping. An item recorded in one pass leaves a target's inbox in a
later pass, and only when that pass found the target holding every record this
device has: the record is pushed at the start of the pass after the one that
wrote it, and the content is staged in that target's `blobs/` first, so the
item is never gone from storage while the only trace of it is one device's
database. Per target, not per pass: waiting for one pass to reach every
configured target kept every item, and a phone's "waiting" count, in place for
as long as one copy did not answer. An item recorded earlier in the same pass
(the same item in two inboxes) stays. One pass records at most
`INBOX_IMPORT_PER_PASS` items and says `more_to_do` when it left some. An
archive target keeps its items; they are skipped as already known, without
reading their envelopes (`scan_inbox_skipping`). One scan reads at most
`MAX_ENVELOPES_PER_SCAN` envelopes, in listing order so every device reads
the same ones, and counts the rest as left: anyone who can write to
storage can add a million, and each is a GET and a signature check. With more
than one target the importer fetches the content down, so its next push
spreads it to the targets the phone did not send to.

Several unlocked devices import the same items at once, and nothing stops
that. What keeps them agreeing:

- the file id is the item id, and the folders the import creates take ids
  derived from parent and name (`Vfs::ensure_folder_path`), so both devices
  write the same file into the same folder. Random folder ids made a
  "(2)" folder, and each device kept the files in its own. Where that id is
  taken (a trashed or purged folder of that name) the id is derived from the
  item as well, the same on both devices; a fresh id split the items again.
  A device whose base hides the purge reuses the plain id, and replay keeps
  that folder: a creation is dropped only when a purge of its id sorts
  after it (`purged_after`), since a purge never deletes what its author
  did not name. Two imports of one item that still name two folders are
  settled by order: the creation first in the order places the file on
  every device, while no rename has claimed it since;
- content already in `blobs/` at the signed size is not copied again;
- an item another device finished between the listing and the read is
  skipped, not an error that stops the scan;
- before an item leaves the inbox its content is checked in `blobs/` and
  copied again when missing. A device that recorded an item and stayed locked
  for days can find that copy swept by another device, which does not know
  the file yet;
- a sender never sends an item again once its envelope is in the inbox. A
  resend used to seal the same item under a new blob id at the same size
  and overwrite the content, so an import between scan and copy recorded
  bytes whose header named another blob. The import also reads the header
  (`get_prefix`, 82 bytes) before and after the copy and refuses content
  sealed for another item or blob, which covers senders on older builds.

### Repairing a copy

A content check (`verify_against` with `VerifyDepth::Content`) finds what a
copy is missing and what it holds damaged. `repair_from` puts those objects
back from the other copies and from the local blob cache, which keeps blobs
under the same keys and is passed in as a folder store of the silo's root.
Only `ops/` and `blobs/` are repaired: both are written once and never
changed, so a key holds the same bytes on every copy, and putting proven
bytes back cannot undo another device's write. The rules:

- A source proves itself before anything is written: a record opens under
  the silo's key and its name matches the lamport, device and op id inside
  it (a valid record moved under another's name is not taken); a blob
  decrypts whole and matches its id.
- An object on the damaged copy that proves itself by the time the repair
  reaches it is left alone.
- Nothing is deleted, and every write is read back and checked again.
- Never-delete copies are only reported: the caller never passes one as the
  copy to repair. Keys, `content.kek`, `recovery.env`, markers and the
  manifest are never repaired: there "damaged" may be an attack, and each
  has its own rules above.

No format changes and no new activity-log event: the check's report says
what was repaired and from where.

A check reports a record whose name does not match its content as damaged
("holds another record than its name says"), so the repair puts the
genuine record back from a copy that holds it under its own name.

## Sealed objects and their names

A sealed object's AAD is its 5-byte header (`SSEA` and the version), not its
role and not its name. Whoever can write to storage cannot read
or forge one, but can put a real one under another object's name, of the
same kind or of another, and it still opens. Closed without a format change
(decided 8 Oct 2026, `SEAL_VERSION` stays 1): old data stays version 1 for
good, so the readers have to compensate anyway, and a version 2 written next
to 1.4 devices would read to them as a rotation.

**The rule: every reader binds the name to the content itself, and has a
test that moves a real object under a name of its own kind and of another
kind and shows it is rejected or ignored, never applied.** A new kind of
sealed object, or a new reader of an old kind, comes with that test.

| Object | Reader | What binds name to content | Test |
|--------|--------|----------------------------|------|
| `ops/*.op` | `fetch_missing_ops` (pass, join, rebuild, extract) | `op_key(record) == name`, else `misplaced`; another kind does not parse and is `unreadable` | `compaction.rs` `a_record_copied_under_another_name_is_skipped_not_replayed`, `moved_objects.rs` `objects_of_another_kind_under_a_record_name_are_never_applied` |
| `ops/*.op` | `verify_against`, `repair_from` | same comparison; a mismatch is damaged, and a source holding one is not used | `moved_objects.rs` `a_check_names_a_record_moved_under_another_name_and_a_repair_puts_it_right` |
| `ops/*.op` | `kek_envelope_state` witnesses, `newest_readable_lamport` | same comparison; a mismatch is no witness and lifts nothing | `moved_objects.rs` `a_record_copied_under_a_newer_name_is_no_witness` |
| `snapshots/*.snap` | `latest_snapshot`, `verified_snapshot_horizon` | `snapshot.horizon == name`; another kind does not parse and is an error | `compaction.rs` `an_old_snapshot_copied_under_a_higher_name_is_not_believed`, `moved_objects.rs` `objects_of_another_kind_under_a_snapshot_name_are_never_adopted` |
| `keys/content.kek` | `unwrap_kek_bytes`, `kek_envelope_state`, `publish_content_kek_checked` | only a 32-byte key is a KEK; one per silo, so nothing of its kind can move there | `moved_objects.rs` `objects_of_another_kind_at_the_kek_envelope_are_not_a_key` |
| records, snapshots, KEK envelope | `seed_target_checked` | the three checks above before anything is copied | `moved_objects.rs` `a_seed_copies_nothing_that_is_not_what_its_name_says` |
| `keys/revoked/*.sealed` | `is_key_revoked`, `revoked_at`, `revocation_marks`, `reconcile_key_envelopes` | `credential_id == name`, version 1; other KEK-sealed kinds do not parse | `moved_objects.rs` `a_revocation_marker_moved_under_another_keys_name_is_not_honoured`, `objects_of_another_kind_under_a_marker_name_are_not_honoured` |
| `keys/*.env` (wrapped DEK inside) | `fetch_key_envelopes`, joins | the key is read from inside; the wrapped DEK opens only under that key's wrap key | `moved_objects.rs` `a_key_envelope_moved_under_another_keys_name_opens_only_for_its_own_key` |
| `inbox/keys/*.sealed` | `load_inbox_keys` | `key_id == name`, version 1 | `inbox.rs` `an_inbox_key_moved_under_another_name_opens_nothing` |
| `inbox/senders/*.sealed` | `load_senders` | `sender_id == name`, version 1 | `inbox.rs` `a_sender_moved_under_another_name_sends_nothing` |
| `recovery.env`, `keys/recovery.json` | `unwrap_with_code`, `is_authentic` | the wrapped DEK opens only under the code's key; the tag covers it | vault `recovery.rs` `a_security_keys_wrapping_moved_into_the_envelope_opens_nothing` |
| `versions/policy.sealed` | `read_versions_policy`, `settle_policy` | one per silo; `kind` must be `versions-policy` with unknown fields refused, so other KEK-sealed kinds do not parse; `auth` under the DEK covers every field; one that does not check is no policy (the defaults); a later `version` deletes nothing, only with `later_auth` under the DEK; one that cannot be read deletes nothing on that sweep | sync `versions.rs` `another_object_sealed_under_the_kek_moved_there_is_not_a_policy`, `a_policy_that_does_not_check_is_no_policy`, `the_tag_covers_the_count`, `a_policy_from_a_later_release_is_reported_as_such`; app `versions.rs` `a_policy_from_a_later_release_stops_deletions_and_stays` |
| `versions/*.sslo` | `fetch_version_to_file`, `keep_versions` (cached copy), `keep_versions_from` (another copy), seed | the blob header must name the id in the key; the version's key from `content_versions` authenticates the content | sync `versions.rs` `another_blob_under_a_versions_name_is_refused`, `a_cached_file_that_is_not_that_blob_is_not_sent`, `a_version_missing_here_is_filled_from_another_copy_only_if_it_is_that_blob` |
| `destination/role.sealed` | `read_role`, `role_written_at`, `settle_role`, `set_role` | one per copy; `kind` must be `destination-role` with unknown fields refused; `auth` under the DEK covers every field; a later version counts only with `later_auth` | sync `destination.rs` `objects_of_another_kind_moved_under_a_role_or_a_mark_count_for_nothing`, `a_role_under_another_key_or_dated_far_ahead_is_none` |
| `destination/devices/*.sealed` | `read_presence`, `islands` | `device_id == name`; `kind` must be `device-presence`; `auth` under the DEK | sync `destination.rs` `marks_are_read_back_and_a_mark_under_another_name_is_not`, `objects_of_another_kind_moved_under_a_role_or_a_mark_count_for_nothing` |
| `keys/revoked/recovery.sealed`, `keys/revoked/unlock-password.sealed` | `settle_marker`, `marker_proven`, `recovery_turned_off_since` | as the row above for other markers; passed on only with a `proof` under the current DEK | sync `recovery_envelope.rs` `a_marker_without_proof_is_not_passed_on`, `unlock_password.rs` `a_proven_marker_reaches_a_copy_that_holds_an_older_unproven_one` |
| `audit/policy.sealed` | `read_audit_policy`, `settle_audit_policy` | one per silo; other KEK-sealed kinds do not parse and are an error; `auth` under the DEK covers every field | audit `keyring.rs` `a_sealed_object_of_another_kind_is_not_a_policy`, `a_policy_s_tag_checks_under_its_dek_only_and_covers_every_field` |
| `audit/keys/*.json` (wrapped private key inside) | `read_audit_key`, `AuditKey::unwrap_with`, `read_silo_keys` | `key_id == name`; the private key must give the entry's public key | sync `audit_log.rs` `a_log_key_moved_under_another_keys_name_is_refused`, audit `keyring.rs` `a_private_key_moved_under_another_log_keys_entry_is_refused` |
| `audit/<device>/<seq>.seg` (HPKE, not `sealed.rs`) | app `audit_read`, `expire_audit_segments`, extract, fixture | header `device` and `seq` == name; records bind the device in their AAD; from version 2 the tag covers the header and records | app `audit.rs` `a_segment_moved_under_another_name_is_not_taken_for_it`, audit `segment.rs` `a_changed_byte_or_a_moved_segment_does_not_check` |
| backup as a whole | `silentsilo-extract::open` | the readers above | extract `round_trip.rs` `objects_moved_under_other_names_in_a_backup_are_not_taken` |
| `content.kek.enc` (silo folder), the staged key (`master.dek.enc.next`, or from core 1.10 the machine-local file it names) | `load_kek`, `load_staged_dek` | both are 32 bytes under the DEK: each refuses a key equal to the other | vault `rotation.rs` `the_kek_and_the_staged_key_copied_over_each_other_are_refused`, `kek_store.rs` `another_object_sealed_under_the_dek_is_not_taken_as_the_kek` |
| `master.dek.enc` and every DEK wrapping | `unwrap_dek_bytes` | each is under a wrap key of its own | vault `dek_store.rs` `a_wrapping_moved_from_another_place_does_not_open_here` |
| `vault.db.enc` (`.bak`, `.next`), `vault.key` | session open | the image must open as this silo's database, the page key must open the copy; else the shadow copy or a fresh export | vault `session.rs` `a_sealed_object_moved_over_the_snapshot_or_the_page_key_is_not_used` |
| `protected.enc`, `protected.key` (machine cache) | `load_protected`, `load_seen` | the list must decode, the key must open the ledger; neither reads as empty | vault `protected.rs` `the_list_and_the_ledger_key_swapped_are_both_refused` |

Not on the list: the password entry JSON and the wrapped content keys travel
inside records and snapshots, which are sealed whole, so nothing reaches them
alone. `reseal_under_new_key` and the unchecked `seed_target` move bytes
without reading them, and leave the decision to the readers above.

## Recovery matrix

What gets someone out of which hole, all of it built from the same pieces
(`fetch_join_plan` picks snapshot-plus-tail or whole log by asking the
bucket):

| Situation | Way out |
|---|---|
| Lost the security key, machine fine | `vault_unlock_with_recovery` (code, local or bucket envelope) |
| Machine gone entirely | `vault_join_with_recovery`, or a key on a new machine via `vault_join_from_storage` |
| Forgot the unlock password | The recovery code, then set a new password |
| Machine gone, silo has a password | `password_join_begin` on a new machine, with the password |
| Machine gone, project gone | `silentsilo-extract`: files, trash to one side, passwords as CSV, attachments; `--password` for a silo with an unlock password |
| Local index corrupt beyond both snapshots | `vault_repair_from_storage`, offered by the unlock screen, in place, blobs kept |
| Device below the compaction horizon | `vault_rebuild_from_snapshot` (any copy that holds one), fresh device id |
| Device rotated away | `needs_rejoin`: set up again in place with a current credential (`rejoin_in_place`), unsent changes kept |
| Bit rot in a copy | `vault_verify` deep read finds and names it, and `repair_from` puts proven bytes back from another copy or the local cache ("Repairing a copy"). The pass itself does not: `restore_missing_blobs` puts back only objects that are gone: a damaged one has the right key and size, so every pass takes it as present |

## Looks wrong, is deliberate

Read this before "fixing" any of it.

- **A record a copy's listing names counts as delivered there.** The pass
  writes an `op_delivery` row for every local record whose whole object name
  (number, device and id) the fetch listed (`mark_listed_delivered`),
  without reading it. That is the same name the push asks for (`head`)
  before it skips a record, so storage is trusted no further. Without it a
  record that came from storage had no row for the copy it came from, so it
  read as "changes waiting" and the next pass asked the copy for it again.
- **A rotation lists storage once more after the envelope.**
  `reseal_under_new_key` writes the content key envelope last, so a device
  still on the old key keeps pushing until then. Its records are found by
  listing again afterwards and resealed, up to three rounds. A device whose
  key no longer opens the envelope is told `Rotated` whenever the rotation
  proof for its key opens, before the records are asked.
- **A record a copy stops listing is sent to it again.** The other way
  round: a record marked as held by a copy, above that copy's newest
  snapshot, that its listing no longer names (the folder deleted at the
  provider, a record lost there) has its row dropped and goes out on the
  next pass (`delivered_but_unlisted`, `forget_delivered`). Trusted for
  good, a wiped cloud folder was rewritten empty and read as synced, and a
  device joining from it got a silo with holes. The copy's snapshot horizon
  is asked only when something is missing.
- **Passes are per silo, and a key operation holds them all.** Two passes
  over one silo would read the same pending queue and send it twice; two
  silos share nothing a pass writes. A key operation (rotation, a key added
  or removed, a fill) waits for every pass and holds new ones off
  (`try_hold_sync`), because a pass that loaded `fido.json` before the change
  and saved it after put the old envelopes back. While it waits no new pass
  starts, or passes running back to back could keep it waiting for good.
- **A copy that does not answer a `head` fails as a copy.** The content
  push stops at the first transport error and the copy backs off. Counted
  per blob, a dropped connection gave every blob in a backlog a wait of its
  own, up to six hours. A blob the copy refuses (a size limit, a full quota)
  still waits on its own, and `clear_backoff` clears those waits too.
- **Content goes after the pull.** Records go out first, then every copy is
  read, then content goes out within `UPLOAD_BUDGET` (ten minutes; a blob
  already going finishes). Records still reach a copy before their content,
  which is the order that matters: a record whose content is late
  self-corrects, content with no record looks like an orphan. A blob that
  fails, or that no copy gives for a full copy, waits before it is tried
  again (`blob_waits`, in memory: one more attempt after a restart is cheap).
- **A pass that reaches nothing returns `Ok`.** Every copy resting after a
  failure is not an error of this pass, so the report says so with
  `reached: 0` and each copy's `retry_in`. A client must not show that as
  "synced just now". An `Err` is announced too, as a report with `error`
  set, so a screen showing a step hears that the pass ended.
- **The password trash has no table and no record of its own.** It is read
  from the local log (`Vfs::list_password_trash`): an entry whose last record
  is a delete from the last 30 days, with what its last save wrote. A
  restore is an ordinary `UpsertPassword`. A table would make it depend on
  arrival order, and a new record kind would be a format change that 1.10.0
  cannot read. There is no "delete for good": the records stay until
  compaction anyway, so the trash empties itself after 30 days, or sooner
  when compaction drops the records.
- **`verify_chains` is never called.** Wiring it naively false-positives on
  every rebootstrapped device, whose new chain legitimately starts above
  zero from the fetcher's point of view. It waits for a checkpoint design.
  What runs instead is `chain_holes`, after each pass, over the chains that
  pass added to: it lets a chain start anywhere and reports only holes in
  the middle, which compaction (it removes a prefix, since a device's
  Lamport values only grow) and rebuilds never make. A compaction that
  prunes a device's whole chain notes its tip first
  (`keep_own_chain_tip`, in `vault_meta`), and the next record continues
  from it: before core 1.15.0 that device started again at 0 under the same id,
  and every device still holding its old records reported holes on each
  pass. A hole is reported only when the next pass finds it again (the
  holes are kept in `vault_meta` as `chain_holes_seen`, and their chains are
  walked again even if nothing new came from that device): SFTP and WebDAV
  read a directory in pieces, so one listing can name a record and miss the
  one before it, and before core 1.15.0 the app told the user to check
  storage that had lost nothing. They go to the report
  as `chain_holes` and to the warnings. A tail cut off, or the newest
  snapshot deleted before a join, still needs the checkpoint.
- **`derivation` on key envelopes decides more than it looks.** It shipped
  before anything varied, as groundwork for platform authenticators. Three
  are in use: `hmac-secret-v1` (FIDO2), `ecdh-p256-hkdf-sha256-v1` (the
  Secure Enclave on macOS and iOS) and `keystore-aes-256-gcm-v1` (the
  Android Keystore). Every device reads every other device's envelopes, and
  a device skips the ones whose derivation it cannot perform. A new one is
  added to the list, never a change to one already there.
- **Activity segments are tagged under the content KEK, the policy under
  the DEK.** The DEK rotates and the KEK does not, so a key from the DEK
  keeps a former holder out. A segment is never rewritten and must check
  for years, across key changes, so it cannot use one. The policy is
  rewritten and tagged again after a key change. Untagged segments from 1.9
  are still read, and named unproven unless a tagged one vouches for them.
- **Purge does not delete bucket blobs.** The sweep does, two-pass, after
  convergence and a 30-day grace. Deleting at purge time froze "referenced"
  at what one device knew and destroyed content another device still pointed
  at, and so did the sweep without a grace, for a move made on a device that
  had not synced.
- **A pass uploads content it did not create.** The sweep puts back what a
  row points at and storage lost. It never sends content no row here
  references, so emptying the trash is not undone by a device that still
  holds the bytes in its cache.
- **Compaction and the sweep skip a partial pass.** A record held back, an
  unreadable object or a copy that could not be read means this device's
  idea of what is referenced is short, so neither runs. So does a device that
  may be behind a snapshot no copy lets it read (`SNAPSHOT_UNREAD`), with no
  time limit, unlike an unopened record: a sweep on a short view deletes
  content, and waiting only costs space. A device past that horizon compacts
  as usual, and its newer snapshot ends the wait. The same complete
  passes record `received_through` (`vfs::snapshot`), and the horizon check
  compares that, not the highest local Lamport value, which counts this
  device's own offline writes.
- **An opened record under another record's name is skipped.** The name is
  where the order and the horizon filter come from; storage copying a
  genuine record to a later name would otherwise replay it there. Snapshots
  likewise count only when their sealed horizon matches the name.
- **Arrival order decides nothing, across passes too.** `replay` sorts a
  batch, but records reach a device over many passes in whatever order
  storage and other devices deliver them. So the derived state is worked out
  from kept records rather than from what happened to be applied first:
  trash state from every trash and restore record (`trash_events`), a
  file's content and conflict copies from every edit (`content_versions`),
  password edits and renames guarded by total order (`password_order`, the
  claim's own order), purged ids remembered (`purged_ids`), and each purge
  with its place in the order (`purges`). A conflict copy an edit has built
  on is retired unless a record touched it (trash, rename, edit, star); a
  record aimed at a file not here yet waits in `pending_touches` and applies
  when the file appears, and a copy with such a record stands even once
  superseded. Before this a device that retired the copy first dropped the
  record, and a device rebuilt from the log did too.
  `tests/arrival_order.rs` applies records one at a time in random causal
  orders; `silentsilo-app/tests/fleet.rs` runs three devices on one storage.
- **A purge never deletes the root.** The root is never in the trash, so a
  record naming it was written by a key holder to break the silo; replay
  skips it there, as it skips a rename of the root (core 1.13; before, an
  empty silo lost its root and every lookup of the top of the silo failed).
- **A purge never deletes what its author did not name.** Entries another
  device put in a purged folder meanwhile move to the top of the silo, as do
  entries a later record creates there (`purged_ids`). They come out of the
  trash the purged folder put them in, in every order; what was trashed by
  a record of its own stays there. A snapshot says which trashed rows are
  trashed on their own (`own_trash`, FORMATS.md): before core 1.15.0 a
  device rebuilt from one counted every trashed row as its own, kept a
  rescued folder in the trash that every other device showed, and emptying
  its trash then took the folder from all of them. A row out of the trash
  under a folder that is in it was restored on its own after the folder
  went; restoring a snapshot gives it a restore record after the folder's
  trash record, in order of depth (`snapshot::seed_trash`). Before, the
  folder's record took it back to the trash at the next settle on a device
  rebuilt from the snapshot, and on no other. A rebuild writes
  again, on top, only what this device wrote and no copy took
  (`vfs::undelivered_own_ops`, `sync::apply_rebuild`). Not `pushed = 0`: that
  flag waits for every copy still taking records, so beside an unplugged
  drive it is unset on everything, and a rebuild that took it wrote old
  history again as new changes, purged folders included.
- **A purge keeps the edits its author could not have seen.** An edit to a
  purged file made on a device that had not received the purge becomes a
  file of its own at the top of the silo, named as a conflict copy of the
  purged file and holding exactly that content; the purged file stays gone
  (`settle_kept_edits`). What the author had seen: a purge this build writes
  names, for each file, the conflict copy id of every content record it held
  and a marker saying the list is complete (`purge_groups`, `purge_marker`),
  one file's group never split across records. An edit it lists, or one a
  listed edit was written on top of, was seen. A copy it does not list came
  from an edit it never had, so every edit to that copy is unseen. A purge
  without the marker, from an earlier build, is read by the order: its
  author's clock was past every record it had received, so an edit from
  another device at the purge's Lamport value or above was unseen, and one
  below counts as seen. The purging device's own later edits count as seen.
  Every unseen edit is kept, not only the newest, and one purge that missed
  it is enough: the newest edit and the set of purges both change with
  arrival, and a kept file that went away again would take later work on it
  along. What a purge saw only grows as its records arrive, so an edit kept
  while the edit the purge listed (or one written on it) was missing is taken
  back when that arrives, unless a record touched the file it became: trash,
  rename, edit or star (`retire_kept_edit`). A record aimed at a kept file
  not made here yet waits in `pending_touches` and keeps it. A conflict copy
  counts as purged with its file (`copy_origins`).
  The purge leaves the file's `content_versions` in place and records what
  it named in `purges`; the kept file's id derives from the file id and the
  edit's op id (`kept_edit_id`), and its name follows the purged file's last
  name (`purged_names`), so every arrival order and a rebuild give the same
  file. A snapshot carries all of it (`Snapshot::purged`), with the
  versions and copies of every edited file: a device rebuilt from one judges
  a later purge against the same edits as a device that replayed them. A
  1.0.0 device ignores
  the markers and drops the edit; the kept file references the content, so
  the sweep here keeps it and `restore_missing_blobs` puts back what a 1.0.0
  sweep deleted.
- **A move's old row is trashed but not listed.** `move_file` and
  `move_folder` record the entries again under new ids and trash the old
  rows, because 1.0.0 knows no move record. The trash leaves out a file
  whose blob a later content record of another file carries (`MOVED_ON` in
  `vfs/src/ops.rs`; only a move gives two files one blob, every upload
  writes its own), and a folder whose files all moved on, or, when empty,
  whose name a folder created just before its trashing by the same device
  took. A folder holding something trashed on its own stays listed, since
  that is restorable only through it. Worked out when listing, from kept
  records, so arrival order and rebuilds agree; emptying the trash still
  removes the old rows.
- **A large purge is several records.** Readers refuse records over their
  size ceiling, so a purge is split files first, then folders deepest first,
  and each record stands on its own for a 1.0.0 reader.
- **This build writes nothing a 1.0.0 device refuses from what it holds.**
  A 1.0.0 replay stops for good at a record it cannot apply, so the `Vfs`
  authors around 1.0.0's rules with records every version applies
  (`oplog::plan_claim_for_1_0_0`, `touches_after_purge`,
  `purge_groups`). 1.0.0 ranks name groups with no gaps; while no group
  needs a suffix another group asked for, both rankings agree, so a record
  joining a group asks for the name shown where they would not, and asking
  for a taken suffix renames its holders first. Replay keeps a name's
  direction overrides, as every release did: `check` refuses them when
  typed and `without_reordering` drops them on the way to disk or screen,
  never `sanitize`, which would give old and new devices different names
  from the same records. Emptying the trash moves live entries out of
  trashed folders before the purge, a purge names the
  conflict copies it takes along (a copy still out of the trash is recorded
  again under a new id first, as a move is, so emptying the trash never
  takes a file the person kept: `Vfs::keep_live_copies`), and the last entry of each group a purge
  left gaps in is renamed to the name it already asked for, because 1.0.0
  does not rank a group again on purge. The extra renames look redundant
  here and are not. Changes made at once on two devices can still meet on
  1.0.0. `silentsilo-fixture/tests/refused_by_1_0_0.rs` replays random
  histories into a 1.0.0 database; `mixed_fleet.rs` fails when 1.0.0
  refuses a record this build wrote given only what its author held.
- **Emptying the trash names what the person was shown**
  (`Vfs::empty_trash_shown`): what another device trashed while the
  question was open stays, with everything in it. The old place of a move,
  which the trash never lists, still goes, as do the contents of a listed
  folder; a move found from the file rows too (`MOVED_ON`), since a
  snapshot carries no record for a file never edited.
- **The same name is a new version or a new file depending on where it
  comes from.** Adding a file under a name the folder holds records it as
  that file's next version (`add_file`): saving a document again is the
  common case and keeps its history. Content arriving under a name it chose
  itself (a photo just taken, a file another app shared) is a new file under
  a free name (`files::import_new_file`, `Vfs::free_file_name`), and so is a
  second file of the same name in one batch on the desktop.
- **A fill holds one silo** (`AppState::try_hold_silo`): its passes wait,
  the other silos sync. A key operation, which holds every pass, waits for
  the fill.
- **Seeding size-skips only `blobs/`.** Everything else is rewritten in
  place at identical length by rotation, so "same key, same size" would
  skip the one write that matters. Which side is current is decided by the
  key (`seed_target_checked`), not by size or time.
- **A seeded object counts its size once, not twice.** It moves twice, down
  from the source and up to the destination, and `SeedProgress.bytes_total`
  is the size of the silo: each leg credits half the object, and whatever is
  left is credited when the object is done with, skipped and failed ones
  included. So the bar ends where the object count does. Counting the bytes
  that actually cross this machine would show a total twice the size of the
  thing being copied, which is a number nobody can check against their
  storage.
- **A stop on the last progress report still stops.** Whether the final
  chunk falls inside a backend's loop or after it is an accident of that
  backend, and an answer that depends on it would make Stop work on SFTP and
  not on S3. An upload stopped that way leaves the key untouched wherever
  the backend writes through a temporary name (a folder, SFTP) and may leave
  the whole object where it does not (WebDAV, a small S3 PUT). Never a short
  one: the seed re-copies it on the next run either way.
- **S3 uploads any file over 16 MiB in parts**, a sync pass as well as a
  seed. One PUT reports nothing until it ends, cannot be stopped, and S3
  refuses a single PUT over 5 GiB, which capped what a silo could hold at
  that per file. Parts are sequential, and
  a stop or a failure aborts the upload rather than leaving parts that are
  billed and invisible. Below the threshold it stays one PUT, which is every
  record, every snapshot and most blobs.
- **A multipart upload first aborts every unfinished upload of its key.**
  A killed process aborts nothing, and the retry that always follows starts
  a second upload, so the first one's parts would stay billed and invisible
  for good. Another device sending the same key at that moment (two devices
  putting back the same missing blob) loses its upload and retries on a
  later pass; the bytes are the same either way. The daily blob sweep also
  aborts unfinished uploads older than 24 hours under `blobs/`, `snapshots/`
  and `inbox/`, for content deleted before anything retried it. Never
  younger: that may be another device mid-upload. Never from the bucket
  root: another program's uploads may live there. MinIO lists unfinished
  uploads only for a whole key, so there the sweep finds nothing, and MinIO
  expires them itself.
- **S3 HEAD treats 403 as absent.** A prefix-scoped credential gets 403 for
  a missing key; callers use HEAD to decide whether to write, writes are
  idempotent, and a genuinely bad credential fails loudly on PUT.
- **`init_openssl` before every connection.** SQLCipher's vendored OpenSSL
  was built with the build machine's path as OPENSSLDIR and would read
  `openssl.cnf` from there, or from `OPENSSL_CONF`, when SQLite first
  initialises; a config can load a provider library. Every place here that
  opens a connection initialises OpenSSL first with no config
  (`silentsilo-vault/openssl.rs`). A client that opens its own connection has
  to call it too. `tests/openssl_config.rs` proves it in a child process.
- **S3 brings its own HTTP client on Android only.** The SDK's client reads
  root certificates from files, and a phone has none where it looks, so every
  handshake failed. It also takes no custom verifier. On Android `silentsilo-s3`
  hands the SDK a small hyper client (`https.rs`) with the platform verifier
  from `tls.rs`; desktop keeps the SDK's client and native roots. WebDAV uses
  the same `tls::client_config` everywhere. That verifier panics on Android
  until the app calls `init_android_tls`, so it sits behind a readiness check
  that refuses the handshake instead (README, "HTTPS on Android").
- **`SetDeviceLabel` and `AnnounceDevice` are separate ops** so a machine
  re-announcing its hostname can never overwrite a name a person typed.
  Empty label means "no label", deliberately.
- **`settle_delivery([])` marks everything unpushed.** No targets means no
  copy holds anything, and compaction must not prune on the strength of
  copies that no longer exist. Same shape for blobs.
- **`fetch_blob` does not mark the blob evictable** even though it plainly
  came from a target: eviction needs every target to hold it and this call
  knows only one. The next pass settles it.
- **`is_skippable` is a per-variant decision**, carried on the record,
  because it is all an older build has to go on when it meets an operation
  from a newer one. Decoration skips; structure refuses.
- **A listing has a ceiling.** Ten million objects, four folders deep, and
  for S3 ten pages in a row that say "more" and bring nothing
  (`MAX_LISTED`, `MAX_LIST_DEPTH`). Far above any silo; a server that
  answers without end fails the call instead of filling memory.
- **An untagged recovery envelope in the silo folder is refused once the
  silo has had a tagged one.** The silo's database notes the first tagged
  envelope (`recovery_tagged` in `vault_meta`); from then on the pre-1.6
  upgrade path no longer tags what it finds in the folder, which anyone who
  can write the folder (a sync client) could otherwise publish to every
  device. The newest tagged envelope in storage is taken instead.
- **A recovery code turned off elsewhere is said, not just dropped.** The
  marker is sealed under the content KEK, which a rotation keeps, so a
  removed device can write one again after every new code. The pass that
  drops the local code sets `recovery_turned_off` on its report and the
  screen tells the user. A signed marker would stop it but needs a format
  change that older devices would not follow.
- **A purged file is known.** `file_id_known` counts purged ids, so an inbox
  item whose file was purged is never recorded again, and a copy that
  allows it lets the item go.
- **A recovery envelope that is there and does not read is left alone.**
  The push writes its own only after reading what the copy holds: a newer
  code may be what failed to come down.
- **`MAX_OP_BYTES` rejects from the listing**, before download: storage is
  untrusted and an object sized to exhaust memory must never be fetched.
  Same posture as the Argon2 parameter ceiling on `recovery.env`.
  Key envelopes, revocation markers, inbox keys and senders, the manifest,
  the KEK envelope and `recovery.env` get `MAX_SMALL_OBJECT_BYTES` (64 KiB)
  the same way, from the listing or a HEAD. A server that answers the HEAD
  small and the GET huge still gets its bytes read: `ObjectStore::get` has no
  limit.
- **The working copy is not called `vault.db`, and its key sits beside
  it.** An older release after a downgrade decrypts the snapshot over
  anything named `vault.db`, with the ciphered WAL still beside it; under
  its own name the copy is never touched. The page key is sealed under the DEK on
  disk rather than held in memory because a key that dies with the process
  takes the copy with it: a crashed session's changes, and the next unlock's
  reuse. `stage_local_backup` seals it
  under the new DEK too, so a crash after a rotation commits still adopts.
  `commit_rotation` moves it over `vault.key` right away (or deletes
  `vault.key` when there is none), so the retired DEK opens nothing here
  after the commit.
- **The working copy outlives the lock.** Exporting a 12 MB index into a
  fresh SQLCipher copy took 600 ms of every unlock. Reuse is decided by
  fingerprint, not by timestamps: each snapshot write records the BLAKE3 of
  the sealed `vault.db.enc` in the copy (`working_copy_state`), after the
  image was taken, so a recorded fingerprint always means "this copy holds
  that snapshot or more". An unlock reuses the copy only when the file on
  disk matches one (a rotation's staged `.next` included), or when the
  snapshot is damaged and the shadow copy matches. A missing `vault.db.enc`
  is put back from the shadow copy (or a staged snapshot) on unlock, and
  `VaultPaths::exists` and `SiloEntry::is_present` count those too: a sync
  client that removed the snapshot left a silo shown as unplugged. Anything else that wrote
  the snapshot (a rotation elsewhere, a repair, a restored file, another
  release) gets a fresh export. A lock also records `locked`; a copy that has
  it is used as is, with no `quick_check` (130 ms on 12 MB), because the lock
  just read every table through SQLCipher's page HMACs. A copy without it
  never locked, so it is checked and the snapshot catches up, as after a
  crash. The table is dropped from every image, so no release sees it.
  A lock with nothing written since the snapshot keeps it rather than
  sealing it again. "Nothing written" is `total_changes()` plus the schema
  cookie, noted in a TEMP table of the same connection when the snapshot is
  written, exported or adopted. Never a timestamp or the revision, which
  sync writes do not bump; the note dies with the connection it counts.
- **iCloud Drive is a folder, found per platform.** The `icloud` kind holds
  only a folder name; `silentsilo_store::icloud_documents` finds
  SilentSilo's container on this device (the user profile on a Mac and on
  Windows, a locator the iPhone app installs through `set_icloud_locator`,
  since only Swift can ask iOS), and a `FolderStore` works inside it. A file
  only in iCloud is brought down by reading it on macOS 14, iOS 17 and
  Windows (checked on devices). Before
  those, Apple leaves `.<name>.icloud` in its place: the store lists it as
  `<name>`, with the size its property list records, and a read asks for the
  download (`startDownloadingUbiquitousItemAtURL`) and waits up to a minute,
  then answers `err.icloud_downloading` for the next pass to retry. A delete
  removes the placeholder too. The container is never
  created here: a folder made by hand where it should be would not sync and
  would fill as a copy nobody sees, so without it every call is
  `Unreachable`. Android and Linux refuse the kind when it is saved.
- **Cloud targets open through a hook the vault installs.**
  `StoreConfig::open` lives in `silentsilo-store`, which cannot reach the
  keyring, so the three cloud kinds open through `set_cloud_opener`, set by
  `silentsilo_vault::install_cloud()` at startup. A client that never calls
  it refuses those targets with a message instead of opening them without a
  token. One `TokenSource` per target for the life of the process, so a pass
  that opens a store again does not refresh again, and one refresh at a time:
  two transfers must not both spend a refresh token Microsoft rotates.
- **A sign-in's tokens wait in memory until a target adopts them.** The UI
  gets the account to show and an id. The target is built from the account
  that sign-in reached, never from what the UI sent, checked with the pending
  tokens, and only stored under the target id once the list is saved: a
  failed check leaves no token behind. A reconnect must reach the same
  account, or the target would point at an empty folder. A sign-in nobody
  adopts goes when its dialog closes (`cancel_cloud_sign_in`) or when the
  silos lock (`forget_cloud_sign_ins`), and a Dropbox one is revoked then.
  After 30 minutes it is no longer offered and is dropped from memory the
  next time the list is read, without a revocation. Adoption takes it out
  of the list first, so a lock meanwhile cannot revoke what is being
  adopted; a failed adoption puts it back.
- **Adopting a sign-in keeps its token source.** The store that was checked
  with it goes on using the same source, so a rotation from then on is
  written under the target. Each target's source carries a generation, and
  only the current one writes: a pass still holding the source a reconnect
  replaced would otherwise put an older token over the new one, and one
  holding the source of a removed target would write a token back for it.
- **On a phone the code is traded after the app is back.** The browser is
  answered as soon as the redirect arrives, and the exchange waits for the
  `ready` a client passes (`sign_in_when`, `cloud_sign_in_when`); the phone
  passes "the app is on screen again". Android keeps an app off the network
  while another app is in front, and a request made then fails its
  certificate revocation check, after which the platform verifier answers
  "revoked" for that host for about half a minute. The exchange also retries
  a request that never got out, for up to a minute: never one that did,
  since the code may be spent.
- **Only Dropbox sign-ins are revoked on removal.** Google's revocation ends
  the whole grant, every other computer's sign-in to that account included,
  and Microsoft has none for a personal account's token. Removing a target
  forgets its token here either way.
- **Tokens never follow a redirect.** None of the HTTP clients follow one;
  the OneDrive download's 302 is followed by hand with the plain client, and
  upload session addresses (OneDrive, Google) and OneDrive's `nextLink` are
  checked before use. Graph refuses a token on an upload URL anyway.
- **OneDrive is personal accounts only (`consumers`).** `Files.ReadWrite.AppFolder`
  exists only there; a work account would have to grant every file it holds.
  A drive that answers as anything but `personal` is refused.
- **Google Drive may hold two files with one name.** Drive addresses by id,
  and two devices can create the same key or the same folder at once. The
  newest file by (modifiedTime, id) is the object; a writer removes only the
  older copies, a delete removes them all, and a listing names each key once.
  Twin folders are read as one: a read that misses asks Drive again rather
  than trusting the folder cache, because the twin another device made after
  the cache was filled holds files a read must see. The layout is real
  folders, so a folder downloaded from drive.google.com opens with
  `silentsilo-extract` like a local copy.
- **A Google Drive store remembers what it found missing.** Folder paths
  and keys found absent, and folders looked up fresh, are kept for the life
  of the store, which is one sync pass: every new record and blob is asked
  about before it is written, and on an account with several silos the twin
  search found the others' `vault.json` and `recovery.env` every time.
  Another device's write in the meantime is seen by the next pass, as with a
  listing, and a duplicate it leaves is one the rule above settles.
- **Small objects are read in one request where the backend can.**
  `get_small` returns the bytes or says the object is absent, and refuses
  one over the limit unread: the default asks for the size first; OneDrive
  and Dropbox read the download and stop past the limit, Google Drive knows
  the size from its lookup.
- **`probe` is a folder nobody writes.** Asking a provider for the account or
  the silo folders goes through a store built with that placeholder name,
  which keeps one HTTP path per provider instead of two.
- **Recovery codes map O→0, I/L→1, U→V on input.** Crockford's alphabet
  excludes those on output precisely because handwriting confuses them;
  strict parsing would reject correct codes.
- **A retired device secret leaves its record.** `retire_device_secret`
  writes the credentials back with an empty `device_secret` rather than
  deleting them: both apps read "credentials load" as "this silo is set up
  here", and a deleted record sent people to join a silo they had. Opening
  with a key retires it as a side effect (`open_with_fido_wrapped`), which is
  how silos enrolled before core 1.10 lose theirs. The device-secret
  envelope itself stays `master.dek.enc` in the silo folder, where 1.0.0
  looks for it (fixture `working_copy.rs`); with the secret gone, a copy of
  it in a synced history opens nothing.
- **Unsealed secrets need a yes, and nothing else does.** Where a device has
  no keyring and no protector, credentials, storage settings and tokens are
  refused until `allow_unprotected_secrets(true)`; `silos.json` and
  `targets.more.config.json` hold no secret and are written either way. A
  plaintext file an earlier release left keeps being read, so nobody is
  locked out of a silo by the update.
- **Plain `http://` WebDAV only reaches the local network.** Loopback,
  private and link-local addresses, 100.64/10 (Tailscale and other mesh
  VPNs), and names that resolve only locally (no dot, `.local`, `.lan`,
  `.home.arpa`, `.internal`). A redirect is followed only to the same
  scheme, host and port, five at most; any other is an error naming it
  (`err.webdav_redirected`), so neither the password nor the silo goes
  wherever a server points. Errors and `describe()` never show a
  `user:password@` written into the address. The settings screen does not
  either, and saving an address with one in it is refused: the name and
  password have their own fields. A listing descends only into collections
  under the one it asked about, never twice into the same one, and a
  single PROPFIND reply is read up to 256 MB.
- **A folder target does not follow links out of itself.** A symlink or
  junction inside the root is followed only while it resolves inside the
  root, for listing, reading and writing alike, and anything that is not a
  regular file (a FIFO, a device) is not an object. Whoever can write to a
  shared folder could otherwise point a key at the rest of the disk.
  The check is made when the key becomes a path, not on the open handle, so
  a link swapped in between can still redirect one read or write. That is
  accepted: what is read is checked as a blob, opened as an op or parsed
  as a record, so an outside file is refused, and a write puts ciphertext
  under one of this app's names. Closing it would take handle-relative opens on every
  platform.
- **Old rusqlite and russh in `compat/`.** The fixture builds six old core
  tags beside this build in one lockfile. They pin `rusqlite ^0.40`
  (libsqlite3-sys 0.38, and cargo allows one `links = "sqlite3"` per graph)
  and russh releases that pin prereleases of `rsa` exactly. Without the
  stand-ins in `compat/`, wired in by `[patch.crates-io]` for this workspace
  only, the extractor would stay on SQLCipher 4.14 and rsa 0.10.0-rc.18. The
  old tags keep their own rusqlite API on this build's libsqlite3-sys; a
  test that hands one connection to both crosses with
  `silentsilo_fixture::old_sqlite`. The price is that the old tags run on
  this build's SQLite, so `working-copies/` keeps what an earlier SQLCipher
  wrote and `tests/working_copies.rs` opens it. See `compat/README.md`.

## Changing things

The checklist, in order:

1. **Does it touch a persisted format?** The list is in FORMATS.md, and the
   question to answer is what a client on the previous release does with the
   new bytes. Only two answers are acceptable, and they must be true by test:
   it ignores the new thing safely, or it refuses explicitly and tells the
   user to update. Anything else needs a version field first. There is an
   installed base from 1.0.0 onward, so this is never theoretical.
2. **Does it change what replay produces?** Then every device must produce
   the same result from the same records, in any order, and a test proving
   both orders belongs next to the change. The derived tables are dropped and
   rebuilt from the local oplog, which is what makes schema changes free:
   never add an in-place SQLite migration.
3. **Does it touch delivery, eviction, sweeping or compaction?** State the
   invariant it preserves: nothing is marked sent before storage confirms;
   nothing local is dropped unless every copy holds it; nothing in a bucket
   is deleted unless it is covered by a snapshot or unreferenced across two
   sweeps and for 30 days; nothing is put back that no row references.
4. **Run the whole CI sequence locally, from the workspace root**, in the
   order `.github/workflows/ci.yml` runs it. The cargo commands need `--all`
   from the root or they silently skip crates. Add
   `cargo test -p silentsilo-fixture` when replay or formats moved: a fixture
   whose decoded output changes is a break, not a fixture to update.

   Anything touching a storage backend goes through
   `scripts/test-local.ps1`, which brings up MinIO (built from source),
   WebDAV and SFTP (in containers) and runs the same sequence with the endpoints set. Those
   suites skip themselves without an endpoint, so on a developer machine
   they otherwise never run at all. That script sets
   `SILENTSILO_TEST_REQUIRE_BACKENDS`, which turns
   `silentsilo_testkit::skip_or_fail` from a printed line into a failure:
   a suite that skips itself during a run that asked for it is a hole, not
   a note.
5. **Does it read a sealed object?** Sealing does not bind the name, so the
   reader compares the name with what is inside, with a test that moves a
   real object there ("Sealed objects and their names").
6. **Does it change a write the app cannot afford to lose?** Then it belongs
   in `silentsilo-vault/tests/hostile_environment.rs`, which runs each of
   those writes with something holding the destination open and with the temp
   path blocked. A clean temporary directory is not the machine the app runs
   on: the worst defect found so far was a temp-then-rename that a scanner's
   open handle refused, and no test in the suite held anything open.
7. **Does a client have to change with it?** A release here is a tag, and
   `silentsilo/desktop` pins one. Say so in the release notes; the client
   moves its pin deliberately, which is the moment the two are tested
   together.
8. **Does it write a sentence a person reads?** Give it a key:
   `silentsilo_core::coded!("err.name", "English.")`, or
   `coded::coded_with` when it carries values (a crate that does not depend
   on `silentsilo-core` has a three-line local `coded!`). The error stays a
   string with its English first, so logs, tests and older clients read a
   sentence; a client translates by the key after the separator, and the
   desktop's tests fail on a key it has no text for. Rewording the English
   then loses no translation. A test that compares the message compares
   `coded::english(&err)`. These are messages, never stored, so no format
   moves.
9. **Does it date something?** A grace, a sweep, a record's time, a
   policy's date: read `silentsilo_core::clock::now()` (or `unix_secs`,
   `unix_millis`), never `SystemTime::now()`. With the `sim-clock` feature,
   which only `silentsilo-soak` turns on, that clock runs ahead by an
   offset, so the soak covers months of graces in hours; a call that
   bypasses it is a decision the soak never ages. Transport keeps the real
   clock (an S3 signature, a multipart cutoff the server dates, a token's
   expiry). No shipped build has the feature: the extractor is built with
   `-p silentsilo-extract`, which leaves it off.
10. **Update this page and FORMATS.md in the same commit** when behavior they
   describe moves.
