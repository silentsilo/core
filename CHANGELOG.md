# Changelog

Notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version follows
semver, and anything that could stop an existing silo from opening needs a
major version rather than a note.

This repository has its own version line, separate from the desktop
application's. A client pins a tag from here; the tag it pins is what its
release notes should say.

## [1.15.1] - sync and snapshot fixes, S3 on iOS

No format changes.

### Fixed

- After a key rotation, a device still on the old key could read the new
  records as unreadable instead of being sent to rejoin, when the storage
  failed just as the pass checked the key and answered again for the pull.
  Nothing was sent under the old key. A copy whose key state cannot be read
  now sits out the pass and is tried again like one that did not answer.
- A file or folder restored on its own out of a folder in the trash went
  back to the trash on a device rebuilt from a snapshot taken after the
  restore, the next time anything settled that folder, and stayed out on
  every other device. Restoring a snapshot now gives such a row a restore
  record after its folder's trash record. No format change: the snapshot
  already said the row was out of the trash.
- On iOS, S3 storage over HTTPS failed its certificate check: the S3
  client looked for root certificates in files iOS does not have, and found
  none. It now verifies with the platform, as on Android. WebDAV and the
  cloud providers already did.

### Added

- `silentsilo-fido`'s `soft-key` feature, debug builds only: a software
  security key over CTAP2 for the phone's end-to-end tests, which run on an
  emulator with no NFC and no USB port.
- On the iOS simulator, which has no Secure Enclave, the phone key is a
  keychain key under the same Face ID requirement, so the phone's
  end-to-end tests run there. A simulator build cannot be shipped.

## [1.15.0] - durability and in-place rejoin

A snapshot gains an optional field, `own_trash`, left out when nothing is
in the trash. `SNAPSHOT_VERSION` stays 1; earlier releases ignore the field
(`silentsilo-fixture/tests/snapshot_own_trash.rs`). Fixtures `v1.15.0` and
`v1.15.0-compacted`.

### Fixed

- After a power cut, imports the app had reported done could be gone: the
  vault ran `synchronous=NORMAL` in WAL mode, which survives an app crash
  but not a power cut. It now runs `synchronous=FULL`.
- After a power cut, a blob a device had just downloaded could read as
  zeros, and the file would not open there though every copy held it. A
  download is now flushed to disk before it takes its name, and a cached
  blob that will not decrypt is fetched again from a copy.
- With devices on different copies, a change a device sent just before
  compacting the copy they share was lost for good on a device that also
  wrote to a copy with no snapshot: that copy held the lowest horizon at
  zero, so the device never compared its log with the snapshot. The check
  now runs when any copy's horizon is above the device's base.
- A folder or file made offline inside a folder someone else trashed, then
  rescued by that person's purge, stayed in the trash on a device rebuilt
  from a snapshot and came out of it everywhere else; emptying the trash on
  the first then took it from all of them. A snapshot now says which rows
  are in the trash on their own (`own_trash`), and what a rescue takes from
  under a purged folder leaves the trash in every order.
- A device whose own records were all pruned by a compaction started its
  chain again at 0 under the same id, and every device still holding the
  old records reported missing records on each pass. A compaction now
  notes the tip first, and the chain goes on from it.
- On SFTP and WebDAV a pass could report a hole in another device's chain
  that was not there, because a listing taken while that device uploads is
  not a snapshot. A hole is now reported only when the next pass sees it
  too (`chain_holes_seen` in `vault_meta`).

### Added

- `flows::unsent_before_rejoin` and `flows::rejoin_in_place`: a device
  whose key was replaced on another device is set up again where it is,
  with a current key or the recovery code, and keeps the changes and the
  content it had not sent. Before, the apps said to remove the silo and set
  it up again, which lost them.
- `silentsilo_core::clock`, read by every dated decision instead of the
  system clock, and a `sim-clock` feature that runs it ahead by an offset.
  Only `silentsilo-soak` turns it on.
- `silentsilo-soak`: a simulated clock (`--sim-days`, `--day-every`), runs
  resumable across segments (`progress.json`), checks that each file's
  newest earlier versions are on every copy and open, and that no
  unreferenced blob outlives the sweep's grace. Several copies per silo,
  key replacement and rejoin, password changes, and a fault proxy
  (`--faults`) that drops, refuses, cuts and stalls requests to storage.

## [1.14.1] - p521 advisory

No format changed.

### Security

- `p521` 0.14.1, through `russh` (RUSTSEC-2026-0662: private keys could
  leak through the digest signing API, which signs with a P-521 SSH key).
  The extraction tool built from this tag carries the fixed crate.

## [1.14.0] - earlier versions and backup destinations

New objects at the root of a copy, under `versions/` and `destination/`,
which no earlier release lists or seeds. No format version changed.

### Added

- Earlier versions of a file. The daily sweep copies each file's ten newest
  earlier contents to `versions/<blob id>.sslo` before the blob sweep may
  delete them from `blobs/`, and deletes one no longer wanted after the same
  30-day grace (`silentsilo_sync::versions::keep_versions`,
  `silentsilo_vfs::versions::versions_to_keep`). An edit made on an older
  release is kept too, once a device of this one sees it. A copy that
  lacks a version, in the cache and in its own `blobs/`, gets it from
  another copy (`keep_versions_from`), so storage added later holds them too.
- `silentsilo_app::versions`: `list_versions`, `available_versions` (the
  current one and the newest 50 earlier ones that can be opened, each copy
  opened once), `version_available`, `save_version_to` (decrypts one
  version to a file) and `restore_version` (seals it again as new content
  over the current one, through `Vfs::replace_content`).
- A count per silo (3, 5, 10, 20 or 50, 10 by default) and an optional age
  limit, in `versions/policy.sealed`, sealed under the content KEK and tagged
  under the vault DEK; the newest wins across copies, and none means the
  defaults (`set_policy_keep`, `policy_keep`, `set_policy_max_age_days`,
  `policy_max_age_days`). A policy in a later version is left in place and
  stops deletions on that copy. `bytes_held` says what versions take per copy.
- A silo with no backup storage applies the same count and age limit to
  the earlier contents in the device's cache, once a day, after the same
  grace; until now they stayed there for good.
- A seed carries `versions/`, and keeps the destination's policy when it has
  one. `abort_stale_uploads` covers `versions/` on S3.
- `silentsilo-fixture/tests/versions_untouched_by_old.rs`: core 1.0.0,
  1.6.1, 1.10.0, 1.10.4 and 1.11.8 check, compact, sweep and seed a copy with
  `versions/` and leave it byte for byte.
- Activity log codes 39 (an earlier version of a file restored) and 72
  (kept file versions changed).
- A copy's never-delete role for every device, in `destination/role.sealed`
  (`silentsilo_sync::destination`, `silentsilo_app::destination`): a device
  uses the stricter of it and its own setting, so one that joined from a
  never-delete copy deletes nothing there. A role that stops checking after
  a key rotation is written again from what the device remembered. A copy
  marked never-delete before this release gets the role on the first pass.
  `with_roles` and `targets_with_roles` give the role to use outside a pass;
  `set_role` changes it.
- Device marks in `destination/devices/<device id>.sealed`, written once a
  day by each device on each copy it uses, and `islands`, which says when
  devices share no copy with all the others, or would after a copy is
  removed.
- A device whose host relays (`Host::relays_content`) sends content other
  devices wrote on to the copies that lack it in the same pass.
- `stored_recovery_envelopes` and `recovery_turned_off_since`, for reading
  the recovery code from every copy without taking one turned off; joining
  with a turned-off code is refused too (`recovery_join_begin`).
- `save_targets` keeps ordinary copies ahead of never-delete ones: releases
  before desktop 1.9 and phone 1.7 treat the first as the main copy.
- `silentsilo-fixture/tests/versions_untouched_by_old.rs` covers
  `destination/` too.

### Fixed

- A recovery code turned off and a password removed reached only the copies
  of the device that did it. A device on another copy kept its envelope and
  put it back on every pass. Their markers now carry a proof under the vault
  key (`mark_recovery_disabled_by`, `remove_password_by`,
  `remove_unlock_password_by`), and a proven marker is copied to every copy
  that lacks it; one dated ahead or one that does not open is never written
  over.
- Content no copy has no longer holds back the content that can be put back:
  the daily restore took the first 100 missing in id order, every day.
- A copy emptied at the provider, or removed and added back at the same
  place, got its records again but its content only from the daily sweep. It
  now comes back on the next pass, never-delete copies included, which the
  sweep now lists to put back what they lost while deleting nothing.
- Content was noted as found nowhere after a sweep that had not reached
  every copy.

### Fixed (audit, December 2026)

- Versions are copied newest first: old content an earlier release swept,
  wanted and in no copy, took every sweep's share and new versions were
  never copied. The blob sweep no longer deletes from `blobs/` a version not
  yet under `versions/`.
- A version a file points at again is never deleted from `versions/`, and
  `fetch_blob` and `restore_missing_blobs` take content from there.
- A copy whose policy cannot be read deletes no version on that sweep, like
  one with a policy from a later release; that one now needs `later_auth`
  under the vault DEK. No grace is counted while deletions are held, and an
  object too large to be a policy is none. A policy dated far ahead on this device is dated now.
  A choice made during a pass is not written over.
- `save_version_to` no longer deletes the file it would replace when the
  decrypt fails. `restore_version` shreds its plaintext.
- `version_id_from_key` takes only the canonical name; `bytes_held`
  saturates.
- A device that follows a key removal marker without a proof no longer
  writes it back with its own (`followed` on the tombstone): a forged marker
  for one key came out proven and a device the password opens followed it
  for its last key. Since core 1.12.
- The decrypt temp file is created new, after removing whatever stands at
  its name, so a link planted there is not followed.

### Fixed (third audit, December 2026)

- A moved file lost its earlier versions: the list showed only the current
  one, and emptying the trash deleted the rest after the grace. The history
  now follows the content back through every move (`versions::lineage`).
- A device that joined from a snapshot showed the old place of a moved,
  never-edited file in the trash.
- A recovery code turned off or a password removed stayed usable for older
  releases on a copy one device keeps never-delete: dead envelopes go by each
  device's own role again. An unproven marker (1.12, 1.13) deletes envelopes
  only on its own copy, so two devices no longer delete and publish one in
  turn.
- Turning never-delete off deleted at once everything the copy had kept; the
  grace now starts then.
- A provider that lost `blobs/` and kept the records left content marked as
  backed up there, and the cache could let go of the only copy.
- A copy added after the cache let go of content filled at 100 files a day
  and read as up to date; a sweep with work left now runs again on the next
  pass (`snapshot::copy_missing` says how much is missing).
- A list of copies that read empty for a moment counted as a silo without
  storage, which dropped content a purge left before it was sent.
- A device clock a month ahead ended every grace at once
  (`snapshot::sweep_clock`).
- A device whose history lacked an edit (joined from a snapshot an older
  release wrote) deleted that version from `versions/`.
- The relay skipped content written under low Lamport stamps (a device back
  from offline), anything past 200 in a pass, and content whose record it
  read before the upload finished.
- A WebDAV HEAD without Content-Length read as a whole object; the size now
  comes from a PROPFIND.
- A failed restore of a version left its sealed content to be uploaded.
- Versions copied through this device were staged in the system temp folder.
- An earlier version reached `versions/` only at the next daily sweep, up to
  a day later, and until then a copy added after the old content was written
  lacked it: a copy is now swept again an hour after an edit
  (`snapshot::sweep_due_or_edited`).

### Added (third audit, December 2026)

- `files::import_new_file` and `Vfs::free_file_name`, for content that
  arrives under a name of its own (a photo, a shared file): a new file, not a
  version of one that shares the name.
- `Vfs::empty_trash_shown`: empties the trash of what the person was shown.
- `AppState::try_hold_silo`: holds one silo's passes, for a fill.
- `ObjectStore::copies_in_place`.
- Core 1.12.0 and 1.13.0 in `versions_untouched_by_old.rs` and
  `password_on_old_clients.rs`, and `mixed_fleet_v1_13_0.rs`: 1.13 devices
  beside this build through edits, compaction, a never-delete copy, the
  relay and a recovery code turned off.
- The rich fixture carries an earlier version under `versions/`, a versions
  policy, a never-delete destination role and a device mark, and
  `expected-content.txt` lists them as read back; the committed fixtures
  read as before. Committed as the `v1.14.0` pair and its compacted twin,
  the fixtures of this format era.

## [1.13.0] - post-quantum

Two new values in existing formats, both of which every earlier release
refuses by name or skips: the key envelope derivation
`ecdh-p256-hkdf-sha256-v2` and the activity log suite X-Wing. No format
version changed.

### Added

- Touch ID and Face ID keys are enrolled with derivation
  `ecdh-p256-hkdf-sha256-v2`: the P-256 agreement and 32 random bytes kept
  on the device, in the keychain item that already held the point binding.
  Both public points sit in storage, so a large quantum computer could have
  recomputed a v1 wrap key from a copy of it; it cannot recompute v2.
  `silentsilo_fido::enclave` (`DERIVATION_V2`, `wrap_key_v2`,
  `check_binding`), `silentsilo_vault::DERIVATION_ECDH_P256_V2`. Apple builds
  still unlock v1 keys; `StoredFidoCredential::derivation_superseded` names
  them so the client can ask for a new one.
- A personal activity log is sealed with HPKE X-Wing (ML-KEM-768 with
  X25519, suite `0x647a, 0x0001, 0x0002`). A device that trusts its policy
  moves a log still on X25519 to a new X-Wing key at its next sync pass
  (`silentsilo_audit::move_silo_log_to_hybrid`); the queue keeps the old key
  (`Spool::previous_keys`) and the reader opens both. A silo with no copies
  moves when opened (`AppState::start_audit_by_default`), and the pass writes
  the kept keys to a copy that lacks them. An organisation's log stays on
  X25519, since its devices pin the key for good.
- `CRYPTO.md`, "Quantum computers": what a copy of storage taken today gives
  a quantum computer later, object by object.
- `LogEntry::unproven`: an event from a segment nothing proves this silo
  wrote. The CSV export gains an `unproven` column at the end ("yes" or
  empty) and a JSON line an `"unproven": true` key, so these events are
  marked wherever the log is read.
- `Vfs::get_password`: one entry by id, for a check on a single entry.
- `SyncReport::opened_key_removed`: the key this session was opened with
  was removed on another device and this pass took the removal in. The
  client locks the silo. A removal made on this device, or a session the
  password or the recovery code opened, is not reported.

### Changed

- rustls is built with `prefer-post-quantum`, so every TLS client in the
  build offers X25519MLKEM768 first. It was already on through the S3 SDK;
  now it is asked for directly and a test holds it.
- `hpke` is pinned to `=0.14.1`, with a known-answer X-Wing record.
- A `.silopwd` export is sealed with the unlock password's Argon2id
  parameters (256 MiB) instead of the recovery code's (64 MiB), and the
  password in NFC. A reader tries NFC first, then the password as typed,
  which is how earlier releases sealed it. Sizes in the manifest are added
  with overflow checks and the decrypted entries are wiped on an error.

### Fixed

From the December 2026 audit. Each has a test that failed before the fix.

- A recovery envelope dated far ahead no longer wins (H-09). Storage with
  no key could strip an envelope of its tags and date it at the end of
  time, so publishing held the real code back and later codes and a
  "turned off" never reached the other devices. No date past 30 days ahead
  is believed (`RECOVERY_AHEAD_SECS`), a newer stored envelope is kept only
  when tagged (`RecoveryEnvelope::date_is_believable`), at join too, and a
  "turned off" marker is dated at most half a day ahead
  (`silentsilo_sync::recovery_off_date`).
- A record at exactly `LAMPORT_CEILING` is held back like one above it, and
  the clock no longer follows it: before, it sat on the last number and
  refused every later change.
- A purge record naming the root folder is skipped at replay. An empty silo
  used to lose its root.
- S3 `get_prefix` reads the body until it has the prefix and stops, so a
  server that ignores the range no longer streams a whole blob into memory.
- SFTP `delete` also removes the copies an overwrite set aside and failed to
  remove (`<name>.<32 hex>.old`), so a listing cannot bring back a key just
  revoked. Blobs and records are written once and are skipped.
- The activity log queue is created 0700 with files 0600 on Unix.
- Reading the activity log, two copies of one segment are settled by their
  tag (tagged, then untagged, then forged), so a forged one on the first
  copy no longer hides the real one. An untagged segment kept on this
  computer after its device's first tagged one is asked of the copies
  again.
- The inbox refuses a high-`s` signature. Every sender has written low `s`
  since the inbox came (1.2).
- A passkey origin is read only as a browser writes it: userinfo, a path,
  query, fragment, backslash, whitespace or a bad port is refused. A
  relying party id is compared without case and stored lowercase.
- On macOS a Touch ID point changed outside the device is reported even when
  a security key is registered too; it used to fall through to the key and
  open the silo with the tampering unnoticed.
- The extraction tool calls `harden_process` and writes
  `_passwords/passwords.csv`, `_passwords/entries.json` and the activity log
  0600 in 0700 folders on Unix.

### Compatibility

- Every release from 1.0.0 carries a v2 envelope unchanged and never offers
  it; 1.6.1, 1.10.0, 1.10.4 and 1.11.8 reconcile past it without revoking or
  rewriting it (`silentsilo-fixture/tests/touch_id_v2_on_old_clients.rs`).
- 1.9.0 refuses an X-Wing log key and record by name; 1.10.0, 1.10.4 and
  1.11.8 read the policy naming it, refuse the key and go on with the
  X25519 key they pinned (`audit_hybrid_on_old_clients.rs`). Their log
  reader counts X-Wing records as not opening with the log's key until they
  are updated.
- The rich fixture carries a v2 Touch ID key and a log moved to X-Wing; the
  committed fixtures read as before. Committed as the `v1.13.0` pair and its
  compacted twin, the fixtures of this format era.
- Every reader since 1.10.1 opens a `.silopwd` sealed at 256 MiB, since the
  parameters are in its header (`silopwd_on_old_clients.rs`). An earlier
  release reads the password as typed, so it opens an export from 1.13 only
  when the password is typed already in NFC, which is what keyboards write.
- The recovery envelope, the inbox and the passkey records keep their
  fields. An older release reads envelopes written by this one as before.

## [1.12.0] - unlock password

A new persisted format, the unlock password envelope, and an optional
`proof` in revocation markers, which earlier releases skip. No other format
changed.

### Added

- An optional unlock password, with the same rights as a key and synced
  like one: `unlock-password.env` at the root of storage and
  `keys/unlock-password.json` in the silo folder, both tagged with the
  content KEK and the vault key (`silentsilo_vault::password`,
  `silentsilo_sync::unlock_password`). Argon2id at 256 MiB. Refused under
  10^10 estimated guesses and accepted under 10^14 only after a warning,
  decided in core with zxcvbn. Removed everywhere through the sealed marker
  `keys/revoked/unlock-password.sealed`. See FORMATS.md, "The unlock
  password envelope".
- The password flows in `silentsilo_app::flows`, so the desktop and the
  phones share them: `set_unlock_password` (also a change),
  `remove_unlock_password`, `open_with_password`, `password_join_begin`,
  `check_password`, and `open_with_stored_password` for a password changed
  on another device since this one synced. A silo no key opens gets its local key envelope under
  the password and loses its device secret, as with a first key. Removing
  the password is refused while it is the only way in besides the recovery
  code. On an organisation's silo a password needs one of its keys.
- `silentsilo_app::Unlocked` and `confirmation_for`: how a silo was opened
  and what a lasting change asks for because of it, one rule for every
  client. A device with a usable key asks for the key, a device without one
  asks for the password again, the recovery code asks for nothing.
- The sync pass settles and publishes the password, and reports in
  `SyncReport::password` when another device set, changed or removed it.
  Nothing there can fail the pass.
- `rotation::commit_rotation_with_password` carries the password through a
  rotation, or drops it.
- The extraction tool opens a backup with the unlock password:
  `silentsilo-extract list --from <folder> --password`, and
  `silentsilo_extract::open_with`.
- Activity log events 55 (unlock password set) and 56 (removed). Earlier
  releases show them as "Unknown event".
- `crates/silentsilo-fixture/tests/password_on_old_clients.rs`: core 1.0.0,
  1.6.1, 1.10.0, 1.10.4 and 1.11.8 leave the envelope and its marker alone
  through a join, compaction, the blob sweep, seeding and the key
  reconciliation, take neither for a key, and open a silo with no key at
  all with the recovery code. 1.11.8 opens a folder put under the password
  with the code and not with the device secret. The rich fixture
  written today carries a password, so every older-release test reads
  storage that holds one.
- The `v1.12.0` fixture pair, the first with an unlock password. Each
  fixture that has one opens with it, in the app's path and in the
  extraction tool.

### Fixed (since 1.12.0-beta.3)

- The unlock password's key no longer stays in memory: `argon2`, `aes`,
  `aes-gcm` and `blake3` are built with `zeroize`, and the password's own
  buffers are sized up front.
- A locked device that tried the copy in storage took an older envelope over
  a newer one held here, undoing a change, and one a removal covered.
  `open_with_stored_password` takes the store's removal marker and refuses
  both, and checks the tags before the session opens.
- A planted local envelope, or forged markers from a former holder of the
  content key, could take a device's last key on a password silo. Only an
  authentic local envelope counts, and a removal that takes the last key is
  followed only with a `proof` under the current vault key, which markers now
  carry (earlier readers skip it).
- A keys file that could not be read on a password silo was taken for an
  empty one and written over.
- A device whose clock is behind wrote over newer envelopes and published one
  a removal had covered.
- A key change on a silo the password opens here could leave it opening with
  the recovery code only.
- Passwords with characters that show nothing or pass for a space are
  refused when set.
- Dropbox, Google Drive and OneDrive read only the bytes asked for when the
  server sends a whole object to a ranged request.
- `SyncReport::password` says `added` when another device set a first
  password on a silo that had none here, apart from `adopted` for a change.

### Fixed (since 1.12.0-beta.1)

- A removal marker no longer takes the password from a device no key opens:
  it keeps it, stops publishing it and reports `KeptAfterRemoval`.
- Dates: an envelope dated more than 13 hours ahead is not adopted, not
  counted for the date floor and is written over; a marker dated more than
  12 hours ahead is ignored and none is written further ahead. A planted
  envelope dated in 2100 used to make the password impossible to remove.
- Equal dates are ordered by id, so two devices settle on one password.
- An envelope tagged under parameters lighter than Argon2id at 256 MiB is
  not adopted or joined with.
- Publishing writes over a copy of the envelope with one field changed;
  removal deletes the envelope only where the marker went.
- "Dropped after a rotation" is said only when a local copy was dropped and
  nothing replaced it.
- The pass puts `master.dek.enc` under the password whenever it is not yet,
  and a failed guard no longer fails `set_unlock_password`.
- A junk local envelope file is removed and does not count as a password.
  A session the password opened asks for it again even if the file is gone.
- Only a key this device has proven counts as one that opens the silo here
  (`flows::key_opens_here`); `remove_unlock_password` takes the app's
  answer too.
- A silo with a password takes keys added elsewhere without a keys file,
  and follows a key removed elsewhere even when it was the last one here.
  A rotation of a silo with no key writes no empty keys file.
- The extraction tool tells a password left on an old key from a wrong one,
  and its usage line names the password.
- `AppState::forget_unlocked` is public.

### Fixed

- A recovery-code join keeps the recovery envelope only when its tags are
  the silo's, or when it has none (written before 1.10.0). It used to keep
  whatever opened.

### Security

- rusqlite 0.43, so SQLCipher 4.20.0 on SQLite 3.54.1 (RUSTSEC-2026-0459:
  stale memory from a crafted `-wal`). Every release before this one built
  SQLCipher 4.14.0 on SQLite 3.51.3. The defaults and pragmas core uses are
  the same, and a working copy either one wrote opens in the other.
- russh 0.65.4 and rsa 0.10.0 (RUSTSEC-2023-0071, the Marvin timing side
  channel). `silentsilo-store` requires 0.65.4.
- `.cargo/audit.toml` ignores nothing. The old core tags the compat fixture
  builds resolve to stand-ins in `compat/` (see `compat/README.md`).

### Changed

- The snapshot image is copied out of the attached plaintext database
  through a backup into an in-memory connection, because rusqlite 0.43's
  `serialize` takes the connection mutably.
- `working-copies/` in `silentsilo-fixture`: a crashed and a locked working
  copy SQLCipher 4.14.0 wrote, which this build must adopt and reuse as they
  are (`tests/working_copies.rs`).
- `deny.toml` allows `blessing` and `WTFPL` for `sqlcipher-src` alone.

## [1.11.8] - replay names as every release does

No persisted format changed.

### Fixed

- Replay names an entry with a direction override (U+202A to U+202E,
  U+2066 to U+2069) as every earlier release does again. 1.11.5 replaced
  them with `_` on replay, so the same records gave a device on 1.11.5 or
  later a different name from one on 1.10.4, and a snapshot restore could
  meet two siblings that collided only after the repair. Typing such a name
  is still refused, and `names::without_reordering` replaces them where a
  name reaches the disk (the extraction tool) or the screen.
- Compaction no longer waits for good on an object under `ops/` that does
  not carry a record's name.

## [1.11.7] - rotation reseals late records

No persisted format changed.

### Fixed

- A rotation lists storage again after it writes the new content key
  envelope and reseals records another device pushed under the old key
  meanwhile. They stayed under a key nobody held after the commit.
- A device whose key a rotation retired is told to rejoin when the proof
  of that rotation opens for it, even if its own newest records still open.
  It was told storage had been tampered with.
- S3 errors are told apart by the HTTP status, not by any "404" in the
  message: a request id could turn a server error into "not found".
- Decrypting a file into memory asks for the memory first and says the
  file is too large, instead of aborting the process.
- Record sequence numbers no longer overflow on a value from storage.

## [1.11.6] - data loss fixes from the November review

No persisted format changed.

### Fixed

- Emptying the trash no longer deletes conflict copies that were not in it.
  A purge takes a file's copies along on every version, so a live copy is
  recorded again under a new id first. Moving a file left its copies tied
  to the trashed row, and the next empty trash took them.
- A record a copy no longer lists is sent to it again. A silo folder
  deleted at OneDrive, Dropbox or Google Drive was rewritten empty and
  read as synced, and a device joining from it got an empty silo.
- Compaction deletes only records its snapshot holds, and waits while a
  record pushed late under its horizon is in storage.
- Content imported while its cache row could not be written is no longer
  deleted as delivered when it is purged.
- A new recovery code is dated after the last one and after any "turned
  off", with its tags stamped again (`RecoveryEnvelope::date_after`). A
  stored code made under a key a rotation retired gives way to the current
  one.
- A folder or S3 listing that comes back short is an error, not a smaller
  listing.
- SFTP: an object an overwrite set aside, when the app was stopped before
  the new one landed, is put back at the next listing.
- The extractor reads past a record that will not open and names it,
  instead of refusing the whole backup.
- Opening with a key a rotation retired is refused before the working copy
  is touched. An old recovery code could still open an old `vault.db.enc`,
  and opening rewrote the copy, losing the changes since the last seal.
- A discarded rotation whose staged key could not be removed keeps its
  staged KEK, so it is not taken for an interrupted commit.
- The local snapshot's fingerprint is recorded before its shadow copy is
  written, and the shadow copy is written by rename.

## [1.11.5] - names, listings and temp files that storage controls

No persisted format changed.

### Security

- A name with a direction override or isolate in it (U+202A to U+202E,
  U+2066 to U+2069) is repaired to `_` on replay and refused when typed:
  `invoice<U+202E>fdp.exe` read as `invoiceexe.pdf`. Plain direction marks
  stay.
- Restoring a snapshot repairs its names and rebuilds folder paths from
  them, as replay does. A snapshot is sealed under a key every former member
  had, and its names went into the index as they were.
- A join that saves a published key's envelope retires the device secret,
  as a first enrolment does. Kept, it and an old `master.dek.enc` would
  still open the copy.
- A WebDAV listing descends only into collections under the one it asked
  about, never twice into the same one, and reads one PROPFIND reply up to
  256 MB. A server that named a sibling as a child kept it listing for ever.
- A WebDAV address with `user:password@` in it is refused on save, and the
  settings view never shows one saved earlier.
- An inbox scan reads at most `MAX_ENVELOPES_PER_SCAN` (1000) envelopes and
  leaves the rest for the next pass. `scan_inbox_skipping` does not read
  those of items already settled; the import uses it on copies that keep
  their items.
- The extractor's passwords CSV puts an apostrophe before a value a
  spreadsheet would run as a formula, by the desktop export's rule.

### Fixed

- `decrypt_blob` and `decrypt_file` write to `decrypt_temp_path(dest)`
  before the rename, not `dest.part`: that truncated a user's own
  `report.pdf.part` beside the export, and a name near 255 bytes had no
  room for the suffix.

## [1.11.4] - rotations from earlier releases, rolled-back joins

No persisted format changed.

### Security

- `rotation::staged_by_earlier_release` says a pending rotation keeps its
  key in the silo folder, as core 1.9 staged it. Anyone who held the old key
  and could write the folder could have put their own key there, so the
  client rotates once more after finishing it.
- `RecoveryJoin::retired_by_rotation` says a rotation retired the key a join
  opened: a rotation that stopped part way, or storage put back by someone
  who still holds the old key. The client asks before going on.
- `SyncReport::recovery_turned_off` says a pass dropped this device's
  recovery code because a marker says another device turned it off. The
  marker needs only the content key, which a removed device keeps.
- A snapshot with a folder that is its own parent is refused. The foreign
  key allows it, no replay makes it, and every walk of the tree went round
  it without end.

### Fixed

- A warning about an untagged recovery envelope in the silo folder had a run
  of spaces in the middle.

## [1.11.3] - keys and recovery against a writable silo folder

No persisted format changed.

### Security

- An untagged recovery envelope in the silo folder is no longer tagged and
  published once the silo has had a tagged one: whoever could write the
  folder could replace the recovery code on every device that way.
- `OrgProof::verify` takes the open silo's key, and an organisation key's
  envelope must open to it. An envelope planted in storage under the
  planter's own key no longer counts as proof.
- An object among the records that does not open holds changes back for a
  week per copy as well as per name: a new name every few days held them
  back for good.

### Fixed

- An inbox item whose file was purged is no longer recorded again on every
  pass; a copy that allows it removes the item.

## [1.11.2] - sync: nothing deleted or overwritten on a doubtful read

No persisted format changed.

### Fixed

- A device that may be behind a snapshot no copy lets it read neither
  compacts nor sweeps until one reads. Its sweep could delete content only
  that snapshot referred to.
- A recovery envelope a copy holds and that fails to download is no longer
  overwritten by this device's older one.
- A push that finds a blob on a copy at a size other than its own sends it
  again, so a cut-off upload is not counted as delivered.
- A downloaded blob whose header names another blob, or that is no blob,
  stays out of the cache and the next copy is tried. A seed does not copy
  such a blob over the destination's.
- WebDAV and SFTP treat a missing base folder as unreachable instead of an
  empty copy to fill; only the check run when a place is added creates it.
- An object among the records that opens and is no record holds back
  incoming changes for a week, as one that does not open, not for good.
- Listings stop at ten million objects, four folders deep, and after ten
  empty S3 pages in a row.

## [1.11.1] - shredding stays inside the scratch folder

No persisted format changed.

### Fixed

- `shred_file` and the sweeps no longer follow a symbolic link or a
  junction: the link is removed and what it points at is left alone, as
  `remove_dir_all` did before 1.11.0. A file with a second hard link loses
  only its name.
- A dangling link no longer reads as a file another application holds.
- On Windows a copy any other application has open is left untouched, even
  when that application lets others write; before, it read random bytes.
- The ciphered working copy is deleted without being overwritten first.

### Added

- `decrypt_blob_to_vec`, for a caller that must not put plaintext on disk.

### Security

- url 2.5.9 (RUSTSEC-2026-0592).

## [1.11.0] - files opened in another application

No persisted format changed.

### Security

- Files opened in another application get a random name with the original
  extension (`opened_file_name`), so the real name never reaches the file
  system or the NTFS change journal.
- Every decrypted copy is overwritten with random bytes and flushed before it
  is deleted (`shred_file`), at lock, unlock and start. A plain delete left it
  recoverable from the raw volume.
- `encrypt_scratch_dir` turns on EFS for the folder opened files go to, on
  Windows editions that have it.
- `holders` asks the Restart Manager which applications hold a file, without
  opening it, so a client can shred a copy as soon as the viewer lets go.

## [1.10.4] - russh 0.65

No persisted format changed.

### Security

- russh 0.65 for the SFTP client. Before it, a hostile SFTP server could make
  the client allocate without bound (EXT_INFO) or stall every write by
  declaring a maximum packet size of zero. The agent server advisory
  (RUSTSEC-2026-0495) is fixed too; it stays on the ignore list only for the
  old core tags the compat fixture builds against.
- pageant 0.2.5 (GHSA-662x-8wvj-2276: unbounded frame buffering).
- The fuzz workspace lockfile moves to rustls 0.23.46, as the main one
  already had.

## [1.10.3] - Dependency advisories

No persisted format changed. Same code as 1.10.2, with dependencies moved
past the advisories published since.

### Security

- crypto-bigint 0.7.11 and ctutils 0.4.8 (RUSTSEC-2026-0387, -0385:
  operations meant to be constant-time that were not).
- rustls-webpki 0.103.16 and webpki-root-certs 1.0.12 (RUSTSEC-2026-0382,
  -0383: distrusted emSign intermediates were still accepted).
- tokio 1.54.1, rustix 1.1.6.
- silentsilo-store requires russh 0.63.1, which drops channel messages for
  channels the client never opened (RUSTSEC-2026-0492).
- Two advisories are ignored in `.cargo/audit.toml`, each with its reason:
  the SQLite `-wal` one (RUSTSEC-2026-0459), whose fix does not reach
  SQLCipher yet and which needs a database file written by someone else, and
  russh's agent server (RUSTSEC-2026-0495), which is never run.

### Changed

- CI gives the Windows test job 60 minutes. A cold cache spends half an hour
  compiling before the first test.

## [1.10.2] - Sync that starts and says what it did

No persisted format changed. One local key is new in `vault_meta`
(`target:<id>:retired`); older releases ignore it.

### Fixed

- Records that came from storage no longer read as changes waiting to be
  sent. They had no delivery row for the copy they came from, so a device
  that received changes showed "changes waiting" and its next pass asked the
  copy for every one of them again. A record a copy's listing names, under
  its whole object name, now counts as held there (`mark_listed_delivered`).
- A copy retired under a replaced key no longer keeps every record and blob
  counted as not backed up. The retirement is kept in the silo, and only the
  copies still taking records have to hold one (`settle_delivery_among`,
  `settle_blob_delivery_among`).
- A change written by a newer release that this one may not skip no longer
  fails every pass. It holds back the records from it on, like an object
  that does not open, and the report says `needs_update`; this device's own
  changes still go out and the inbox is still read.
- An inbox item leaves a copy once that copy holds every record this device
  has and the item's content. It waited for one pass to reach every copy, so
  a copy that did not answer kept every item, and a phone's waiting count,
  in place for good.
- `sync_now` clears the backoff after waiting out the pass already running,
  which could set it again.
- A copy that stops answering during the content push fails as a copy and
  backs off, instead of every blob in the backlog waiting on its own.
- A key operation waiting for sync is no longer kept waiting by passes that
  start one after another.
- A copy that failed this pass reports the wait just set in `retry_in`
  instead of 0.

### Changed

- The pass sends content after it has read the other devices' records, so a
  large upload no longer holds back what they wrote. Uploads stop starting
  after ten minutes and the report says `more_to_do`. A blob that fails, or
  that no copy gives for a full copy, waits before it is tried again.
- Passes run per silo. `AppState::sync_in_flight` is gone: a key operation
  holds every pass off with `try_hold_sync` and `release_sync_hold`;
  `pass_running` and `sync_busy` say what runs.
- One pass imports at most `INBOX_IMPORT_PER_PASS` (50) inbox items.
- A resting copy's backlog is counted, not decoded, on every pass.

### Added

- `clear_backoff`, for when someone is there (an unlock, the app back on
  screen), which says whether a copy was resting, and `owed_now`, the
  records owed to copies due now, for a client's background loop.
- `TargetStatus::retired`: a copy left under a replaced key, which a screen
  should not count down to a retry.
- `SyncReport` fields: `error` (a pass that fails is now announced too),
  `needs_update`, `reached` (copies that answered; zero must not read as
  synced), `more_to_do` and `blob_errors`. A skipped pass carries its
  `silo_id`.

## [1.10.1] - Trash and export

The release of everything in the 1.10.1 betas below, plus:

### Added

- The SilentSilo password export (`silentsilo_vault::passwords_export`):
  entries as stored, the category list and attached files in one file under
  a password, Argon2id and a sealed payload, version 1. A newer version is
  refused with a message to update. Described in FORMATS.md, with a v1
  fixture pinned by its hash.
- A password trash: `Vfs::list_password_trash` and `Vfs::restore_password`.
  A deleted entry can be put back for 30 days. Read from the local log, with
  no new record or table, so no format changed and 1.10.0 applies a restore
  like any save. Attachments of entries in the trash stay referenced.

## [1.10.1-beta.4] - A phone as the key

### Added

- `Authenticator::Phone` and `phone_available()`: a phone over the QR code
  on Windows 11 22H2 and later (WebAuthn API 6), stored and unlocked as a
  security key. Enrolment asks Windows for the QR code first. Android with
  Google Password Manager and iPhone with iCloud Keychain both work.
- `android_keystore`: the Android key layout with a vector computed apart
  from the code. Known answers for the activity log keys and the rotation
  proof name.

### Fixed

- A phone that cannot give the silo's secret is refused with a coded
  message naming the passkey apps that can.
- Error texts: the Windows tip no longer says to avoid a phone, and the
  key, keyring, Google Drive, PIN, WebDAV and iCloud messages say what to
  do and where.

## [1.10.1-beta.3] - The other secret on demand

### Fixed

- The unverified secret is asked for only when the verified one opens
  nothing: `derive_unlock_material_opening` takes the client's check
  against its envelopes, and `derive_unlock_material` never asks. Ordinary
  unlocks are one assertion again.
- `device_enclave::status` is exported for the iPhone app.
- A Mac that holds the Touch ID key but reports no sensor (lid closed) says
  Touch ID cannot answer for now, not that it has no key.

## [1.10.1-beta.2] - Review fixes

### Fixed

- WebDAV on this computer or the local network is reached directly, not
  through the system proxy, whose exceptions are only partly read.
- NTE_USER_CANCELLED is no longer read as the person cancelling, so the
  second ceremony of an enrolment is still retried as before.
- Touch ID with its keyboard unplugged or not paired is "unavailable", not
  "absent".
- The extractor waits for Enter only when a person started it with a
  double-click; piped input never waits.
- `keyring_keeps_secrets` is documented as what it is: the last device
  secret written.

## [1.10.1-beta.1] - Keys, platforms and proxies

### Fixed

- A security key without a PIN is no longer enrolled. `hmac-secret` gives
  one secret with the PIN verified and another without, and every platform
  verifies once a key has a PIN, so a silo wrapped under the unverified one
  stopped opening the day its key got a PIN (Windows 11 asks for one at the
  first passkey on any site). Unlocking over CTAP2 (Linux, macOS) also asks
  the key for its unverified secret, so a silo enrolled before that still
  opens there. `UnlockMaterial` says whether the person was verified and
  carries that second secret; `derive_enrolment_material` refuses an
  unverified security key on Windows.
- `platform_status` says why the built-in authenticator cannot be used: not
  set up, no TPM 2.0, a Windows build without Hello's PRF secret, Touch ID
  locked out or out of reach, or no sensor. Windows Hello is no longer
  offered on a TPM 1.2 or a Windows build before API version 8.
- Touch ID refusals say what to do (locked out, no fingerprints, a key that
  stopped working after fingerprints changed). Windows WebAuthn errors are
  told apart by HRESULT: a cancel is a cancel, a credential not held here
  says so, and no device is `NoDevice`. On a Windows whose WebAuthn API is
  older than version 4 a security key is said to need a Windows update.
- A U2F-only key, a blocked PIN and an unsupported key give coded messages.
- Cloud storage and WebDAV follow the system proxy (reqwest `system-proxy`).
  S3 still reads only the `HTTPS_PROXY` environment variable.
- `keyring_keeps_secrets` says whether the OS keyring kept the last secret
  written to it, so a client can ask about a plain file only where there is
  no keyring.
- iCloud Drive is recognised by its folder on a Mac
  (`Library/Mobile Documents`).
- The Windows extractor links the Visual C++ runtime statically and no
  longer needs `VCRUNTIME140.dll`. Started by a double-click, it shows its
  usage and waits for Enter instead of closing at once.

## [1.10.0] - Trust storage and the device less

### Security

- SFTP and WebDAV refuse a key with an empty, `.` or `..` part, a backslash
  or a control character, and leave such names out of listings. Filling a
  new copy skips any name the source lists that this app could not have
  written, so `blobs/../../.ssh/authorized_keys` planted in one copy is
  never written outside the silo on the server of another.
- A key taken in from another device's envelope is unconfirmed until this
  device unlocks with it (`confirm_key`), and revocation markers that would
  leave this device no confirmed key are not followed. A recovery marker
  dated more than a day ahead is ignored. Tombstones of removed keys are
  kept for good. See FORMATS.md.
- `decrypt_file` and `verify_file` check a blob's header against the
  content hash in the file's record. A header with nothing after it and the
  hash of nothing opened as an empty file; anyone with write access to
  storage could make one. Opening, extracting, verifying and repairing use
  them; `verify_against` and `repair_from` take the recorded hash from
  `open`.
- A rotation writes a proof under the retired key before it re-seals
  anything. Without one the state is `KekState::RotatedUnproven` and the
  report carries `rotation_unproven`, so the screen can say that storage
  may have been written to (FORMATS.md).
- An object that does not open with the silo's key holds the records above
  it back for a week from the first pass that met it, then no longer: one
  planted at a low number stopped incoming changes for good. The pass still
  neither compacts nor sweeps while it is there.
- Lamport values above 2^53 are held back like an unreadable record, and
  the local clock neither advances past that nor overflows.
- Every operation applied inside a caller's transaction gets a savepoint,
  so a failure undoes all of it. A rebuild keeping unsent changes could
  commit half of one.
- The "received through" mark is no higher than what the device holds,
  since the listing's numbers are only names.
- A join reads the key envelopes before it creates anything and fails if it
  cannot, instead of leaving the silo opening with the device secret alone.
- `get_small` reads no further than its limit, whatever the size said.
- A passkey's relying party cannot be a public suffix (`psl`).
- The recovery envelope carries a second tag, `auth_dek`, keyed by the vault
  key as well as the content KEK, and a device whose envelope has one adopts
  only envelopes that do too. `RecoveryEnvelope::authenticate` and
  `settle_recovery_envelope` take the DEK (FORMATS.md).
- Each pass looks for holes in the middle of the device chains it added
  to (`chain_holes`) and reports them in `SyncReport::chain_holes`.
- Two devices editing the same password entry at the same moment no longer
  lose one edit without a trace: the pass puts it in the entry's history
  marked `"conflict": true` (`Vfs::keep_lost_edits`, FORMATS.md).
- Activity log segments are tagged. Records are sealed with HPKE base mode
  to a public key storage holds in clear, so anyone who could write to
  storage could add records under any device's name or replace a device's
  segments. A segment is now version 2, ending with a keyed BLAKE3 tag
  under a key derived from the content KEK. Readers refuse by name a
  segment whose tag does not check, and an untagged one after a device's
  first tagged one; untagged segments from 1.9 still read, named unproven
  unless a tagged one vouches for them through the chain
  (`DeviceTrail::unproven_segments`, `refused_segments`). 1.9.0 refuses a
  version 2 segment as newer, keeps it and reports it missing.
- The activity log's policy carries `auth`, a tag under a key derived from
  the DEK, which rotates. A device that holds a tagged policy follows no
  untagged one, and writes its own back over it. A policy dated more than
  a day ahead is not taken in, nor an organisation's on a silo no
  organisation administers or naming none of its keys. 1.9 reads the
  policy and ignores the field.
- The activity queue in the silo folder carries checks under a key derived
  from the content KEK: whoever can write to the folder could pin a key of
  their own and read every event after. A pin without its check is made
  again from the checked policy, or dropped until the next pass. The first
  open by this build takes in a queue as 1.9 left it, noted in the index.
- Starting an organisation's log and adding a reader check each touch
  against the silo's organisation keys (`OrgProof`), with the error
  `err.not_org_key`. A retention under 90 days is refused when set
  (`err.audit_retention_short`) rather than only when segments expire.
- A huge gap in segment numbers no longer exhausts a reader's memory: at
  most 10,000 missing numbers are named, the rest counted
  (`missing_segments_not_named`). A cached segment that does not read or
  whose tag does not check is removed and fetched again.
- API: `Spool::open` takes the content key and `Unchecked`;
  `reading::read_log` and `read_log_with` take a `SegmentKey`; `Segment`
  has a `tag` field; `Pinned` has `proven`; `DeviceTrail` has
  `missing_segments_not_named`, `unproven_segments` and
  `refused_segments`; `ChainReport` has `missing_not_named`;
  `AuditPolicy` has `auth`. New: `Spool::apply_stored_policy`,
  `SegmentKey`, `Proof`, `PolicyKey`, `AuditPolicy::tagged`,
  `is_authentic`, `is_believable_at`, `next_changed_at`.
- The device secret is deleted once the first key is enrolled
  (`silentsilo_vault::retire_device_secret(silo_id)`, called by
  `flows::enrol_device_key`; a client with its own enrolment calls it after
  `master.dek.enc` is under the key). An old `master.dek.enc` from a synced
  folder's history opened the silo together with it. The credentials record
  stays with an empty secret, so `is_provisioned` and `load_credentials`
  answer as before; `open_with_fido_wrapped` retires a secret an earlier
  release kept.
- Secret files are never written in the clear without consent. A protector
  that fails refuses the write instead of falling back to plaintext. Where
  there is no keyring and no protector (Linux, a Mac without a keychain), a
  secret write fails with `VaultError::SecretsUnprotected`
  (`err.secrets_unprotected`) until the app records the user's agreement
  with `allow_unprotected_secrets(true)`. New: `local_secrets_protected()`,
  `unprotected_secrets_allowed()`.
- iPhone: the keychain entries (device secret, storage passwords and keys,
  cloud tokens) are written `AfterFirstUnlockThisDeviceOnly`, so they stay
  out of iCloud and computer backups; entries written before are moved on
  their first read. Not compiled here: type-checked against the macOS SDK
  bindings, untested on a device.
- A key rotation no longer stages the new key in the silo folder sealed
  under the old one, where a removed key or an old recovery code could read
  it from the folder's synced history. It stays on this machine and the
  folder's `master.dek.enc.next` names it (FORMATS.md). A rotation staged by
  an earlier release is still resumed; one staged here is finished on the
  computer that started it (`err.rotation_other_computer` elsewhere).
- Touch ID and Face ID keys bind the ephemeral point at enrolment, in the
  device's keychain, and refuse a credential id carrying another one
  (`err.touchid_point_changed`). Storage could otherwise give a joining Mac
  or iPhone a DEK of its own choosing. Keys enrolled before are bound on
  first use. CRYPTO.md said the forgery gained nothing; corrected.
- WebDAV: `http://` only to loopback, private, link-local and 100.64/10
  addresses and to local names (`err.webdav_http_remote`); redirects only to
  the same origin (`err.webdav_redirected`); a password written into the
  address no longer appears in errors, logs or `describe()`.
- Folder targets do not follow a symlink or junction out of the folder, and
  skip FIFOs and devices.
- iCloud Drive on macOS 13 and iOS 16: a file not downloaded yet
  (`.<name>.icloud`) is listed under its name and downloaded on read
  (`err.icloud_downloading` if it takes over a minute).
- The macOS and iPhone working folder is excluded from Time Machine and
  device backups (`workdir::exclude_from_backup`).
- `PRAGMA cipher_memory_security = ON` (SQLCipher's own log off), and
  `silentsilo_vault::harden_process()` for the apps to call first at
  startup: no core dumps on Linux, macOS and Android, not dumpable on Linux.
  Locking (`forget_cloud_sign_ins`) also drops the cloud token sources no
  transfer is using.
- Secrets wiped from memory: the Windows `hmac-secret` output, DPAPI
  buffers, credentials JSON, an unwrapped content key, the normalised
  recovery code. `RecoveryEnvelope`'s `Debug` no longer prints the salt and
  wrapped key.
- The extractor asks for the recovery code with echo off, or reads it from
  standard input. `--code` still works, with a warning.
- `encrypt_stream` renames with `rename_with_retry`, so a scanner holding
  the new blob does not fail an import on Windows.

### Added

- iCloud Drive as backup storage, the kind `icloud` with `{folder}`: the
  silo's folder inside SilentSilo's container in iCloud Drive, which the
  system syncs. A folder store at a place each platform finds itself
  (`silentsilo_store::icloud_documents`): on a Mac and on Windows from the
  user profile, on an iPhone through a locator the app installs
  (`set_icloud_locator`). The container is never created: without it the
  copy is unreachable, like an unplugged drive. Android and Linux refuse the
  kind by name. Stored in `targets.more.config.json`, which core 1.7.2 never
  opens; core 1.8 and 1.9 keep the entry as written.

### Fixed

- The activity log could not be written on Android: the standard library
  has no file lock there and answered every try with `Unsupported`, so the
  spool never opened and the switch to keep a log did nothing. Android
  takes the lock with `flock`.
- `encrypt_stream` writes beside the destination and renames when whole. An
  import stopped half way left a partial blob under its final name, counted
  as stored and never deleted. Opening a silo deletes `.part` files in its
  blobs folder older than a day (`cache_store::sweep_partial_blobs`).
- The sync pass reports three more phases, `applying`, `compacting` and
  `checking`. They can take minutes on a large silo and reported nothing,
  so the screen said "synced" while they ran.
- The extractor says it is reading the history before it starts, instead
  of printing nothing for minutes.

- `apply_rebuild` runs in one transaction: a rebuild stopped part way
  (the app closed or killed) used to lose this device's changes not sent
  yet, which lived only in memory between the log's deletion and their
  writing again. Now it either completes or leaves the silo as it was.
  `snapshot::rebootstrap_in` does the reset inside the caller's
  transaction.

### Added

- `silentsilo_fido::forget_platform_key`: a Mac's Touch ID key removed from
  its silo is deleted from the keychain too. A no-op for any other key and
  platform.
- `silentsilo_fido::device_enclave`: the Secure Enclave on iPhone and iPad,
  the same `secure-enclave` kind and derivation a Mac uses, with `remove` to
  delete a device's key. Builds for `aarch64-apple-ios`; not yet called by
  the mobile client.
- Touch ID refused for want of a signature (`errSecMissingEntitlement`) is
  said as such, with a translation key (`err.touchid_unsigned`), instead of
  the raw keychain error.
- Error messages a person reads carry a translation key after their English
  (`silentsilo_core::coded`): about 50 of them, in recovery, joining, the
  activity log, security keys, storage settings and the three clouds. The
  English comes first, so a client that does not translate shows it as
  before once it drops the key.
- Activity log codes 35 to 38: restored from the trash, moved, renamed,
  folder created. A reader that does not know them names them by number.
- `repair_from`: what a content check finds missing or damaged on a working
  copy (bit rot, an upload cut short, a lost file, a garbled record) is put
  back from another copy or the local cache, once that source proves it
  holds the object whole. Nothing is deleted, never-delete copies are only
  reported, and every write is read back.

### Fixed

- macOS and Linux: with no security key plugged in, the unlock screen said
  the system had no security key support. A missing key now leaves the
  button on; only a key that will not open (Linux without the udev rule)
  still counts as unreachable.
- iOS: an enclave key was made without its Face ID requirement, so a silo
  on an iPhone opened without asking. security-framework 3.7 adds the
  private-key attributes, where the access control lives, only when built
  for macOS. The attributes are now built in this crate for both, a test
  holds that the access control rides with the private key (run on macOS in
  CI), and an enrolment whose key comes out without it is refused. Found
  before any iPhone release; no released build was affected.
- macOS: the app could crash minutes after start when it looked for a
  security key. hidapi files its device manager on the run loop of the
  thread that first opens it, and that was a tokio blocking thread which
  later retired; the first opening now happens on a thread that lives as
  long as the process. Found on a real Mac.
- S3: reading the first bytes of an empty object returned an error (416)
  instead of nothing.
- The trash no longer lists the old place of a moved file or folder. A
  move recorded the entry again and trashed the old row, so a moved file
  showed in the trash at its old path, and a file moved then deleted showed
  twice; restoring the old one put it back where it had been.
- Objects moved under another name are refused by reader checks, with no
  format change: a sealed
  object's AAD does not bind its name, so every reader now compares the
  name with the content and has a test that moves a real object under
  another name. Fixed where one did not: a content check reports a record
  under another record's name as damaged; the rotation check and the
  missed-rotation check no longer count such a record; the KEK envelope
  must hold a 32-byte key before a pass takes it as current or a seed
  copies it; a seed copies no record or snapshot whose name does not match;
  an activity log key must match its name and its wrapped private key must
  match its public key; retention skips a segment that names another place;
  the KEK and a rotation's staged key in the silo folder refuse each other.
- Reading the activity log no longer waits on the copies one after
  another: they are read together, each given 30 seconds, and one that does
  not answer is named as not read. `read_audit_log_local` gives what this
  computer holds without touching storage; both now take the `Reader` by
  reference.
- A working copy that missed a rotation of the silo's key (one only this
  device lists, or a drive unplugged at the time) no longer sends a device
  the rotation kept to rejoin in a loop. It is left out of the pass with a
  status that says to remove and add it again; a device whose own key was
  retired is still sent to rejoin.
- Checking an inbox item's header on WebDAV and SFTP reads only the header,
  not the whole file.
- Answers from OneDrive, Dropbox and Google Drive are read up to 8 MiB, and
  token answers up to 256 KiB; a larger one is refused rather than held in
  memory.
- A sign-in whose port is held on `::1` by another program moves to the
  next port, so that program never receives the redirect.
- rustls-platform-verifier 0.7.1: on Android, certificates with only a
  revocation list (Google's now) were reported as revoked.

### Changed

- The cloud tests' fake servers keep listening after a failed accept and
  close connections cleanly.

## [1.9.0] - The activity log, custom fields and history

### Added

- The activity log is on by default for a personal silo nobody ever set it
  for: started at the first sync pass once every copy the silo has
  answered (those resting after a failure included) and none holds a
  policy, or when opened for a silo with no copies
  (`AppState::start_audit_by_default`). A choice of off, on any copy, is
  kept, and so is off chosen on this device before the log ever started.
- Reading the activity log opens its records on every core, and keeps what
  it opened while the silo is open, so a second read opens only what is
  new: 100,000 events went from 15 seconds to half a second, then 65 ms.
  `AppState::forget_audit_read` drops it; a client with its own close path
  calls it. A personal log opens with every key in `audit/keys/` the
  content key unwraps, so records two devices sealed to their own keys,
  having started the log at the same time, both read.
- Event code 15, "Signed with an SSH key", for the desktop's SSH agent,
  and the optional `ssh_agent` flag on an SSH-key entry (`FORMATS.md`): an
  older client keeps it when it saves the entry, since desktop and Android
  edit a copy of the whole entry.
- `silentsilo-audit`: the activity log. Each event is sealed alone with
  HPKE (RFC 9180) to the log's key, queued on the device (`audit-queue/`
  beside the silo, safe against a crash at any point: a record cut short is
  cut off before the next is appended), and sent in numbered, chained
  segments under `audit/`, each under 8 MiB and 100,000 records. A segment
  in the queue that does not read is set aside rather than holding back the
  rest, and one a copy holds under the same number with other bytes is
  kept here, not counted as delivered. The
  key is random, its private half wrapped under each organisation key or
  under the content key, so devices on an organisation's silo write the log
  and cannot read it. Event codes are numbers, fixed for good. The format is
  in `FORMATS.md`, pinned by a byte vector, and 1.0.0's and 1.6.1's own
  pruning and sweep leave `audit/` byte for byte.
- A seed copies `audit/`, and never writes over a segment the destination
  holds.
- `AppState::set_audit_log` and `audit_status`: a personal silo's log is
  turned on or off on the device, with or without copies; the queue keeps
  the key and policy, and the pass writes the newest policy to every copy
  that lacks it. Turned on again, it keeps its key. An organisation's log
  cannot be turned off.
- `silentsilo-extract` writes a personal activity log to `_activity/`, as
  CSV and JSON lines, next to the files; `list` counts its events. An
  organisation's log is named and left alone: only its security keys read
  it.
- `silentsilo_audit::reading`: opening and checking a gathered log, and its
  CSV and JSON lines, shared by the app and the extract tool so the two
  cannot read it differently. CSV cells that look like a formula are kept
  as text.
- `audit_admin`: an organisation's log, started with one of its keys
  touched and readable only by its keys; another key added the same way;
  retention changed; segments past it removed from every copy that takes
  deletes, never below 90 days whatever the policy says. A personal log
  follows the key a newer policy names, so devices follow an organisation
  starting its log; an organisation's key stays pinned, and a policy
  naming another key changes nothing of it. The scope pinned is the sealed
  policy's, and a key file it does not confirm is refused. Copies of the
  log's key merge their ways in, with the one on the device as well.
- `audit_read::read_audit_log`: the whole log, from this computer and every
  copy, opened with the log's key, with each device's missing segments and
  events, the records that do not open, and the copies that could not be
  read. Fetched segments are kept in `audit-cache/` beside the silo.
- `silentsilo_app::record_lock`: the lock event and the segment it closes,
  for a client that closes its sessions itself.
- `MAX_ENTRY_BYTES`: `upsert_password` refuses an entry over 512 KB, so its
  record stays under the 1 MiB readers before core 1.4.0 accept. Nothing
  wrote entries that large; history inside the entry could.
- `FORMATS.md` describes the entry's `fields` and `history`, and a fixture
  test proves 1.0.0 keeps both through replay, snapshot and compaction.
- `fixtures/v1.9.0` and its compacted twin: a silo whose storage holds a
  personal activity log, and an entry with custom fields, history and
  `ssh_agent`. The fixture digest now lists the activity log a store holds.

### Fixed

- Opening a silo could fail now and then with "no such function:
  sqlcipher_export", seen on Linux CI. SQLite marks itself initialised
  before SQLCipher's setup has registered that function, so a thread
  opening its first connection at the wrong moment got one without it.
  `init_openssl`, which runs before every connection, now initialises
  SQLite too, inside the same `Once`.
- A security key with a PIN, enrolled on Linux or macOS, did not open the
  silo on Windows or Android, and the other way round. Those builds talked
  to keys through `ctap-hid-fido2` and never asked for the PIN, so they
  read the key's other `hmac-secret`. They now go through this crate's own
  CTAP2 code, the one Android uses, over USB HID (`hidapi`): a key with a
  PIN is asked for it, as Windows does. The client asks through
  `set_pin_prompt`; without one, such a key is refused as cancelled.
  `ctap-hid-fido2` is gone. A key that is plugged in but cannot be opened
  is reported as such (`FidoError::NoAccess`, a missing udev rule on
  Linux) rather than as no key.
- A removed key could come back. A copy that was unplugged when the key was
  removed (an external drive, say) still held its envelope and no marker,
  and once the removal was confirmed elsewhere, plugging it in put the key
  back on this device and published it again. A pass now reads the
  revocation markers on every copy before it takes in any envelope.
- Seeding a new copy from a never-delete one could copy back the envelope of
  a removed key, and nothing would ever delete it there. The checked seed
  now copies envelopes only for keys this device holds as in use; the pass
  that follows publishes the rest.
- A sign-in to OneDrive, Dropbox or Google Drive that was never used stayed
  in memory until the app quit, unless another sign-in pushed it out. It now
  goes when its dialog closes or when the silos lock, and a Dropbox one is
  revoked then; after 30 minutes it is no longer offered. Adopting one takes
  it out of the list first, so a lock at that moment cannot revoke it.
- A refresh token Microsoft rotated right after a copy was added or
  reconnected was not written, and a pass still running during a reconnect
  could write an older token over the new one, or write one back for a copy
  just removed. Only the source a copy currently uses writes its token now.
- Joining read `keys/content.kek` and every revocation marker as if they
  were key envelopes, and logged each one as unreadable.
- The activity log's queue on the device had no lock: an event recorded
  while the pass closed a segment could take a number already used. The
  queue is now held under a file lock while open, and the pass holds it only
  for local work, never across an upload.
- `audit_is_mandatory` answered no for an organisation's silo whose queue
  could no longer be read, which let a client go on unrecorded exactly when
  writing failed. A silo seen with an organisation's log now stays mandatory
  for as long as the process runs.

### Changed

- `seed_target_checked` takes this device's keys, and
  `reconcile_key_envelopes` the markers found on the other copies
  (`revocation_marks`). New: `cancel_cloud_sign_in` and
  `forget_cloud_sign_ins`, for a client to call when a sign-in dialog closes
  and when the silos lock.

## [1.8.3] - russh 0.63

### Security

- `russh` 0.62 to 0.63 for SFTP, for four advisories GitHub lists and
  RustSec does not yet (GHSA-47hw-gvq5-r2gm, GHSA-35g8-35p8-c8fw,
  GHSA-p8qx-h547-fjw9, GHSA-w3jg-pjxf-73p4). Each needs the SFTP server to
  be hostile. A host certificate is still refused: silos pin the server key.

## [1.8.2] - Audit fixes before the cloud releases

### Fixed

- A key change could leave a silo with no working recovery code. Past the
  point of no return, a key file held open by a sync client or an antivirus
  turned the commit into an error, the app never showed the new code, and
  the old one had already stopped working. The commit now reports success
  from there on and writes a held file in place.
- An upload Google Drive or OneDrive had not finished could be taken as
  done, and the blob then counted as delivered and could be evicted from
  this computer. Drive may keep only part of a chunk, and OneDrive can
  answer 202 to the last fragment; the upload now goes on from where the
  provider says, and is done only when it returns the file.
- `targets.more.config.json` that could not be read (protected under another
  Windows account, damaged, or from a newer release) was taken as empty, and
  the next save deleted it with every cloud copy in it. The save now refuses.
- Answers a provider should never give no longer panic or loop: a Dropbox
  path with non-ASCII letters, a token lifetime too large for a clock, a 416
  to a request with no range, a Google Drive folder that is its own
  ancestor.
- The test helper that holds a file open now holds it as a scanner does, so
  the tests for held files test what they say.

## [1.8.1] - Cloud sign-in on a phone

### Fixed

- Signing in to OneDrive, Dropbox or Google Drive from a phone. The browser
  is answered at once; the code is traded only once the app is back on
  screen, and a request the phone kept off the network is tried again for
  up to a minute. Before, Android's certificate check answered "revoked"
  for about half a minute after the app came back, and OneDrive's account
  was read from a place the app folder permission cannot reach.
- Google Drive on an account with several silos: a check for a file no
  longer searches the whole Drive each time and finds the other silos'
  files of the same name. A new small file costs about four requests, not
  ten.
- Keyring deletes are confirmed twice: Credential Manager has been seen to
  hand back an entry it had confirmed deleted.

### Changed

- `ObjectStore::get_small` reads a small object in one request where the
  backend can, refusing it unread when it is too large. Sync uses it for the
  manifest, the key envelopes and `recovery.env`; on the cloud providers it
  saves a request each time.
- The sign-in page says plainly what to do next.
- The cloud request trace (`SILENTSILO_TRACE_CLOUD`) exists in debug builds
  only.

## [1.8.0] - OneDrive, Dropbox and Google Drive

### Added

- OneDrive, Dropbox and Google Drive backends (`silentsilo-cloud`), each in
  the app's own folder at the provider, and all three held to the same
  `ObjectStore` contract suite as the others, against fake servers in CI.
- Signing in to them: PKCE and a loopback redirect, the account and space a
  sign-in reached, refresh tokens kept per target in the keyring (in a
  file when too long for it, DPAPI-sealed on Windows), and one refresh at a
  time per target.
- The account of a cloud target comes from a sign-in the app holds, never
  from the UI. A reconnect must be the same account.
- Backup targets of a kind 1.7 does not know are kept in
  `targets.more.config.json`, so an older release reads the list it knows
  unharmed and its saves leave the new targets alone. A kind this release
  does not know is kept as it is, in its place.

### Fixed

- A token read that Credential Manager fails now and then is retried before
  it asks for a new sign-in, and deletes of keyring entries are checked.

## [1.7.2] - Kept edits settle

### Fixed

- An edit kept as a file of its own after a purge no longer stays on the
  devices that got the purge before the edit it had listed. Once that edit
  arrives, the kept file is taken back, as it never appeared on the others,
  unless someone trashed, renamed, edited or starred it; then it stays on
  every device. `SCHEMA_VERSION` is 5, so every device rebuilds its index
  once. Found by a test written for a missed mutant.

### Added

- Tests for what mutation testing of `silentsilo-vfs` found unchecked:
  snapshots through their bytes, splitting large purges, the derived id of
  an import folder, a rebuild meeting a record it may not skip, conflict
  copy metadata, and the star in every listing.

## [1.7.1] - Touched copies stay

### Fixed

- A conflict copy someone trashed, renamed, edited or starred no longer
  vanishes on the devices where the edit that retires it arrived first. The
  record aimed at it was dropped as pointing at nothing, and a device
  rebuilt from the log dropped it too, so an edit to such a copy was lost
  everywhere but on the device that made it. A record aimed at a file not
  here yet now waits (`pending_touches`) and applies when the file appears,
  and a touched copy is never retired. `SCHEMA_VERSION` is 4, so every
  device rebuilds its index once. Found by the soak test.

## [1.7.0] - The same silo on every device

### Fixed

- Emptying the trash no longer removes content that no copy holds yet. A
  file edited and then purged before a push lost that edit everywhere when
  another device's purge had not seen it and kept it: the kept file pointed
  at content in none of the backups. `files::release_purged_blobs` keeps
  such content until the pass has sent it, and the pass removes it once
  every copy has it. Present since kept edits shipped; found by the soak
  test.
- A snapshot carries what purges left behind and the edit history of edited
  files (`Snapshot::purged`), so a device rebuilt or joined from it no
  longer drops a file added offline to a folder purged below the horizon, or
  an edit to a purged file, that every other device keeps at the top. The
  same holds for a purge above the horizon of a file edited below it. Left
  out when empty; 1.0.0 and 1.6.1 read
  such a snapshot and ignore the field (`snapshot_purge_memory.rs`).
  `SNAPSHOT_VERSION` stays 1. Found by the soak test.
- A device no longer misses records written offline long ago that another
  device sent and compacted before it fetched them. They carry Lamport
  values the others passed, so a received mark above the horizon hid them.
  The `silentsilo-app` pass now replays its own log to each new horizon
  once (`vfs::state_at`) and rebuilds when the snapshot holds something it
  does not (`vfs::holds_more`). Present since compaction shipped; found by
  the soak test.
- Two devices importing the same inbox item put it in the same folder when
  the import folder had been trashed or emptied from the trash.
  `Vfs::ensure_folder_path` takes the item id and derives the folder id from
  it where the plain derived id is taken; each device used to keep the item
  in a folder of its own. Replay drops a folder creation only when a purge
  of that id sorts after it, so a device whose base hides the purge can make
  the folder again and every device keeps it. Two imports of one item that
  still name two folders are settled by order: the creation first in the
  order places the file everywhere. Found by the random lifecycle test.
- A rebuild writes again only what this device wrote and no copy holds
  (`vfs::undelivered_own_ops`). It took every record not yet on every copy,
  so beside a copy that does not answer (an unplugged drive, a never-delete
  copy under a replaced key) it wrote old history again as new changes,
  other devices' records included: purged folders came back and older edits
  landed on top of newer ones. Present since compaction shipped; found by
  the random lifecycle test.
- A device that was rebuilt from a snapshot, or had compacted before, no
  longer publishes a snapshot missing everything below its base. `capture_at`
  replayed the local log into an empty tree, and after a rebuild or an
  earlier compaction that log starts at the base, so the second compaction
  published a short snapshot and a device rebuilt from it lost what it left
  out. It now starts from the base, like `rebuild_derived`, and
  `choose_horizon` never picks a horizon at or below it. Present since
  compaction shipped; found by the new mixed-fleet test against v1.6.1.
- A key rotation commits the re-wrapped keys and the new recovery envelope
  with the key itself (`rotation::commit_rotation_with`). They were written
  after the commit, so a crash or a locked file in between left the new key
  in force and nothing that opened it. `finish_interrupted_commit` finishes
  a commit that stopped after the KEK moved; `load_fido_keys` and
  `rotation_pending` call it.
- A folder target whose root is gone (an unplugged drive) is `Unreachable`
  for every call instead of empty, so it no longer counts as reached with a
  horizon of 0, and a pass no longer recreates the root and fills it as a
  new copy. `FolderStore::check` creates the root, for a place being added.
- `lowest_snapshot_horizon` ignores a target below the highest horizon whose
  records do not reach it: a stale, never-compacted copy no longer hides that
  a device fell behind. The `silentsilo-app` pass marks every target failed
  and backs off when none answers, instead of stopping with an error.
- `reseal_under_new_key` reports records and snapshots that open under
  neither key in `ResealOutcome::unreadable` rather than in `failed`, so one
  corrupt object no longer blocks a rotation for good. The KEK envelope
  still fails.
- A silo whose `vault.db.enc` is missing opens from the shadow copy or a
  staged snapshot, and `VaultPaths::exists` and `SiloEntry::is_present`
  count those.
- The `silentsilo-app` pass asks every copy whether this device's key is
  still current and takes the gravest answer, leaving never-delete copies
  out unless the silo has no working copy. The first answer used to decide,
  so a copy that missed a rotation could let a retired device push.
- A never-delete copy left under a replaced key is left out of the pass
  with `RETIRED_COPY` as its status. Waiting on it kept inbox items in the
  inbox and stopped the sweep and compaction for as long as it stayed
  configured. Found by the random lifecycle test.
- `seal_for_lock` refuses, like `backup_locally`, when the silo's key changed
  since the session opened, so a lock right after a rotation cannot seal the
  retired key's snapshot over the new one.
- A recovery code made by a newer version is refused with "update
  SilentSilo" in the `silentsilo-app` flows instead of "does not match", and
  the recovery join runs Argon2id off the async workers.
- On Windows a security key prompt that ran out reports a timeout rather
  than a generic failure.
- `send_item_from` leaves an item alone once its envelope is in the inbox,
  and `stage_item` checks the blob header against the envelope before and
  after the copy. A resend no longer lets an import record content sealed
  under another blob id.

### Added

- `seed_target_checked`, which copies records, snapshots and the KEK envelope
  only when they open under the current key, and key envelopes and the
  manifest only where the destination has none. `SeedOutcome::stale` counts
  what it left behind.
- `ObjectStore::get_prefix`, with a default that reads the object whole;
  the folder and S3 backends read only the bytes asked for.

### Changed

- `JoinPlan::FromSnapshot` holds its snapshot boxed.

## [1.6.1] - No parts left behind

### Fixed

- An S3 multipart upload cut short by a killed process no longer leaves its
  parts billed and invisible for good. Before starting a multipart upload,
  `S3Client` aborts every unfinished upload of that exact key, so the retry
  cleans up after the upload it replaces. A provider without
  ListMultipartUploads still uploads; the cleanup is skipped.

### Added

- `ObjectStore::abort_stale_uploads`, with a default that does nothing, and
  `silentsilo_sync::abort_stale_uploads`. The daily blob sweep in
  `silentsilo-app` now also aborts unfinished uploads older than 24 hours
  under `blobs/`, `snapshots/` and `inbox/`, on targets that allow deletes.
  That covers content deleted before anything uploaded it again. A younger
  upload is left alone, since it may be another device's, still running.
- `S3Client::pending_uploads` and `S3Client::abort_uploads_started_before`.

## [1.6.0] - Storage you do not have to trust, and bytes you can watch

### Added

- Byte-level progress and a responsive stop while copying objects between
  storages. `ObjectStore` gained `put_from_file_reporting` and
  `get_to_file_reporting`, which take a callback receiving the bytes moved
  since the last call and answering whether to carry on; a `Break` stops the
  transfer and returns the new `StoreError::Cancelled`. The default
  implementations move the whole file and report it once at the end, so an
  implementation outside this repository keeps working. All four backends
  report as they go: SFTP and a folder per 512 KiB chunk, S3 and WebDAV per
  chunk downloading, WebDAV from the body as it is read, and S3 per part.
- S3 uploads any file over 16 MiB in parts, a sync pass as well as a seed.
  Alongside the progress it lifts the 5 GiB ceiling a single PUT has, which
  until now was the largest file a silo could hold. A stop or a failure
  aborts the upload, so no parts are left billed and invisible.
- `silentsilo_store::init_android_tls` (Android only): gives the platform
  certificate verifier the JVM and the app context. The app also has to ship
  the verifier's Kotlin component; see the README.

### Changed

- **Breaking for clients**: `seed_target` reports a `SeedProgress` struct
  (objects done and total, bytes done and total) instead of two `usize`
  arguments, at most once every 250 ms, and asks `cancel` on every progress
  report as well as between objects. Filling one copy from another now moves
  a number while a single large blob is transferring, and Stop lands inside
  the object rather than after it. Whatever already landed stays: the next
  run skips it. A client passes `&mut |progress: SeedProgress| …` where it
  passed `&mut |done, total| …`.
- **Breaking for clients**: a sync pass reports bytes while a single large
  blob uploads, not only between blobs. `push_blobs_reporting` takes
  `&mut |step: BlobPush|` instead of `&mut |done, total, blob_id|`, and
  `PushStep::Blob` carries that same `BlobPush` (blobs done and total, the
  blob id, bytes done and the blob's size) instead of three named fields.
  Every blob is still named once before it is looked at; one being sent
  reports again as it goes, at most every 250 ms, and once more with all of
  it up. `silentsilo_app::SyncProgress` gained `bytes_done` and
  `bytes_total`, zero on the phases counted in items, and resolves the file
  a blob belongs to once per blob rather than once per report.
- Three oplog calls a client makes with the silo held no longer scale with
  the history. `replay` applies a batch in one transaction with a savepoint
  per record, instead of a commit per record; a record still stands or falls
  on its own and everything before a refused one is kept. `mark_delivered`
  writes one prepared statement under one savepoint, instead of a commit per
  record, and nests inside a transaction the caller already holds.
  `pending_ops_for` reads the payloads out before decoding them, so the
  statement is no longer open for the whole of the parsing.

### Fixed

- A backup target can no longer disappear from the list after it is added.
  Windows Credential Manager refuses a blob over 2560 bytes, which is 1280
  characters because the blob is UTF-16, and one SFTP target carrying its
  private key passes that on its own. The refused write fell back to the
  file, the keyring entry kept the shorter list it had taken before, and
  `load_targets` reads the entry first: the target just added was gone on
  the next read, eviction counted fewer copies than the user had configured,
  and the next save wrote the short list back. The entry is now deleted once
  the file holds the list, so the two copies cannot disagree. The storage
  settings and the device credentials had the same shape and were fixed with
  it. `s3_store.rs` has a test that writes a list Credential Manager refuses.
- HTTPS to S3 and WebDAV works on Android. S3 found no root certificates on
  a phone, and WebDAV panicked in the handshake because its verifier was
  never set up. Both now use Android's verifier, and a handshake before
  `init_android_tls` fails with an error instead of a panic. Desktop keeps
  the SDK's client and native roots for S3; WebDAV passes the same platform
  verifier to reqwest explicitly.
- Joining a silo no longer trusts the `policy` on fetched key envelopes. A
  recovery-code join clears it everywhere; a key join keeps `org` only on
  the key that opened the silo. Storage could plant an `org` envelope nobody
  can prove, which then refused rotation and recovery-code changes on the
  joined device.

### Security

- The protected folders' list and import ledger are encrypted. Between them
  they named every mirrored file by its full local path, in the clear beside
  the blob cache, and they outlived locking the silo and removing it. The
  list is a sealed payload (`protected.enc`) and the ledger is a SQLCipher
  database (`protected.sqlcipher`) under a random page key, both under the
  content KEK, which never rotates: sealed under the DEK a rotation would
  leave the ledger unreadable, and a ledger that reads as empty means every
  protected file imported a second time. A `protected.json` or `protected.db`
  from an earlier release is read once, taken over and removed. A ledger that
  will not open is an error rather than an empty one, for the same reason.
  `load_protected`, `save_protected`, `load_seen` and `mark_seen` take the
  content KEK, so a client reads them only while the silo is unlocked.
- An old `keys/content.kek` put back in storage is told apart from a key
  rotation, and reported as what it is. Both look the same from the envelope
  alone, so every device went to `needs_rejoin` and the rejoin then failed on
  the same object: one PUT by anyone who could write to the bucket stopped a
  whole fleet with a message telling it to do something that cannot work. A
  device that cannot open the envelope now reads the newest records, which a
  rotation re-seals first, and says the object was replaced
  (`SyncReport::key_material_replaced`) rather than asking for a rejoin. The
  join flows give the two cases different messages instead of a crypto error.
  New: `silentsilo_sync::kek_envelope_state` and `KekState`.
- The recovery envelope carries a tag keyed by the content KEK, and a device
  adopts a stored envelope only when that tag verifies. `created_at` alone
  decided which envelope a device kept, and that number is chosen by whoever
  writes the object: a bucket writer could bring back a code that had been
  turned off, or replace the local envelope on every device with one that
  opens nothing, which nobody would notice until they needed it. The field is
  optional and left out of the JSON when absent, so a client from 1.0.0
  onward reads and opens an envelope written today unchanged; a device tags
  the envelope it already holds on its next pass, so a silo made before this
  needs no new code written down. `create_recovery_envelope` and
  `seal_under_code_for_fixtures` take the content KEK.
- A committed rotation replaces the working copy's `vault.key` at once with
  the one staged under the new DEK, or deletes it when none was staged.
  Until the next unlock it stayed sealed under the retired DEK, which with
  local disk access still opened the ciphered working copy.
- Windows Credential Manager entries (device secret, storage settings, the
  target list) are written with `CRED_PERSIST_LOCAL_MACHINE` instead of
  keyring's roaming `CRED_PERSIST_ENTERPRISE`, so a domain roaming profile
  no longer copies them to other machines. Reads are unchanged; an existing
  entry is rewritten local the next time it is saved.
- Key envelopes, revocation markers, inbox keys and senders, `vault.json`,
  `keys/content.kek` and `recovery.env` are refused unread above 64 KiB
  (`MAX_SMALL_OBJECT_BYTES`), judged from the listing or a HEAD. A hostile
  provider could answer one with enough bytes to exhaust memory.
- OpenSSL no longer reads a configuration file. The vendored build has the
  build machine's path compiled in as OPENSSLDIR, and a config there, or one
  named by `OPENSSL_CONF`, could load a provider library into the app, the
  extractor or the fixture tool. `silentsilo_vault::init_openssl` runs before
  every SQLite connection this workspace opens.
- rustls 0.23.45 (RUSTSEC-2026-0285) and h2 0.4.19 (RUSTSEC-2026-0258) in the
  lockfile, with aws-lc-rs 1.18 which rustls 0.23.45 needs. CI runs
  `cargo audit` on every push.

## [1.5.0] - Nothing readable left behind, and no lost edits

No persisted format version changed, so the 1.0.0 fixtures still describe
the current era. `SCHEMA_VERSION` is 3, which rebuilds each device's derived
tables from its own log on the first open. The working copy of a silo's
index is now ciphered with SQLCipher and kept across locks; `vault.db.enc`
keeps its format. Purges written by this build carry marker ids in
`file_ids`, which earlier clients ignore. Building now needs a Windows Perl
(Strawberry) for the vendored OpenSSL; see the README.

### Added

- `wipe_work_dirs_except` and `AppState::sweep_scratch`: remove the decrypted
  scratch of every silo that is not open, including what a crash, a kill or a
  power cut left for a silo that may never be opened again. Clients call them
  at start and after each lock. They keep a ciphered working copy that has
  its sealed key.
- `wipe_plaintext`, `KEPT_ACROSS_LOCKS`.
- The storage sweep puts back content a file still points at that a copy no
  longer holds, from this device's cache or from another copy
  (`restore_missing_blobs`, `SyncReport::blobs_restored`). It uses the
  listing the sweep already makes, so it costs no extra request. Content no
  row here references is never sent.

### Changed

- An edit made on one device while another emptied the trash is kept as a
  copy at the top of the silo, instead of going with the file. Only edits
  the emptying device had not received count. A purge now also names a
  marker per file saying it lists every edit its device held; for a purge
  from an earlier release, an edit counts as not received when another
  device wrote it at or after the purge's place in the order. The index
  rebuilds once on the first unlock (`SCHEMA_VERSION` 3).
- The sweep deletes content only once it has been unreferenced for 30 days
  by this device's clock, on top of the two sightings
  (`snapshot::gc_first_seen`, a new `blob_gc_seen` table beside the
  candidates). Emptying the trash frees space in storage a month later.

### Changed

- The working copy of an open silo is ciphered with SQLCipher 4 (vendored
  OpenSSL) and named `vault.sqlcipher`. Its random page key sits beside it
  as `vault.key`, sealed under the DEK, so a crash, a kill or a power cut
  leaves nothing readable and the next unlock still adopts the changes.
  Unlock and snapshots move the decrypted index through memory only. The
  connection keeps a 64 MiB page cache, since every page read is decrypted.
  `vault.db.enc` is unchanged: still a whole plain SQLite image in the same
  envelope, so every release reads it.
- A plaintext `vault.db` left by a crash of an earlier release is adopted
  once, snapshotted and replaced by a ciphered copy. An earlier release
  after a downgrade never sees the ciphered copy and opens the snapshot.
- `VaultPaths::db_path` names the ciphered copy; `db_key_path`,
  `db_key_staged_path` and `legacy_db_path` are new.
- `stage_local_backup` also seals the page key under the new DEK
  (`vault.key.next`), so a crash after a rotation commits keeps the changes.
- A lock keeps the ciphered working copy and its sealed key, and the next
  unlock reuses it while it still stands for `vault.db.enc`, checked by a
  BLAKE3 fingerprint the copy records at every snapshot write. A 12 MB index
  unlocks in about 50 ms instead of 800 ms. A snapshot written by anything
  else gets a fresh export. `seal_for_lock` marks the copy and folds its WAL;
  `wipe_plaintext_working_copy` now removes only plaintext (opened files, a
  legacy `vault.db`), and `wipe_work_dir` still removes everything.
  `encrypt_vault_bytes` returns the fingerprint.
- A lock or a flush with nothing written to the working copy since the
  snapshot on disk was taken keeps that snapshot instead of sealing it
  again: after an unlock with no change, a lock takes about 35 ms instead
  of 220 ms on a 12 MB index. "Nothing written" is this connection's count
  of changed rows plus the schema cookie, noted in a TEMP table when the
  snapshot is written, exported or adopted, and both `vault.db.enc` and its
  shadow copy must still match the recorded fingerprint.
- Building now needs Perl for OpenSSL (Strawberry Perl on Windows).

### Fixed

- A file moved on a device that had not yet received an edit or a purge of
  it could lose its content. The move records the file again over the
  content that device held; every other device had stopped referencing that
  content and swept it after two sightings, so the moved file opened
  nowhere. The grace period covers a device that syncs at least once a
  month. Seen as 11 failures in 218 runs of `fleet.rs` with a sweep on every
  pass, none since.
- Beside a 1.0.0 device, content this build keeps and 1.0.0 has no row for
  was swept by 1.0.0 for good: a file added to a folder another device
  purged meanwhile (1.0.0 drops it, this build moves it to the top), or a
  move made from a version 1.0.0 had already replaced or purged. A device on
  this build that holds the bytes now puts them back on its daily sweep.
  1.0.0 deletes them again two sweeps later for as long as it runs, so the
  content can be missing from storage for up to a day at a time, and it is
  lost only where no device on this build holds it.

- A lock straight after a key rotation snapshotted under the session's old
  DEK, over the snapshot the rotation had just written under the new one,
  and the silo then failed to open locally. `backup_locally` now refuses
  when the content KEK on disk no longer opens under the session's DEK.
- The first unlock after an update rebuilt the derived tables one commit per
  record: 32 seconds on a 50,000-record log. The rebuild now runs in one
  savepoint (about 9 seconds), and an interrupted rebuild leaves the previous
  tables to start over from.
- A device on this build no longer writes, from what it holds, records that
  stop a 1.0.0 device for good. A 1.0.0 device stopped replaying at a record
  it could not apply and received nothing after it until it updated. The
  causes, all changes 1.0.0 itself refuses:
  - names. 1.0.0 ranks a name group `a.txt`, `a (2).txt`, `a (3).txt` with
    no gaps, and this build skips a suffix another entry asked for outright.
    Where the two would differ, a record joining the group asks for the name
    shown (the entry keeps that suffix later). Asking outright for a suffix
    some group ranks onto renames the entries holding it first. After a
    purge, the last entry of each group it left gaps in is renamed to the
    name it already asked for, because 1.0.0 does not rank the rest again.
  - emptying the trash while a trashed folder still holds something
    restored. What is live in a trashed folder is moved to the top of the
    silo first, deepest first.
  - a purge now names the conflict copies of the files it removes. This
    build removed them without naming them, and 1.0.0 kept them, in folders
    it then could not delete.

  Two devices changing the same folder at once can still write records that
  1.0.0 refuses together, as two 1.0.0 devices can.
- `Vfs::ensure_folder_path` failed with "not found" when the folder id it
  derives had been purged; it now takes a fresh id, as for a trashed row.

## [1.4.0] - The mobile client, and devices that agree

No persisted format version changed, so the 1.0.0 fixtures still describe
the current era. `SCHEMA_VERSION` is 2, which only rebuilds each device's
derived tables from its own log on the first open. The recovery-off marker
reuses the revocation marker's bytes. Desktop and mobile pin this tag.

### Added

- `Vfs::move_file` and `move_folder`, built from records every version
  applies (the entry recorded again in the destination over the same
  content, then the old record trashed, in one transaction), not a new
  record type that a 1.0.0 compaction would drop.
- `silentsilo_fido::passkey`: passkeys kept in a silo, as a `passkey`
  field inside a password entry (`FORMATS.md`, Passkeys). Makes ES256
  passkeys with "none" attestation and signs sign-ins with a zero counter.
  Answers browsers only: an app caller is refused until something checks
  the site's Digital Asset Links. Default feature `passkey`.
- `flows::key_join_begin` and `key_join_open`: joining a silo from its
  storage with a published key instead of the recovery code. The recovery
  envelope comes along when the silo has one.
- `silentsilo_fido::ctap2`: CTAP2 spoken directly over a link the platform
  provides (NFC APDUs, USB HID reports), for Android, where Credential
  Manager's PRF hashes the salt and cannot reproduce the wrap key. Makes a
  credential with `hmac-secret` (with the key's PIN when it asks) and
  derives the same unverified `hmac-secret-v1` wrap key as the desktop, so a
  key enrolled on either opens the silo on both. Default feature `ctap2`.
- `flows::enrol_device_key` records a `fido2` key as removable
  (`platform: false`).
- The sync pass in `silentsilo-app` imports the inbox: items a locked phone
  sent become ordinary files in the folder the item names, and leave the
  inbox a pass later, once their record has reached every target. Items from
  an unknown sender or a removed key stay and are reported in
  `SyncReport::inbox_refused`.
- `set_local_protector`, for sealing the local secret files where there is
  no DPAPI. Files written before it was set still read.
- `silentsilo_app::files::import_file`, adding a file from this device, moved
  from the desktop's import, and `decrypt_to_file`, for opening a file
  outside a preview.
- A sync pass reports where it is while it runs (`AppEvent::SyncProgress`:
  sending changes, uploading, fetching changes, downloading, importing, with
  the file being moved). `push_everything_to_reporting` and friends in
  `silentsilo-sync` are the steps it is built from.
- `fetch_blob_from_targets`: content downloaded from a copy is noted as held
  there, so it no longer shows as waiting to back up until the next push.
- `silentsilo_app::inbox_import`, public, for a client whose sync pass is
  still its own: it hands over its open silo through `OpenSilo`.
- `inbox::send_item_from` and `encrypt_stream` in the crate root, for content
  read from a descriptor another app handed over rather than opened by path.

### Fixed

- Editing storage settings with a secret left blank kept the stored secret
  whatever server the settings now named, so a mistyped or hostile host
  would have received it. The stored secret is kept only for the same
  S3 endpoint and access key, WebDAV server and user, or SFTP host, port and
  user.
- Content no configured target holds is remembered locally when a download
  finds it on every configured copy (`list_absent_blob_ids`), asked about
  again by each pass, and skipped by the full-copy fetch.
- A purge replayed on a device that had meanwhile added something under the
  purged folder left that row pointing at a missing folder, and every later
  replay failed. What sits under a purged folder goes with it.
- Two devices importing the same inbox items before either synced put
  them in two folders ("Phone" and "Phone (2)") and disagreed about which
  held the files. Folders made by the import now take ids derived from
  their parent and name.
- An inbox item finished by another device during a scan failed the whole
  scan with "no such file". It is skipped.
- An item recorded by a device that then stayed locked could leave the inbox
  after another device's sweep removed its copied content. The content is
  checked, and copied again, before the item goes.
- Content another device already copied out of the inbox is not copied
  again.
- An inbox item naming a content id the silo already uses is refused
  rather than copied over that content, and an item already recorded is
  copied back only over the content its own record names.
- `flows::key_join_open` refuses a key whose revocation marker is in
  storage, even when its envelope was published again.
- The extractor wrote password entries only as CSV, which has no column
  for passkeys, cards or identities. They are also written whole, to
  `_passwords/entries.json`.
- A file or folder given a " (2)" suffix could take a name another entry
  in the folder already asked for, and the replay then failed on every pass
  on every device. Suffixed names skip names already asked for.
- Subtree queries folded case, so purging or renaming "x (2)" also reached
  into "X (2)". They compare case for case now.
- The storage settings kept the saved SFTP password when the server
  answered with a different host key. A new key needs the password again.
- A WebDAV folder whose name has a space or a letter such as "ș" listed
  nothing, so sync and key reconciliation saw an empty store. WebDAV also
  gives up on a server that stops answering.
- Emptying a trash of more than about 27,000 items wrote one record over
  the 1 MiB every reader refuses, which held back everything after it on
  every other device. A large purge is split into records that each stand
  on their own, and this build reads records up to 4 MiB.
- The blob sweep and compaction ran on a pass that had held records back,
  met an unreadable one, or could not read a copy. Content others added
  could look unreferenced and be deleted. Neither runs on such a pass.
- A device that wrote many records offline could miss that it had fallen
  below a snapshot horizon, because its own records raised the bound it
  was checked on. The check uses what storage listed at the last complete
  fetch.
- A record copied by storage under another record's name was replayed at
  the copy's place in the order, which could bring back an old password
  or a purged file. It is skipped.
- An old snapshot copied under a higher name made every device ask for a
  rebuild on every pass. A snapshot counts only when its contents agree
  with its name.
- A blob header's chunk size is not authenticated, and a reader allocated
  whatever it named, up to 4 GiB per chunk. Any size but the one every
  writer uses is refused.
- Revocation markers are sealed under the content key, which never
  rotates, so anyone who once held it could write one for every key and
  remove every way into the silo on every device. Markers that would leave
  no key are not followed.
- A phone whose key was removed could keep sending to the inbox by putting
  its plain key envelope back in storage. The sealed revocation marker is
  checked too.
- Staging an inbox item replaced content of another size already stored
  under the same id. It is refused.
- A device that had not heard of a new recovery code pushed its old
  envelope back over it, so the new code stopped working and the old one
  worked again. A newer envelope in storage is kept, and adopted locally.
- The content key envelope was rewritten on every pass, and a device left
  out of a key rotation could write its old one over the new. It is
  written only where there is none.
- Key envelopes from storage are not authenticated. One whose credential
  id is not hex is no longer taken in (the id becomes an object name), and
  a recovery-code join no longer takes in a key a revocation marker names.
- The recovery envelope's key derivation could ask for 1 GiB and 64 passes,
  enough to get a phone's app killed during a join. The ceiling is 256 MiB
  and 10 passes, four times what any build writes.
- A preview checked the size a file's record states, which a phone sending
  to the inbox sets, before reading the decrypted file whole. The decrypted
  length is checked too.
- The extractor wrote a second file over the first when two wanted one
  path (a folder really named `_trash`, or two entries with the same title
  and attachment). The second is kept beside it, and Windows device names
  such as `CON` are written with a leading underscore.
- An SFTP overwrite removed the old object before renaming the new one in,
  so a crash between the two lost it, and a device checking the content key
  in that moment took "nothing here" as an answer. The old object is set
  aside until the new one is in place, and the key check asks the next
  copy instead.
- S3 and SFTP give up on a server that stops answering: connecting and
  each read are bounded, and so is the SSH handshake.
- Store settings printed with `{:?}` showed the S3 secret, the WebDAV
  password and the SFTP password or key. They are left out.
- A USB security key answering every channel request with the wrong nonce
  kept the setup going for good, and a short authenticator answer could
  crash Windows enrolment. Both are bounded.
- The key derived from a recovery code, and a device key's wrap key once
  recorded, are wiped after use; the device secret no longer appears in
  `{:?}` output.
- Devices could disagree for good about what is in the trash. Trashing and
  restoring updated rows as each record arrived, so a folder trashed on one
  device and a file in it restored or created on another ended up in the
  trash on some devices and out of it on others. An entry's place in the
  trash is now worked out from every trash and restore record that concerns
  it, in total order, whichever arrived first.
- A password edit fetched late overwrote a newer one, or brought a deleted
  entry back, on the devices that received it last. The newest edit or
  deletion in total order wins everywhere.
- A rename fetched after a newer one undid it on that device, and renaming a
  file to the name it already showed skipped recording the rename, which
  made names differ between devices later.
- Purging entries left what remained of their name groups with the suffixes
  they had, so devices that applied the purge before or after a later claim
  showed different names. The groups are ranked again.
- A conflict copy made when the earlier of two edits arrived last carried
  the other edit's content key, so its content never opened. It carries its
  own.
- Which content a file held and which conflict copies stood beside it
  depended on arrival order: an edit arriving after the edit that built on
  it made a copy of a version that was never a conflict, on that device
  only. Both are now worked out from every edit of the file, and a copy's
  name follows the file's name and the losing edit's date.
- A record creating something a purge had already named, arriving after
  the purge, brought it back on that device alone. It is ignored.
- `SCHEMA_VERSION` is 2: the derived tables are rebuilt once from the log on
  the first open.
- Emptying the trash deleted what another device had meanwhile put in a
  purged folder, which nobody had seen go to the trash. It is moved to the
  top of the silo instead, and so is anything a record arriving after the
  purge creates in that folder. A purged file's conflict copies go with it.
- A rebuild after falling below a snapshot horizon dropped the changes this
  device had not pushed yet. They are written again on top of the rebuilt
  silo.
- A recovery code turned off on one device came back from any device that
  still held its envelope, on that device's next pass. Turning it off now
  leaves a sealed marker under `keys/revoked/recovery.sealed`, and each pass
  drops an envelope made at or before it, locally and in storage
  (`settle_recovery_envelope`, `mark_recovery_disabled`, `revoked_at`).

## [1.3.0] - The shared application crate

No existing format version changed, so the 1.0.0 fixtures still describe the
current era. The one new object, the revocation marker, is pinned by a byte
vector and skipped by 1.0.0, which a test runs. Desktop keeps pinning 1.2.0
until it moves onto `silentsilo-app`.

### Added

- `silentsilo-app`, the application logic the clients share, moving in from
  the desktop's command layer: the session map and closing a silo, the sync
  pass, joining and unlocking with the recovery code, device key enrolment
  and unlock, the storage settings types, and reading a file for a preview.
  Characterization tests pin each against folder targets.
- The sync pass keeps enrolled keys in step between devices: keys another
  device enrolled are added locally, and a revocation leaves a sealed marker
  under `keys/revoked/` that every other device honours instead of
  publishing the key again. A test runs 1.0.0's key listing over a store
  holding a marker.
- `silentsilo_vault::set_work_base`, for a phone app to keep working copies
  and fallback secrets in its private storage.

## [1.2.0] - Groundwork for the mobile builds

No existing format version changed, so the 1.0.0 fixtures still describe the
current era. The new objects (the inbox and the Android key kind) are pinned
by byte vectors, and a test runs the 1.0.0 vault and sync code against them.
Nothing here changes what a Windows or Linux client does at runtime.

### Added

- A third key kind, `android-keystore`, with derivation
  `keystore-aes-256-gcm-v1`: a wrap key encrypted under a Keystore AES key
  that allows one use per strong biometric. Usable on Android only; every
  other build carries it and skips it.
- `secure-enclave` keys are usable on iOS as well as macOS.
- The byte vectors hold an Android Keystore envelope, and
  `silentsilo-fixture` depends on the 1.0.0 vault to check that an installed
  client offers only its FIDO2 keys and keeps every other key intact through
  a load and save of `keys/fido.json`.

- The inbox: a device that cannot open the silo seals content to the silo's
  inbox key and signs it, and an unlocked device imports it as an ordinary
  file. New objects under `inbox/`, described in `FORMATS.md` with byte
  vectors. Nothing new reaches `ops/` or `blobs/`, and a test runs 1.0.0's
  sweep and key rotation over a store holding items.
- `ObjectStore::copy`: S3 CopyObject, WebDAV COPY and a local copy for
  folders; SFTP and servers without COPY go through a temporary file.

### Changed

- `public_key` in a `secure-enclave` envelope is the enclave key's point, not
  a copy of the ephemeral point already in the credential id. No released
  client wrote the old form.

### Fixed

A review of what 1.1.0 added found three ways the macOS unlock could refuse
a silo it should have opened.

- Unlock falls through to an enrolled security key when Touch ID cannot
  answer, instead of stopping at the enclave. Biometry has more ways to be
  unavailable than a security key does: the lid is closed on an external
  display, biometry is locked out after five failed attempts, or the user
  added a fingerprint and invalidated the enclave key for good. Each of
  those was a lockout with a working key plugged in.
- Whether biometry can answer is now asked at unlock, not assumed from
  enrolment.
- A `secure-enclave` envelope whose credential id is not readable is no
  longer counted as usable. It reached the hex decode that builds the
  allow-list, which fails as a whole, so one damaged entry took down every
  other key on the silo. Only macOS was exposed, because only there is the
  kind usable at all.
- The enclave key is created with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
  rather than the wrapper's default of `kSecAttrAccessibleWhenUnlocked`. The
  private half could not leave the chip either way, but the keychain item
  now says what the hardware already enforced.

### Documentation

- `docs/ARCHITECTURE.md` shows the second branch that wraps the DEK, and no
  longer says `derivation` is unused.
- `docs/CRYPTO.md` records that the stored ephemeral point is not
  authenticated, what that does and does not let an attacker do, and the
  `keys/fido.json` fields as both kinds actually write them.

## [1.1.0] - Groundwork for the macOS build

No persisted format changed. The 1.0.0 fixtures still describe the current
era, and a 1.0.0 client reads everything a 1.1.0 client writes.

### Added

- A second key kind, `secure-enclave` with derivation
  `ecdh-p256-hkdf-sha256-v1`, for a P-256 key in a Mac's Secure Enclave
  gated on Touch ID. The wrap key is HKDF-SHA256 over an ECDH agreement
  between that key and an ephemeral key made at enrolment; the ephemeral
  public key rides in the credential id. A client on another platform
  carries the envelope and does not offer it to its authenticator, which is
  what 1.0.0 already did with any kind it did not know. The byte vectors
  hold the new envelope, and `FORMATS.md` describes both kinds.
- `silentsilo-fido` gained an `enclave` feature, on by default: the
  agreement and derivation are pure Rust and tested everywhere, and the
  Security.framework half compiles only on macOS, where the backend now
  answers for a removable key over CTAP and for Touch ID.

### Changed

- The CTAP backend finds security keys by the FIDO usage page rather than
  by the vendor list alone, and no longer rewrites Windows interface paths
  that never occurred on the platforms it is compiled for.
- This repository publishes tags only. The extraction tool is built from
  the pinned tag by the desktop release workflow.

## [1.0.0] - Extracted from the desktop repository

The crates, formats, fixtures and extraction tool that shipped in SilentSilo
1.0.0 on 21 August 2026, moved here unchanged. No format, no behaviour and no
public API differs from what that release contains. The dependency graph was
compared before and after: same packages, same versions.

What moved: `silentsilo-core`, `silentsilo-crypto`, `silentsilo-vault`,
`silentsilo-vfs`, `silentsilo-sync`, `silentsilo-store`, `silentsilo-s3`,
`silentsilo-fido`, `silentsilo-extract`, `silentsilo-fixture`,
`silentsilo-testkit`, along with `FORMATS.md`, the cryptography
specification, the compatibility fixtures for the 1.0.0 format era, and the
CI jobs that exercise them.

What did not move: the Tauri application, its OS integration crate and the
frontend, which stay in
[silentsilo/desktop](https://github.com/silentsilo/desktop).
