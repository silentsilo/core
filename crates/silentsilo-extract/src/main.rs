//! `silentsilo-extract`: get your files out with a recovery code, or the
//! unlock password, and nothing else.
//!
//! Arguments are parsed by hand rather than with a library. This binary is
//! the answer to "what if the project disappears", so its dependency list is
//! part of what it promises: the fewer things between a person and their
//! files, the more of that promise survives. Seven flags do not need a parser.

use std::path::PathBuf;
use std::process::ExitCode;

use zeroize::Zeroizing;

mod prompt;

const USAGE: &str = "\
silentsilo-extract  ·  read a SilentSilo backup with only a recovery code,
                       or its unlock password

  silentsilo-extract list    --from <folder> [--password]
  silentsilo-extract extract --from <folder> --to <folder> [--password]

  --from   the backup: a folder holding vault.json, recovery.env, keys/,
           snapshots/, ops/ and blobs/. All of them are needed. A bucket
           works too, once mirrored whole to a folder with rclone or the
           like. What is copied down is ciphertext throughout.
  --to     where to write the files. Created if it is not there.

The recovery code is the 32-character code from your emergency kit. Dashes
and case do not matter. It is asked for once the tool starts, and is not
shown as you type it. To pipe it in instead, send it on standard input: the
first line is read.

--code <recovery code> still works, but warns: on the command line the code
stays in your shell history and shows in the list of running programs.

--password opens the backup with the silo's unlock password instead, when it
has one. It is asked for, or read from standard input, in the same way.

A personal activity log, when the silo keeps one, is written to _activity/
under --to, as CSV and as JSON lines. An organisation's is not: only its
security keys read it.

Nothing is written anywhere else, no silo is created, and nothing is sent
over the network beyond reading the backup you named.
";

const CODE_ON_COMMAND_LINE: &str = "Warning: a recovery code given with --code stays in your shell history and shows in the list of running programs. Leave --code out and the code is asked for instead.";

const ORGANISATION_LOG: &str = "This silo keeps an activity log for its organisation. Only the organisation's security keys read it, in SilentSilo; this tool does not.";

/// Says how many segments were left out as not written by the silo.
fn say_refused(log: &silentsilo_audit::reading::LogRead) {
    let refused: usize = log.devices.iter().map(|d| d.refused_segments.len()).sum();
    if refused > 0 {
        println!(
            "{refused} activity log segments were not written by this silo's devices and are left out."
        );
    }
}

struct Args {
    command: String,
    from: Option<PathBuf>,
    code: Option<Zeroizing<String>>,
    password: bool,
    to: Option<PathBuf>,
}

fn parse() -> Result<Args, String> {
    let mut raw = std::env::args().skip(1);
    let command = raw.next().unwrap_or_default();
    let mut args = Args {
        command,
        from: None,
        code: None,
        password: false,
        to: None,
    };
    while let Some(flag) = raw.next() {
        let mut value = || {
            raw.next()
                .ok_or_else(|| format!("{flag} needs a value after it"))
        };
        if flag == "--password" {
            args.password = true;
            continue;
        }
        match flag.as_str() {
            "--from" => args.from = Some(PathBuf::from(value()?)),
            "--code" => args.code = Some(Zeroizing::new(value()?)),
            "--to" => args.to = Some(PathBuf::from(value()?)),
            other => return Err(format!("I do not know the option {other}")),
        }
    }
    Ok(args)
}

fn main() -> ExitCode {
    // It holds every password of the silo in memory while it runs: no core
    // dump may carry them out, as for the app. Best effort, like there.
    let _ = silentsilo_vault::harden_process();
    // Double-clicked in Explorer: say how it is used and keep the window
    // open, instead of a console that flashes and closes.
    if std::env::args().len() == 1 {
        println!("{USAGE}");
        prompt::wait_before_closing();
        return ExitCode::FAILURE;
    }
    let args = match parse() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    if !matches!(args.command.as_str(), "list" | "extract") {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }

    let Some(from) = args.from.clone() else {
        eprintln!("--from is needed.\n\n{USAGE}");
        return ExitCode::FAILURE;
    };
    if !from.is_dir() {
        eprintln!("There is no folder at {}.", from.display());
        return ExitCode::FAILURE;
    }
    if args.command == "extract" && args.to.is_none() {
        eprintln!("Extracting needs --to, a folder to write into.\n\n{USAGE}");
        return ExitCode::FAILURE;
    }
    if args.password && args.code.is_some() {
        eprintln!("Give either --code or --password, not both.");
        return ExitCode::FAILURE;
    }
    let code = match args.code.clone() {
        Some(code) => {
            eprintln!("{CODE_ON_COMMAND_LINE}");
            code
        }
        None => match prompt::read_secret(args.password) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("Could not start: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(args, from, code))
}

async fn run(args: Args, from: PathBuf, code: Zeroizing<String>) -> ExitCode {
    let store = silentsilo_extract::folder_store(&from);

    // Reading and replaying the history comes first and prints nothing of
    // its own, for minutes on a large silo.
    println!("Reading the silo's history. A large silo takes a few minutes.");
    let secret = if args.password {
        silentsilo_extract::Secret::Password(code.as_str())
    } else {
        silentsilo_extract::Secret::RecoveryCode(code.as_str())
    };
    let backup = match silentsilo_extract::open_with(&*store, secret).await {
        Ok(backup) => backup,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    if !backup.unreadable.is_empty() {
        eprintln!(
            "{} records in this backup would not open and were left out; what they changed may be missing:",
            backup.unreadable.len()
        );
        for line in &backup.unreadable {
            eprintln!("  {line}");
        }
    }
    println!(
        "Silo {} · {} files, {} in the trash, {} password entries",
        backup.vault_id,
        backup.file_count(),
        backup.trashed_count(),
        backup.password_count()
    );

    if args.command == "list" {
        for line in silentsilo_extract::describe(&backup) {
            println!("{line}");
        }
        match silentsilo_extract::activity_log(&backup, &*store).await {
            Ok(silentsilo_extract::ActivityLog::Read(log)) => {
                println!("Activity log: {} events", log.entries.len());
                say_refused(&log);
            }
            Ok(silentsilo_extract::ActivityLog::Organisation) => println!("{ORGANISATION_LOG}"),
            Ok(silentsilo_extract::ActivityLog::None) => {}
            Err(e) => eprintln!("The activity log could not be read: {e}"),
        }
        return ExitCode::SUCCESS;
    }

    let dest = args.to.expect("checked above");
    if let Err(e) = std::fs::create_dir_all(&dest) {
        eprintln!("Could not make {}: {e}", dest.display());
        return ExitCode::FAILURE;
    }

    // Progress on one rewritten line: this runs for a long time on a large
    // silo, and a page of scrolling filenames is not progress.
    let mut last = 0usize;
    let result = silentsilo_extract::extract(&backup, &*store, &dest, &mut |done, total, _| {
        if done == total || done >= last + 25 {
            last = done;
            println!("  {done} of {total}");
        }
    })
    .await;

    match silentsilo_extract::write_activity_log(&backup, &*store, &dest).await {
        Ok(silentsilo_extract::ActivityLog::Read(log)) => {
            println!(
                "The activity log, {} events, is in _activity/ as CSV and JSON lines.",
                log.entries.len()
            );
            say_refused(&log);
        }
        Ok(silentsilo_extract::ActivityLog::Organisation) => println!("{ORGANISATION_LOG}"),
        Ok(silentsilo_extract::ActivityLog::None) => {}
        Err(e) => eprintln!("The activity log could not be read: {e}"),
    }

    match result {
        Ok(out) => {
            println!("Wrote {} files to {}", out.written, dest.display());
            if backup.password_count() > 0 {
                println!(
                    "The password entries are in _passwords/passwords.csv, and whole \
                     (passkeys, cards and all) in _passwords/entries.json, in PLAIN TEXT. \
                     Import them into a password manager and delete both files. In the \
                     CSV, a value a spreadsheet would run as a formula starts with an \
                     apostrophe: remove it from such a password after importing."
                );
            }
            if out.failed.is_empty() {
                return ExitCode::SUCCESS;
            }
            // Named, not counted, and on stderr: this is the part someone
            // has to act on, and it should survive being piped to a file.
            eprintln!("\n{} could not be written:", out.failed.len());
            for (path, why) in &out.failed {
                eprintln!("  {path}: {why}");
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
