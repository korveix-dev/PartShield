use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use partshield_core::cmd::Session;
use partshield_core::detect::{modes, SuperblockExt};
use partshield_core::raw;
use partshield_core::report::{load_prior, sign};
use partshield_core::send::layout;
use partshield_core::send::multi::{restore_many, SubvolSpec};
use partshield_core::send::restore::{restore, RestoreOptions};
use partshield_core::types::{
    ChecksumStatus, HashAlgo, StepStatus, StreamRef, Superblock, Verdict, Verification,
};
use partshield_core::types::{DiskLayout, SubvolArtifact};
use partshield_core::verify::{self, VerifyOptions};
use partshield_core::verify_subvolumes;
use partshield_core::{backup, backup_raw, partclone_version, BackupOptions, RawOptions};

/// Btrfs backups that are not trusted until they have been restored.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Do not print each command before running it.
    #[arg(long, short, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the superblock and report which backup modes are safe.
    Inspect {
        /// Device or image holding a Btrfs.
        device: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Back up and verify by restoring: a subvolume with btrfs send (the
    /// default) or a whole device sector by sector (--mode raw).
    Backup {
        /// Mounted subvolume (send) or device/image (raw). Optional with
        /// --subvol.
        source: Option<PathBuf>,
        /// Back up several subvolumes in one backup set: LABEL=PATH (repeatable),
        /// e.g. --subvol @=/ --subvol @home=/home.
        #[arg(long = "subvol", value_name = "LABEL=PATH")]
        subvols: Vec<String>,
        /// Also save the partition table, the ESP and the filesystem UUID.
        #[arg(long)]
        layout: bool,
        /// Disk holding the Btrfs, if it cannot be worked out (with --layout).
        #[arg(long)]
        disk: Option<PathBuf>,
        /// send: a subvolume with btrfs send. raw: every byte, dd style;
        /// the source must not be mounted read-write.
        #[arg(long, value_enum, default_value = "send")]
        mode: ModeArg,
        /// Folder where the stream and the report are saved.
        #[arg(long)]
        dest: PathBuf,
        /// Where to create the read-only snapshot (same filesystem).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Where to create the temporary verification image (default: --dest).
        #[arg(long)]
        scratch_dir: Option<PathBuf>,
        /// Keep the snapshot (the base for incremental backups).
        #[arg(long)]
        keep_snapshot: bool,
        /// Report of an earlier valid backup: the new one will be incremental to it.
        #[arg(long)]
        parent: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        zstd_level: i32,
        /// Hash algorithm for the streams.
        #[arg(long, value_enum, default_value = "blake3")]
        hash: HashArg,
        /// Sign the report with this ed25519 key (created with mode 0600
        /// if it does not exist; the public key goes to <path>.pub).
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// Restore the partition table and ESP saved with --layout to a disk,
    /// and optionally the original UUID on an already restored Btrfs.
    RestoreLayout {
        #[arg(long)]
        report: PathBuf,
        /// Destination disk (its partition table and ESP are rewritten).
        #[arg(long)]
        disk: PathBuf,
        /// Restored, unmounted Btrfs to give the original UUID to.
        #[arg(long)]
        btrfs_dev: Option<PathBuf>,
    },
    /// Check the ed25519 signature of a report.
    VerifyReport {
        report: PathBuf,
        /// Public key: a .pub file or the key in hex.
        #[arg(long)]
        public_key: String,
    },
    /// Verify a backup by restoring it into a temporary Btrfs.
    Verify {
        /// Streams in order (full, then incrementals), unless --report is given.
        streams: Vec<PathBuf>,
        /// Report of the backup: the stream chain and hashes are taken from it.
        #[arg(long, conflicts_with = "streams")]
        report: Option<PathBuf>,
        /// Tree that the restored data must match.
        #[arg(long)]
        against: Option<PathBuf>,
        #[arg(long, default_value = "/var/tmp")]
        scratch_dir: PathBuf,
        /// Size of the temporary image in GiB (it is sparse).
        #[arg(long, default_value_t = 64)]
        scratch_gib: u64,
        /// Accept a verification with skipped steps as successful.
        #[arg(long)]
        accept_reduced: bool,
    },
    /// Restore a backup into a mounted Btrfs.
    Restore {
        /// Streams in order (full, then incrementals), unless --report is given.
        streams: Vec<PathBuf>,
        /// Report of the backup: the stream chain and hashes are taken from it.
        #[arg(long, conflicts_with = "streams")]
        report: Option<PathBuf>,
        /// send: folder on the destination Btrfs. raw: a device at least as
        /// large, or a new file.
        #[arg(long)]
        to: PathBuf,
        /// Also create a writable subvolume with this name (e.g. home).
        #[arg(long = "as")]
        writable: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ModeArg {
    Send,
    Raw,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum HashArg {
    Blake3,
    Sha256,
}

impl From<HashArg> for HashAlgo {
    fn from(h: HashArg) -> Self {
        match h {
            HashArg::Blake3 => HashAlgo::Blake3,
            HashArg::Sha256 => HashAlgo::Sha256,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut s = Session::new(!cli.quiet);
    match run(cli.command, &mut s) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command, s: &mut Session) -> Result<ExitCode> {
    match command {
        Command::Inspect { device, json } => {
            let sb = Superblock::read_from(&device)?;
            let assessments = modes::assess(&sb.features, partclone_version(s));
            if json {
                let v = serde_json::json!({ "superblock": sb, "modes": assessments });
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_superblock(&sb);
                println!("\nBackup modes:");
                for a in &assessments {
                    let mark = if a.allowed { "yes" } else { "NO" };
                    println!("  {:<10} {mark}", format!("{:?}", a.mode).to_lowercase());
                    for r in &a.reasons {
                        println!("             - {r}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Backup {
            source,
            subvols,
            layout,
            disk,
            mode,
            dest,
            snapshot_dir,
            scratch_dir,
            keep_snapshot,
            parent,
            zstd_level,
            hash,
            sign_key,
        } => {
            if matches!(mode, ModeArg::Raw)
                && (parent.is_some() || keep_snapshot || snapshot_dir.is_some())
            {
                bail!(
                    "--parent, --keep-snapshot and --snapshot-dir are only valid with --mode send"
                );
            }
            let specs: Vec<(String, PathBuf)> = subvols
                .iter()
                .map(|s| match s.split_once('=') {
                    Some((l, p)) if !l.is_empty() && !p.is_empty() => {
                        Ok((l.to_string(), PathBuf::from(p)))
                    }
                    _ => Err(anyhow::anyhow!("--subvol expects LABEL=PATH, not {s:?}")),
                })
                .collect::<Result<_>>()?;
            let subvolumes: Vec<SubvolSpec> = specs
                .iter()
                .map(|(label, source)| SubvolSpec { label, source })
                .collect();
            let source = match (source, specs.first()) {
                (Some(s), _) => s,
                (None, Some((_, first))) => first.clone(),
                (None, None) => bail!("give the source or at least one --subvol"),
            };
            if matches!(mode, ModeArg::Raw) && (!subvolumes.is_empty() || layout) {
                bail!("--subvol and --layout are only valid with --mode send");
            }
            let (report, path) = match mode {
                ModeArg::Raw => backup_raw(
                    s,
                    &RawOptions {
                        device: &source,
                        dest_dir: &dest,
                        scratch_dir: scratch_dir.as_deref(),
                        zstd_level,
                        hash: hash.into(),
                        sign_key: sign_key.as_deref(),
                    },
                )?,
                ModeArg::Send => backup(
                    s,
                    &BackupOptions {
                        source: &source,
                        dest_dir: &dest,
                        snapshot_dir: snapshot_dir.as_deref(),
                        scratch_dir: scratch_dir.as_deref(),
                        keep_snapshot,
                        zstd_level,
                        parent_report: parent.as_deref(),
                        hash: hash.into(),
                        sign_key: sign_key.as_deref(),
                        subvolumes: &subvolumes,
                        capture_layout: layout,
                        disk: disk.as_deref(),
                    },
                )?,
            };
            for it in &report.subvolumes {
                println!(
                    "Subvolume {}: {} ({} bytes, {})",
                    it.label,
                    it.artifact.stream.display(),
                    it.artifact.compressed_bytes,
                    it.artifact.digest
                );
            }
            if let Some(l) = &report.layout {
                println!(
                    "Layout: UUID {}, partition table {}, ESP {}",
                    l.fs_uuid.as_deref().unwrap_or("?"),
                    if l.partition_table.is_some() {
                        "saved"
                    } else {
                        "no"
                    },
                    if l.esp.is_some() { "saved" } else { "no" }
                );
            }
            if let Some(a) = &report.artifact {
                println!(
                    "\nStream: {} ({} bytes, {})",
                    a.stream.display(),
                    a.compressed_bytes,
                    a.digest
                );
            }
            if let Some(v) = &report.verification {
                print_verification(v);
            }
            if let Some(e) = &report.error {
                println!("\nError: {e}");
            }
            println!("Report: {}", path.display());
            println!("HTML report: {}", path.with_extension("html").display());
            if report.signature.is_some() {
                println!("Signed with ed25519");
            }
            Ok(verdict_exit(report.verdict(), false))
        }
        Command::Verify {
            streams,
            report,
            against,
            scratch_dir,
            scratch_gib,
            accept_reduced,
        } => {
            if let Some((stream, image)) = report
                .as_deref()
                .map(raw::load_from_report)
                .transpose()?
                .flatten()
            {
                let v = raw::verify(s, &stream, &image, &scratch_dir)?;
                print_verification(&v);
                return Ok(verdict_exit(v.verdict, accept_reduced));
            }
            if let Some(items) = report.as_deref().and_then(|p| multi_items(p).transpose()) {
                let v = verify_subvolumes(s, &items?, &scratch_dir, scratch_gib << 30)?;
                print_verification(&v);
                return Ok(verdict_exit(v.verdict, accept_reduced));
            }
            let (chain, snapshot) = chain(report, streams)?;
            // Without --against, compare with the backup's own snapshot if it was kept.
            let reference = against.or(snapshot.filter(|p| p.exists()));
            let v = verify::verify(
                s,
                &VerifyOptions {
                    streams: &chain,
                    reference: reference.as_deref(),
                    scratch_dir: &scratch_dir,
                    scratch_size: scratch_gib << 30,
                },
            )?;
            print_verification(&v);
            Ok(verdict_exit(v.verdict, accept_reduced))
        }
        Command::RestoreLayout {
            report,
            disk,
            btrfs_dev,
        } => {
            let v = partshield_core::report::load_report_value(&report)?;
            let mut layout: DiskLayout = serde_json::from_value(v["layout"].clone())
                .ok()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{} has no disk layout (the backup was made without --layout)",
                        report.display()
                    )
                })?;
            let dir = report.parent().unwrap_or(Path::new("."));
            for r in [
                &mut layout.partition_table,
                &mut layout.partition_table_dump,
                &mut layout.esp,
            ]
            .into_iter()
            .flatten()
            {
                if !r.path.exists() {
                    if let Some(f) = r.path.file_name() {
                        r.path = dir.join(f);
                    }
                }
            }
            let done = layout::restore_layout(
                s,
                &layout::LayoutRestoreOptions {
                    layout: &layout,
                    target_disk: &disk,
                    btrfs_device: btrfs_dev.as_deref(),
                },
            )?;
            println!(
                "\nPartition table: {}. ESP: {}. UUID: {}",
                if done.partition_table {
                    "restored"
                } else {
                    "no"
                },
                done.esp.map_or("no".into(), |(off, len)| format!(
                    "{len} bytes at byte {off}"
                )),
                done.fs_uuid.as_deref().unwrap_or("unchanged")
            );
            for n in &done.notes {
                println!("  - {n}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyReport { report, public_key } => {
            let path = Path::new(&public_key);
            let pk = if path.exists() {
                sign::load_public_key(path)?
            } else {
                sign::parse_public_key(&public_key)?
            };
            partshield_core::report::verify_signature(&std::fs::read_to_string(&report)?, &pk)?;
            println!("Signature OK: {}", report.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Restore {
            streams,
            report,
            to,
            writable,
        } => {
            if let Some((stream, image)) = report
                .as_deref()
                .map(raw::load_from_report)
                .transpose()?
                .flatten()
            {
                if writable.is_some() {
                    bail!("--as is only valid for backups made in send mode");
                }
                let d = raw::restore_to(s, &stream, &image, &to)?;
                println!("\nRestored bit for bit to {} ({d})", to.display());
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(items) = report.as_deref().and_then(|p| multi_items(p).transpose()) {
                if writable.is_some() {
                    bail!("in a backup set of several subvolumes each one is restored under its label; --as is not needed");
                }
                for (label, r) in restore_many(s, &items?, &to)? {
                    println!(
                        "Restored {label}: {}",
                        r.writable.as_ref().unwrap_or(&r.received).display()
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            let (chain, _) = chain(report, streams)?;
            let r = restore(
                s,
                &RestoreOptions {
                    streams: &chain,
                    target: &to,
                    writable_name: writable.as_deref(),
                },
            )?;
            println!("\nRestored: {} ({})", r.received.display(), r.detail);
            if let Some(w) = &r.writable {
                println!("Writable subvolume: {}", w.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Subvolúmenes de un informe de varios; `None` si el informe es de uno solo.
fn multi_items(report: &Path) -> Result<Option<Vec<SubvolArtifact>>> {
    let v = partshield_core::report::load_report_value(report)?;
    if v["subvolumes"].as_array().map_or(true, |a| a.is_empty()) {
        return Ok(None);
    }
    let mut items: Vec<SubvolArtifact> = serde_json::from_value(v["subvolumes"].clone())?;
    let dir = report.parent().unwrap_or(Path::new("."));
    for link in items.iter_mut().flat_map(|i| i.chain.iter_mut()) {
        if !link.path.exists() {
            if let Some(f) = link.path.file_name() {
                link.path = dir.join(f);
            }
        }
    }
    Ok(Some(items))
}

/// The streams to work on, from a report (plus its snapshot) or given in
/// order on the command line.
fn chain(
    report: Option<PathBuf>,
    streams: Vec<PathBuf>,
) -> Result<(Vec<StreamRef>, Option<PathBuf>)> {
    match report {
        Some(path) => {
            let prior = load_prior(&path)?;
            if !prior.valid {
                eprintln!(
                    "warning: {} is not a valid backup; using it anyway",
                    path.display()
                );
            }
            Ok((prior.chain, Some(prior.snapshot)))
        }
        None if streams.is_empty() => bail!("give the streams or --report"),
        None => Ok((streams.into_iter().map(StreamRef::plain).collect(), None)),
    }
}

fn print_superblock(sb: &Superblock) {
    println!("fsid:        {}", sb.fsid);
    println!("label:       {}", sb.label);
    println!(
        "size:        {} bytes ({} used)",
        sb.total_bytes, sb.bytes_used
    );
    println!("devices:    {:>2}", sb.num_devices);
    println!(
        "chunk_root:  {} (level {})",
        sb.chunk_root, sb.chunk_root_level
    );
    let csum = match sb.checksum {
        ChecksumStatus::Valid => "crc32c OK".to_string(),
        ChecksumStatus::NotVerified { csum_type } => format!("type {csum_type}, not verified"),
    };
    println!("checksum:    {csum}");
    println!("compat_ro:   {}", sb.features.compat_ro.names().join(", "));
    println!("incompat:    {}", sb.features.incompat.names().join(", "));
}

fn print_verification(v: &Verification) {
    println!("\nVerification:");
    for st in &v.steps {
        let mark = match st.status {
            StepStatus::Passed => "ok  ",
            StepStatus::Failed => "FAIL",
            StepStatus::Skipped => "skip",
            StepStatus::NotApplicable => "n/a ",
        };
        println!("  [{mark}] {:<11} {}", st.name, st.detail);
    }
    if let Some(c) = &v.comparison {
        for d in &c.differences {
            println!("         - {d}");
        }
    }
    let verdict = match v.verdict {
        Verdict::Valid => "VALID BACKUP: restored and verified",
        Verdict::Reduced => "REDUCED VERIFICATION: some steps were skipped",
        Verdict::Invalid => "INVALID BACKUP: do not rely on it as your only backup",
    };
    println!("\n{verdict}");
}

fn verdict_exit(v: Verdict, accept_reduced: bool) -> ExitCode {
    match v {
        Verdict::Valid => ExitCode::SUCCESS,
        Verdict::Reduced if accept_reduced => ExitCode::SUCCESS,
        Verdict::Reduced => ExitCode::from(2),
        Verdict::Invalid => ExitCode::FAILURE,
    }
}
