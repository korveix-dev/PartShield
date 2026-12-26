//! Raw mode end to end on a real Btrfs with BLOCK_GROUP_TREE.
//!
//! Needs root and loop devices: `PARTSHIELD_SANDBOX=1 PARTSHIELD_E2E=1 cargo test --test raw_e2e`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use partshield_core::cmd::Session;
use partshield_core::raw::{self, load_from_report};
use partshield_core::report::sign;
use partshield_core::types::{HashAlgo, StepStatus, Verdict, Verification};
use partshield_core::verify::compare::compare_trees;
use partshield_core::verify::{COMPARACION, ESTRUCTURA, MONTAJE, MUESTRA, RESTAURAR};
use partshield_core::{backup_raw, RawOptions};

fn sh(program: &str, args: &[&str]) -> String {
    for a in args {
        assert!(
            !a.starts_with("/dev/") || a.starts_with("/dev/loop"),
            "loop devices only: {a}"
        );
    }
    let out = Command::new(program).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// File + loop, with unmount and detach guaranteed.
struct Loop {
    dev: String,
    mnt: PathBuf,
}

impl Loop {
    fn new(dir: &Path, name: &str, size: u64) -> Self {
        let img = dir.join(format!("{name}.img"));
        fs::File::create(&img).unwrap().set_len(size).unwrap();
        let dev = sh("losetup", &["--find", "--show", img.to_str().unwrap()]);
        let mnt = dir.join(format!("{name}-mnt"));
        fs::create_dir(&mnt).unwrap();
        Loop { dev, mnt }
    }

    fn mount(&self, opts: &str) {
        sh(
            "mount",
            &["-o", opts, &self.dev, self.mnt.to_str().unwrap()],
        );
    }

    fn umount(&self) {
        sh("umount", &[self.mnt.to_str().unwrap()]);
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.mnt).status();
        let _ = Command::new("losetup")
            .arg("--detach")
            .arg(&self.dev)
            .status();
    }
}

fn step(v: &Verification, name: &str) -> StepStatus {
    v.steps.iter().find(|s| s.name == name).unwrap().status
}

#[test]
fn raw_image_backup_verify_restore() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let origin = Loop::new(tmp.path(), "origen", 512 << 20);
    sh(
        "mkfs.btrfs",
        &["-q", "-O", "block-group-tree", "-L", "origen", &origin.dev],
    );
    origin.mount("compress=zstd");
    fs::create_dir(origin.mnt.join("fotos")).unwrap();
    let noise: Vec<u8> = (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    fs::write(origin.mnt.join("fotos/grande.bin"), &noise).unwrap();
    fs::write(origin.mnt.join("notas.txt"), "imagen sector a sector\n").unwrap();
    sh("sync", &[]);

    let dest = tmp.path().join("copias");
    let key = tmp.path().join("clave");
    let opts = RawOptions {
        device: Path::new(&origin.dev),
        dest_dir: &dest,
        scratch_dir: Some(tmp.path()),
        zstd_level: 3,
        hash: HashAlgo::Blake3,
        sign_key: Some(&key),
    };

    // 1. Mounted read-write: it refuses and leaves no stream.
    let (refused, _) = backup_raw(&mut Session::new(false), &opts).unwrap();
    assert_eq!(refused.verdict(), Verdict::Invalid);
    assert!(
        refused
            .error
            .as_deref()
            .unwrap()
            .contains("is mounted read-write at"),
        "{:?}",
        refused.error
    );
    assert!(refused.artifact.is_none());

    // 2. Read-only: valid backup with all five steps.
    sh("mount", &["-o", "remount,ro", origin.mnt.to_str().unwrap()]);
    let (report, report_path) = backup_raw(&mut Session::new(false), &opts).unwrap();
    let v = report.verification.as_ref().unwrap();
    assert_eq!(
        report.verdict(),
        Verdict::Valid,
        "{:?} {:#?}",
        report.error,
        v.steps
    );
    let names: Vec<_> = v.steps.iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        [RESTAURAR, ESTRUCTURA, MONTAJE, COMPARACION, MUESTRA]
    );
    assert!(
        report.superblock.is_some(),
        "it must record the detected Btrfs"
    );
    // Signed report, and an HTML one next to the JSON.
    assert!(report.signature.is_some());
    let pk = sign::load_public_key(&key.with_extension("pub")).unwrap();
    let json = fs::read_to_string(&report_path).unwrap();
    sign::verify_signature(&json, &pk).unwrap();
    assert!(json.contains("\"size_bytes\": 536870912"));
    assert!(sign::verify_signature(&json.replace("\"raw\"", "\"raw\" "), &pk).is_ok());
    assert!(json.contains("\"size_bytes\": 536870912"));
    assert!(sign::verify_signature(
        &json.replacen("\"size_bytes\": 536870912", "\"size_bytes\": 536870913", 1),
        &pk
    )
    .is_err());
    let html = fs::read_to_string(report_path.with_extension("html")).unwrap();
    assert!(html.contains("Verdict: VALID BACKUP</h1>"));
    let image = report.raw.clone().unwrap();
    assert_eq!(image.size_bytes, 512 << 20);
    let artifact = report.artifact.as_ref().unwrap();
    assert!(
        artifact.compressed_bytes < image.size_bytes / 20,
        "empty space must compress"
    );

    // 3. Restore onto another loop of the same size and mount it: same files.
    let (stream, loaded) = load_from_report(&report_path).unwrap().unwrap();
    assert_eq!(loaded, image);
    let copy = Loop::new(tmp.path(), "copia", 512 << 20);
    raw::restore_to(
        &mut Session::new(false),
        &stream,
        &image,
        Path::new(&copy.dev),
    )
    .unwrap();
    copy.mount("ro");
    let c = compare_trees(&origin.mnt, &copy.mnt).unwrap();
    assert!(c.identical(), "{:?}", c.differences);
    copy.umount();

    // 4. A smaller destination is refused without writing.
    let small = Loop::new(tmp.path(), "pequeno", 256 << 20);
    let err = raw::restore_to(
        &mut Session::new(false),
        &stream,
        &image,
        Path::new(&small.dev),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("the destination must be at least as large"),
        "{err:#}"
    );

    // 5. The source changes after the backup: the sample catches it.
    origin.umount();
    origin.mount("rw");
    fs::write(origin.mnt.join("notas.txt"), "cambiado después\n").unwrap();
    sh(
        "btrfs",
        &["filesystem", "sync", origin.mnt.to_str().unwrap()],
    );
    origin.umount();
    // Writing more data so that the change hits sampled blocks is not
    // deterministic; it is forced by touching the start, which is always sampled.
    let mut dev = fs::OpenOptions::new()
        .write(true)
        .open(&origin.dev)
        .unwrap();
    std::io::Write::write_all(&mut dev, &[0xAB; 512]).unwrap();
    drop(dev);
    let v = raw::verify(&mut Session::new(false), &stream, &image, tmp.path()).unwrap();
    assert_eq!(v.verdict, Verdict::Invalid);
    assert_eq!(step(&v, MUESTRA), StepStatus::Failed);
    assert_eq!(step(&v, COMPARACION), StepStatus::Passed);

    let loops = sh(
        "losetup",
        &["--list", "--noheadings", "--output", "BACK-FILE"],
    );
    // Only this test's own: other tests verify at the same time.
    let mine = format!("{}/partshield-raw-verify", tmp.path().display());
    assert!(!loops.contains(&mine), "{loops}");
}

/// The filesystems of a whole disk (EFI, Windows, Linux…) pass the
/// "structure" step with their own read-only fsck, and the backup comes out
/// valid, not "reduced".
#[test]
fn raw_image_checks_structure_of_other_filesystems() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let have = |p: &str| {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {p}"))
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let cases: [(&str, &[&str], &str); 6] = [
        ("mkfs.ext3", &["-q"], "e2fsck"),
        ("mkfs.ext4", &["-q"], "e2fsck"),
        ("mkfs.vfat", &[], "fsck.vfat"),
        ("mkfs.exfat", &[], "fsck.exfat"),
        ("mkfs.xfs", &["-q"], "xfs_repair"),
        ("mkfs.ntfs", &["-Q", "-q", "-F"], "ntfsfix"),
    ];
    for (mkfs, args, checker) in cases {
        if !have(mkfs) || !have(checker) {
            eprintln!("skipped {mkfs}: {mkfs} or {checker} is missing");
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let origin = Loop::new(tmp.path(), "origen", 320 << 20);
        let mut a = args.to_vec();
        a.push(&origin.dev);
        sh(mkfs, &a);
        let mounted = Command::new("mount")
            .arg(&origin.dev)
            .arg(&origin.mnt)
            .status()
            .is_ok_and(|st| st.success());
        if !mounted {
            eprintln!("skipped {mkfs}: this kernel cannot mount it");
            continue;
        }
        fs::write(origin.mnt.join("nota.txt"), "hola\n").unwrap();
        sh("sync", &[]);
        origin.umount();

        let dest = tmp.path().join("copias");
        let (report, _) = backup_raw(
            &mut Session::new(false),
            &RawOptions {
                device: Path::new(&origin.dev),
                dest_dir: &dest,
                scratch_dir: Some(tmp.path()),
                zstd_level: 3,
                hash: HashAlgo::Blake3,
                sign_key: None,
            },
        )
        .unwrap();
        let v = report.verification.as_ref().unwrap();
        assert_eq!(
            step(v, ESTRUCTURA),
            StepStatus::Passed,
            "{mkfs}: {:#?}",
            v.steps
        );
        assert_eq!(report.verdict(), Verdict::Valid, "{mkfs}: {:#?}", v.steps);
    }
}

/// ext3 and ext4, end to end: valid backup with all five steps, and once
/// restored onto another device it is bit-for-bit identical, passes `e2fsck`
/// and mounts with the same files.
#[test]
fn ext3_and_ext4_backup_verify_and_restore() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    for fs_name in ["ext3", "ext4"] {
        let tmp = tempfile::tempdir().unwrap();
        let origin = Loop::new(tmp.path(), "origen", 256 << 20);
        sh(
            &format!("mkfs.{fs_name}"),
            &["-q", "-L", "datos", &origin.dev],
        );
        origin.mount("rw");
        fs::create_dir(origin.mnt.join("docs")).unwrap();
        let noise: Vec<u8> = (0..2_000_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        fs::write(origin.mnt.join("docs/grande.bin"), &noise).unwrap();
        fs::write(origin.mnt.join("nota.txt"), "hola\n").unwrap();
        origin.umount();
        assert_eq!(
            raw::ext_state(Path::new(&origin.dev)),
            raw::ExtState::Clean,
            "{fs_name}"
        );

        let dest = tmp.path().join("copias");
        let (report, report_path) = backup_raw(
            &mut Session::new(false),
            &RawOptions {
                device: Path::new(&origin.dev),
                dest_dir: &dest,
                scratch_dir: Some(tmp.path()),
                zstd_level: 3,
                hash: HashAlgo::Blake3,
                sign_key: None,
            },
        )
        .unwrap();
        let v = report.verification.as_ref().unwrap();
        assert_eq!(
            report.verdict(),
            Verdict::Valid,
            "{fs_name}: {:?} {:#?}",
            report.error,
            v.steps
        );
        for name in [RESTAURAR, ESTRUCTURA, MONTAJE, COMPARACION, MUESTRA] {
            assert_eq!(step(v, name), StepStatus::Passed, "{fs_name} {name}");
        }

        let (stream, image) = load_from_report(&report_path).unwrap().unwrap();
        let copy = Loop::new(tmp.path(), "copia", 256 << 20);
        let digest = raw::restore_to(
            &mut Session::new(false),
            &stream,
            &image,
            Path::new(&copy.dev),
        )
        .unwrap();
        assert_eq!(digest, image.content_digest, "{fs_name}");
        sh("e2fsck", &["-f", "-n", &copy.dev]);
        origin.mount("ro");
        copy.mount("ro");
        let c = compare_trees(&origin.mnt, &copy.mnt).unwrap();
        assert!(c.identical(), "{fs_name}: {:?}", c.differences);
        assert_eq!(
            fs::read(copy.mnt.join("docs/grande.bin")).unwrap(),
            noise,
            "{fs_name}"
        );
        copy.umount();
        origin.umount();
    }
}

/// An ext3 or ext4 that was not closed (Linux hibernated, frozen or powered
/// off by force) has a pending journal. The backup is faithful, but it never
/// comes out valid nor is it reported as broken: "structure" is skipped and
/// explains how to close it, and the mount is done without replaying the journal.
#[test]
fn raw_image_of_unclean_ext_is_never_valid_nor_invalid() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    for fs_name in ["ext3", "ext4"] {
        let tmp = tempfile::tempdir().unwrap();
        // The image file is copied while the filesystem is mounted: that is
        // what is left on disk when the machine powers off without unmounting.
        let live = Loop::new(tmp.path(), "vivo", 128 << 20);
        sh(&format!("mkfs.{fs_name}"), &["-q", &live.dev]);
        live.mount("rw");
        fs::write(live.mnt.join("nota.txt"), "hola\n").unwrap();
        sh("sync", &[]);
        let unclean = tmp.path().join("origen.img");
        sh(
            "cp",
            &[
                "--sparse=always",
                tmp.path().join("vivo.img").to_str().unwrap(),
                unclean.to_str().unwrap(),
            ],
        );
        live.umount();
        let dev = sh("losetup", &["--find", "--show", unclean.to_str().unwrap()]);
        let origin = Loop {
            dev,
            mnt: tmp.path().join("origen-mnt"),
        };
        fs::create_dir(&origin.mnt).unwrap();
        assert!(
            matches!(
                raw::ext_state(Path::new(&origin.dev)),
                raw::ExtState::NotClean(_)
            ),
            "{fs_name}"
        );
        let before = fs::read(&unclean).unwrap();

        let dest = tmp.path().join("copias");
        let (report, _) = backup_raw(
            &mut Session::new(false),
            &RawOptions {
                device: Path::new(&origin.dev),
                dest_dir: &dest,
                scratch_dir: Some(tmp.path()),
                zstd_level: 3,
                hash: HashAlgo::Blake3,
                sign_key: None,
            },
        )
        .unwrap();
        let v = report.verification.as_ref().unwrap();
        assert_eq!(
            report.verdict(),
            Verdict::Reduced,
            "{fs_name}: {:?} {:#?}",
            report.error,
            v.steps
        );
        assert_eq!(step(v, ESTRUCTURA), StepStatus::Skipped, "{fs_name}");
        let why = &v
            .steps
            .iter()
            .find(|s| s.name == ESTRUCTURA)
            .unwrap()
            .detail;
        assert!(why.contains("journal"), "{fs_name}: {why}");
        assert_eq!(step(v, MONTAJE), StepStatus::Passed, "{fs_name}");
        let how = &v.steps.iter().find(|s| s.name == MONTAJE).unwrap().detail;
        assert!(how.contains("noload"), "{fs_name}: {how}");
        assert_eq!(step(v, COMPARACION), StepStatus::Passed, "{fs_name}");
        // The source was not touched: neither the backup nor the checks
        // replay its journal.
        assert_eq!(fs::read(&unclean).unwrap(), before, "{fs_name}");
    }
}

/// Without a journal (ext2, or ext4 created without one), an unfinished
/// shutdown leaves a single sign: the clean-unmount flag is missing. Even if
/// `e2fsck` and the mount pass, the backup does not come out valid:
/// "structure" is skipped and says why.
#[test]
fn raw_image_of_ext_without_journal_not_unmounted_is_never_valid() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let cases: [(&str, &[&str]); 2] = [
        ("mkfs.ext2", &["-q"]),
        ("mkfs.ext4", &["-q", "-O", "^has_journal"]),
    ];
    for (mkfs, args) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let origin = Loop::new(tmp.path(), "origen", 128 << 20);
        let mut a = args.to_vec();
        a.push(&origin.dev);
        sh(mkfs, &a);
        origin.mount("rw");
        fs::write(origin.mnt.join("nota.txt"), "hola\n").unwrap();
        origin.umount();
        assert_eq!(
            raw::ext_state(Path::new(&origin.dev)),
            raw::ExtState::Clean,
            "{mkfs}"
        );
        // What the kernel leaves while it is mounted for writing, and what
        // remains if the machine powers off then: no flag.
        sh("debugfs", &["-w", "-R", "ssv state 0", &origin.dev]);
        assert!(
            matches!(
                raw::ext_state(Path::new(&origin.dev)),
                raw::ExtState::NotClean(_)
            ),
            "{mkfs}"
        );

        let dest = tmp.path().join("copias");
        let (report, _) = backup_raw(
            &mut Session::new(false),
            &RawOptions {
                device: Path::new(&origin.dev),
                dest_dir: &dest,
                scratch_dir: Some(tmp.path()),
                zstd_level: 3,
                hash: HashAlgo::Blake3,
                sign_key: None,
            },
        )
        .unwrap();
        let v = report.verification.as_ref().unwrap();
        assert_eq!(
            report.verdict(),
            Verdict::Reduced,
            "{mkfs}: {:?} {:#?}",
            report.error,
            v.steps
        );
        assert_eq!(step(v, ESTRUCTURA), StepStatus::Skipped, "{mkfs}");
        let why = &v
            .steps
            .iter()
            .find(|s| s.name == ESTRUCTURA)
            .unwrap()
            .detail;
        assert!(
            why.contains("found no errors, but") && why.contains("not cleanly unmounted"),
            "{mkfs}: {why}"
        );
        assert_eq!(step(v, MONTAJE), StepStatus::Passed, "{mkfs}");
        let how = &v.steps.iter().find(|s| s.name == MONTAJE).unwrap().detail;
        assert!(!how.contains("noload"), "{mkfs}: {how}");
        assert_eq!(step(v, COMPARACION), StepStatus::Passed, "{mkfs}");
    }
}

/// Windows hibernated or shut down with fast startup leaves `hiberfil.sys`
/// with the "hibr" mark. The backup is faithful, but it never comes out
/// valid: "structure" is skipped and explains how to close it.
#[test]
fn raw_image_of_hibernated_ntfs_is_never_valid() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let have = |p: &str| {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {p}"))
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("mkfs.ntfs") || !have("ntfs-3g.probe") {
        eprintln!("skipped: ntfs-3g is missing");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let origin = Loop::new(tmp.path(), "origen", 200 << 20);
    sh("mkfs.ntfs", &["-Q", "-q", "-F", &origin.dev]);
    sh(
        "mount",
        &["-t", "ntfs-3g", &origin.dev, origin.mnt.to_str().unwrap()],
    );
    let mut hiber = b"hibr".to_vec();
    hiber.resize(8192, 0);
    fs::write(origin.mnt.join("hiberfil.sys"), hiber).unwrap();
    origin.umount();

    // The probe alone, on the read-write source: it detects it and does
    // not change a single byte.
    let before = sh("sha256sum", &[&origin.dev]);
    let state = raw::ntfs_state(&mut Session::new(false), Path::new(&origin.dev));
    assert!(matches!(state, raw::NtfsState::NotClean(_)), "{state:?}");
    assert_eq!(
        sh("sha256sum", &[&origin.dev]),
        before,
        "the probe touched the source"
    );

    let dest = tmp.path().join("copias");
    let (report, _) = backup_raw(
        &mut Session::new(false),
        &RawOptions {
            device: Path::new(&origin.dev),
            dest_dir: &dest,
            scratch_dir: Some(tmp.path()),
            zstd_level: 3,
            hash: HashAlgo::Blake3,
            sign_key: None,
        },
    )
    .unwrap();
    assert_eq!(
        sh("sha256sum", &[&origin.dev]),
        before,
        "the backup touched the source"
    );
    let v = report.verification.as_ref().unwrap();
    assert_eq!(report.verdict(), Verdict::Reduced, "{:#?}", v.steps);
    let st = v.steps.iter().find(|s| s.name == ESTRUCTURA).unwrap();
    assert_eq!(st.status, StepStatus::Skipped);
    assert!(st.detail.contains("shutdown /s /t 0"), "{}", st.detail);
    assert_eq!(step(v, COMPARACION), StepStatus::Passed);
}

/// Real case (100 MiB EFI on a Chuwi): a FAT32 with the dirty bit makes
/// `fsck.vfat -n` exit with 1, but the backup is identical to the source. It
/// is not a bad backup: it stays reduced and says the original was already like this.
#[test]
fn raw_image_of_fat_with_dirty_bit_is_reduced_not_invalid() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let origin = Loop::new(tmp.path(), "origen", 100 << 20);
    sh("mkfs.vfat", &["-I", "-F", "32", &origin.dev]);
    // FAT32 dirty bit: byte 0x41 of the boot sector, bit 0.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&origin.dev)
            .unwrap();
        f.seek(SeekFrom::Start(0x41)).unwrap();
        f.write_all(&[0x01]).unwrap();
        f.sync_all().unwrap();
    }
    let fsck = Command::new("fsck.vfat")
        .args(["-n", &origin.dev])
        .output()
        .unwrap();
    assert_eq!(fsck.status.code(), Some(1), "the source must give fsck 1");

    let dest = tmp.path().join("copias");
    let (report, _) = backup_raw(
        &mut Session::new(false),
        &RawOptions {
            device: Path::new(&origin.dev),
            dest_dir: &dest,
            scratch_dir: Some(tmp.path()),
            zstd_level: 3,
            hash: HashAlgo::Blake3,
            sign_key: None,
        },
    )
    .unwrap();
    let v = report.verification.as_ref().unwrap();
    let st = v.steps.iter().find(|s| s.name == ESTRUCTURA).unwrap();
    assert_eq!(st.status, StepStatus::Skipped, "{:#?}", v.steps);
    assert!(
        st.detail
            .starts_with("the original was already like this: this FAT partition is marked as"),
        "{}",
        st.detail
    );
    assert!(st.detail.contains("Dirty bit is set"), "{}", st.detail);
    // The overall verdict depends on this kernel mounting FAT.
    let kernel_has_vfat = fs::read_to_string("/proc/filesystems")
        .is_ok_and(|f| f.lines().any(|l| l.trim_end().ends_with("vfat")));
    if kernel_has_vfat {
        assert_eq!(step(v, MONTAJE), StepStatus::Passed);
        assert_eq!(report.verdict(), Verdict::Reduced, "{:#?}", v.steps);
    } else {
        eprintln!("this kernel cannot mount vfat: mount and verdict not checked");
    }
    assert_eq!(step(v, COMPARACION), StepStatus::Passed);
    assert_eq!(step(v, MUESTRA), StepStatus::Passed);
}

/// Real case (the same EFI, now without the dirty bit): only the FSInfo
/// free-cluster counter is stale. `fsck.vfat -n` exits with 1, but it is
/// not a structure problem: the step counts as passed.
#[test]
fn raw_image_of_fat_with_stale_free_count_passes_structure() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let origin = Loop::new(tmp.path(), "origen", 100 << 20);
    sh("mkfs.vfat", &["-I", "-F", "32", &origin.dev]);
    // FSInfo: sector 1, free-cluster counter at byte 488.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&origin.dev)
            .unwrap();
        f.seek(SeekFrom::Start(512 + 488)).unwrap();
        f.write_all(&1234u32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    let fsck = Command::new("fsck.vfat")
        .args(["-n", &origin.dev])
        .output()
        .unwrap();
    assert_eq!(fsck.status.code(), Some(1), "the source must give fsck 1");

    let dest = tmp.path().join("copias");
    let (report, _) = backup_raw(
        &mut Session::new(false),
        &RawOptions {
            device: Path::new(&origin.dev),
            dest_dir: &dest,
            scratch_dir: Some(tmp.path()),
            zstd_level: 3,
            hash: HashAlgo::Blake3,
            sign_key: None,
        },
    )
    .unwrap();
    let v = report.verification.as_ref().unwrap();
    let st = v.steps.iter().find(|s| s.name == ESTRUCTURA).unwrap();
    assert_eq!(st.status, StepStatus::Passed, "{:#?}", v.steps);
    assert!(
        st.detail.contains("informational free-space counter"),
        "{}",
        st.detail
    );
    assert!(st.detail.contains("1234 vs. really"), "{}", st.detail);
    let kernel_has_vfat = fs::read_to_string("/proc/filesystems")
        .is_ok_and(|f| f.lines().any(|l| l.trim_end().ends_with("vfat")));
    if kernel_has_vfat {
        assert_eq!(report.verdict(), Verdict::Valid, "{:#?}", v.steps);
    } else {
        eprintln!("this kernel cannot mount vfat: mount and verdict not checked");
    }
}

/// Whole disk in a single file: verification goes into each partition
/// (fsck and mount) and the backup comes out valid. The unformatted
/// partition does not count.
#[test]
fn raw_image_of_whole_disk_checks_each_partition() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("disco.img");
    fs::File::create(&img).unwrap().set_len(700 << 20).unwrap();
    let script = "label: gpt\n,64M\n,16M\n,\n";
    let mut child = Command::new("sfdisk")
        .arg("-q")
        .arg(&img)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // Format each partition by its offset (without relying on partscan).
    let table: serde_json::Value =
        serde_json::from_str(&sh("sfdisk", &["--json", img.to_str().unwrap()])).unwrap();
    let parts = table["partitiontable"]["partitions"].as_array().unwrap();
    let part_loop = |i: usize| {
        let (start, size) = (
            parts[i]["start"].as_u64().unwrap() * 512,
            parts[i]["size"].as_u64().unwrap() * 512,
        );
        sh(
            "losetup",
            &[
                "--find",
                "--show",
                "--offset",
                &start.to_string(),
                "--sizelimit",
                &size.to_string(),
                img.to_str().unwrap(),
            ],
        )
    };
    let p1 = part_loop(0);
    sh("mkfs.ext4", &["-q", &p1]);
    sh("losetup", &["--detach", &p1]);
    let p3 = part_loop(2);
    sh("mkfs.btrfs", &["-q", &p3]);
    sh("losetup", &["--detach", &p3]);

    let disk = sh("losetup", &["--find", "--show", img.to_str().unwrap()]);
    let dest = tmp.path().join("copias");
    let result = backup_raw(
        &mut Session::new(false),
        &RawOptions {
            device: Path::new(&disk),
            dest_dir: &dest,
            scratch_dir: Some(tmp.path()),
            zstd_level: 3,
            hash: HashAlgo::Blake3,
            sign_key: None,
        },
    );
    sh("losetup", &["--detach", &disk]);
    let (report, _) = result.unwrap();
    let v = report.verification.as_ref().unwrap();
    assert_eq!(report.verdict(), Verdict::Valid, "{:#?}", v.steps);
    let st = v.steps.iter().find(|s| s.name == ESTRUCTURA).unwrap();
    assert!(st.detail.contains("partition 1"), "{}", st.detail);
    assert!(st.detail.contains("partition 3"), "{}", st.detail);
    assert!(!st.detail.contains("partition 2"), "{}", st.detail);
}

/// A clean NTFS is recognised as such without touching it, and "cannot
/// tell" is not "clean": when it cannot be probed, the state is unknown.
#[test]
fn ntfs_probe_is_read_only_and_unknown_is_not_clean() {
    if std::env::var_os("PARTSHIELD_E2E").is_none() {
        eprintln!("skipped: set PARTSHIELD_E2E=1 (needs root and loop devices)");
        return;
    }
    let have = |p: &str| {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {p}"))
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("mkfs.ntfs") || !have("ntfs-3g.probe") {
        eprintln!("skipped: ntfs-3g is missing");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let origin = Loop::new(tmp.path(), "origen", 200 << 20);
    sh("mkfs.ntfs", &["-Q", "-q", "-F", &origin.dev]);
    let before = sh("sha256sum", &[&origin.dev]);
    let state = raw::ntfs_state(&mut Session::new(false), Path::new(&origin.dev));
    assert_eq!(state, raw::NtfsState::Clean);
    assert_eq!(
        sh("sha256sum", &[&origin.dev]),
        before,
        "the probe touched the source"
    );

    // Something that is not NTFS: the probe does not return 0 and the state is unknown.
    let other = Loop::new(tmp.path(), "otro", 64 << 20);
    sh("mkfs.ext4", &["-q", &other.dev]);
    let state = raw::ntfs_state(&mut Session::new(false), Path::new(&other.dev));
    assert!(matches!(state, raw::NtfsState::Unknown(_)), "{state:?}");

    // A device that does not exist: not "clean" either.
    let state = raw::ntfs_state(&mut Session::new(false), &tmp.path().join("no-existe.img"));
    assert!(matches!(state, raw::NtfsState::Unknown(_)), "{state:?}");
}
