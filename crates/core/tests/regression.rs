//! Regression harness: one end-to-end test per kind of content.
//!
//! Each case runs the whole Phase 0 gate on a Btrfs with
//! BLOCK_GROUP_TREE mounted with compress=zstd: `backup` (which already
//! restores and verifies), `report::load_prior`, `send::restore::restore`
//! onto another Btrfs, `btrfs check`, mounting the restored copy on its own
//! (`subvol=`) and comparing it with the source (content, type, permissions,
//! owners, symlinks, nlink, mtime, xattrs and hardlinks).
//!
//! They only run with `PARTSHIELD_SANDBOX=1 PARTSHIELD_E2E=1` and as root.

mod common;

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use common::harness::{self, assert_backup_valid, backup_opts, round_trip, Options};
use common::{content, e2e_enabled, sh, FsBuilder};
use partshield_core::backup;
use partshield_core::cmd::Session;
use partshield_core::report::load_prior;
use partshield_core::send::restore::{restore, RestoreOptions};
use partshield_core::types::{StepStatus, StreamRef, Verdict};
use partshield_core::verify::{verify, VerifyOptions};

macro_rules! skip_unless_e2e {
    () => {
        if !e2e_enabled(module_path!()) {
            return;
        }
    };
}

#[test]
fn caso_grandes_incompresibles() {
    skip_unless_e2e!();
    let rt = round_trip("incompresibles", Options::default(), |d, _| {
        content::big_incompressible(d)
    });
    let c = rt.report.verification.unwrap().comparison.unwrap();
    assert!(c.bytes >= 55 << 20, "{c:?}");
}

#[test]
fn caso_muy_compresibles() {
    skip_unless_e2e!();
    let rt = round_trip("compresibles", Options::default(), |d, _| {
        content::highly_compressible(d, 200)
    });
    // Real compress=zstd: the source takes far less space on disk.
    match common::compsize(&rt.source) {
        Some((uncompressed, on_disk)) => {
            eprintln!("compsize source: {uncompressed} B uncompressed, {on_disk} B on disk");
            assert!(uncompressed >= 200 << 20);
            assert!(
                on_disk * 10 < uncompressed,
                "the source is not compressed: {on_disk} of {uncompressed}"
            );
        }
        None => {
            panic!("compsize is missing (package btrfs-compsize): compression cannot be checked")
        }
    }
    // The destination is mounted with compress=zstd too.
    let (u, d) = common::compsize(&rt.mounted_copy).unwrap();
    eprintln!("compsize restored: {u} B uncompressed, {d} B on disk");
    assert!(d * 10 < u, "the restored copy was not recompressed");
    // And the compressed stream is small.
    let a = rt.report.artifact.as_ref().unwrap();
    assert!(a.compressed_bytes * 20 < a.stream_bytes, "{a:?}");
}

#[test]
fn caso_dispersos() {
    skip_unless_e2e!();
    let rt = round_trip("dispersos", Options::default(), |d, _| {
        content::sparse(d, 256 << 20)
    });
    use std::os::unix::fs::MetadataExt;
    // Holes are still holes in the restored copy.
    for name in ["islas.img", "cola-hueca.img", "solo-hueco.img"] {
        let src = &rt.tree.entries[&Path::new("dispersos").join(name)];
        let md = rt
            .mounted_copy
            .join("dispersos")
            .join(name)
            .symlink_metadata()
            .unwrap();
        eprintln!(
            "{name}: apparent {} B, source takes {} B, copy takes {} B",
            md.len(),
            src.allocated,
            md.blocks() * 512
        );
        assert!(
            md.blocks() * 512 <= src.allocated + (1 << 20),
            "{name} lost its holes: {} B in the copy, {} B in the source",
            md.blocks() * 512,
            src.allocated
        );
    }
}

#[test]
fn caso_hardlinks() {
    skip_unless_e2e!();
    let rt = round_trip("hardlinks", Options::default(), |d, _| {
        content::hardlinks(d)
    });
    assert_eq!(rt.tree.link_groups.len(), 2, "{:?}", rt.tree.link_groups);
}

#[test]
fn caso_symlinks() {
    skip_unless_e2e!();
    let rt = round_trip("symlinks", Options::default(), |d, _| content::symlinks(d));
    let target = fs::read_link(rt.mounted_copy.join("simbolicos/largo")).unwrap();
    assert_eq!(target.as_os_str().len(), 2003);
}

#[test]
fn caso_nombres_raros() {
    skip_unless_e2e!();
    let rt = round_trip("nombres", Options::default(), |d, _| content::odd_names(d));
    assert!(rt
        .mounted_copy
        .join("nombres raros/ñandú-Ærø-日本語-😀.txt")
        .exists());
}

#[test]
fn caso_xattrs() {
    skip_unless_e2e!();
    let rt = round_trip("xattrs", Options::default(), |d, _| content::xattrs(d));
    let x = &rt.tree.entries[Path::new("xattrs/con-xattr")].xattrs;
    assert!(x.contains_key("user.comentario"), "{x:?}");
    assert!(x.contains_key("trusted.partshield"), "{x:?}");
    if common::have("setcap") {
        let c = &rt.tree.entries[Path::new("xattrs/capacidad")].xattrs;
        assert!(c.contains_key("security.capability"), "{c:?}");
    }
}

#[test]
fn caso_permisos_y_propietarios() {
    skip_unless_e2e!();
    let rt = round_trip("permisos", Options::default(), |d, _| {
        content::perms_owners(d)
    });
    let e = &rt.tree.entries[Path::new("permisos/setuid")];
    assert_eq!(e.mode, 0o4755);
    let e = &rt.tree.entries[Path::new("permisos/raro")];
    assert_eq!((e.uid, e.gid), (123_456, 654_321));
}

#[test]
fn caso_vacios() {
    skip_unless_e2e!();
    let rt = round_trip("vacios", Options::default(), |d, _| content::empty_files(d));
    let c = rt.report.verification.unwrap().comparison.unwrap();
    assert_eq!(c.bytes, 0);
    assert_eq!(c.files, 20);
}

#[test]
fn caso_muchos_pequenos() {
    skip_unless_e2e!();
    let rt = round_trip("pequenos", Options::default(), |d, _| {
        content::many_small(d, 20_000)
    });
    assert_eq!(
        rt.report.verification.unwrap().comparison.unwrap().files,
        20_000
    );
}

/// `@` and `@home` mounted as on a real system (`subvol=@` at /,
/// `subvol=@home` at /home); each subvolume is backed up from its mount
/// point (the device shows up as `/dev/loopN[/@home]` in findmnt) and both
/// are restored in place.
#[test]
fn caso_subvolumenes_montados() {
    skip_unless_e2e!();
    subvolumes("montados", false);
}

/// The same with `@home/.snapshots` (snapper) nested inside `@home` and a
/// snapshot inside `.snapshots`.
#[test]
fn caso_subvolumenes_anidados() {
    skip_unless_e2e!();
    subvolumes("anidados", true);
}

fn subvolumes(name: &str, nested: bool) {
    let tmp = harness::tempdir(name);
    let mut b = FsBuilder::new().subvolume("@").subvolume("@home");
    if nested {
        b = b.subvolume("@home/.snapshots");
    }
    let mut src = b.build_in(tmp.path());
    content::everything(&src.top.join("@"));
    fs::create_dir_all(src.top.join("@/home")).unwrap();
    content::odd_names(&src.top.join("@home"));
    content::hardlinks(&src.top.join("@home"));
    if nested {
        fs::write(src.top.join("@home/.snapshots/info.xml"), "<snapper/>").unwrap();
        fs::create_dir(src.top.join("@home/.snapshots/1")).unwrap();
        sh(
            "btrfs",
            &[
                OsStr::new("subvolume"),
                OsStr::new("snapshot"),
                OsStr::new("-r"),
                src.top.join("@home").as_os_str(),
                src.top.join("@home/.snapshots/1/snapshot").as_os_str(),
            ],
        );
    }
    let sys = tmp.path().join("sistema");
    src.mount_subvol("@", &sys, "");
    src.mount_subvol("@home", &sys.join("home"), "");
    src.sync();

    let dest = tmp.path().join("copias");
    let scratch = tmp.path().join("scratch");
    let snaps = src.top.clone();
    let mut sources = vec![("@", sys.clone()), ("@home", sys.join("home"))];
    if nested {
        sources.push(("@home/.snapshots", sys.join("home/.snapshots")));
    }
    let mut chains = Vec::new();
    for (name, path) in &sources {
        let (report, path_r) = backup(
            &mut Session::new(false),
            &backup_opts(path, &snaps, &dest, &scratch, None),
        )
        .unwrap();
        assert_backup_valid(&report);
        // The .snapshots gap does not invalidate the @home backup, but it is warned about.
        if nested && *name == "@home" {
            assert!(
                report.warnings.iter().any(|w| w.contains(".snapshots")),
                "{:?}",
                report.warnings
            );
        }
        let dev = report
            .device
            .as_ref()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(dev.starts_with("/dev/loop") && !dev.contains('['), "{dev}");
        chains.push((name.to_string(), load_prior(&path_r).unwrap().chain));
    }

    let mut dst = FsBuilder::new().label("destino").build_in(tmp.path());
    for (name, chain) in &chains {
        let r = restore(
            &mut Session::new(false),
            &RestoreOptions {
                streams: chain,
                target: &dst.top,
                writable_name: None,
            },
        )
        .unwrap();
        // Each restored subvolume, in its place.
        let place = dst.top.join(name);
        if place.exists() {
            fs::remove_dir(&place).unwrap();
        }
        sh(
            "btrfs",
            &[
                OsStr::new("subvolume"),
                OsStr::new("snapshot"),
                r.received.as_os_str(),
                place.as_os_str(),
            ],
        );
    }
    dst.unmount_all();
    assert!(dst.check().status.success());
    let restored_sys = tmp.path().join("restaurado");
    dst.mount_subvol("@", &restored_sys, ",ro");
    dst.mount_subvol("@home", &restored_sys.join("home"), ",ro");

    common::assert_same_tree(&sys, &restored_sys, &["home"]);
    // The snapper snapshot (.snapshots/1/snapshot) is another nested
    // subvolume that was not backed up; the rest must be identical.
    common::assert_same_tree(
        &sys.join("home"),
        &restored_sys.join("home"),
        &[".snapshots/1/snapshot"],
    );
}

/// Everything together, an incremental on top and `verify::verify` called separately.
#[test]
fn caso_todo_junto_con_incremental() {
    skip_unless_e2e!();
    let rt = round_trip("todo", Options::default(), |d, _| content::everything(d));

    // Changes of every kind and an incremental.
    let s = &rt.source;
    fs::write(s.join("compresible/registro.log"), "corto ahora").unwrap();
    fs::remove_dir_all(s.join("pequeños/d007")).unwrap();
    fs::rename(s.join("enlaces/duro1"), s.join("enlaces/duro1-movido")).unwrap();
    content::many_small(&s.join("nuevos"), 300);
    sh(
        "setfattr",
        &[
            OsStr::new("-x"),
            OsStr::new("user.comentario"),
            s.join("xattrs/con-xattr").as_os_str(),
        ],
    );
    rt.source_fs.sync();
    let scratch = rt.tmp.path().join("scratch");
    let (incr, incr_path) = backup(
        &mut Session::new(false),
        &backup_opts(
            s,
            &rt.source_fs.top,
            &rt.tmp.path().join("copias"),
            &scratch,
            Some(&rt.report_path),
        ),
    )
    .unwrap();
    assert_backup_valid(&incr);
    assert_eq!(incr.chain.len(), 2);

    // verify::verify on its own over the chain, against the snapshot.
    let snap = incr.artifact.as_ref().unwrap().snapshot.clone();
    let v = verify(
        &mut Session::new(false),
        &VerifyOptions {
            streams: &incr.chain,
            reference: Some(&snap),
            scratch_dir: &scratch,
            scratch_size: 2 << 30,
        },
    )
    .unwrap();
    assert_eq!(v.verdict, Verdict::Valid, "{:#?}", v.steps);
    assert!(v.steps.iter().all(|s| s.status == StepStatus::Passed));

    // The whole chain onto a new Btrfs, mounted and compared.
    let prior = load_prior(&incr_path).unwrap();
    assert!(prior.valid);
    let mut dst = FsBuilder::new().label("destino2").build_in(rt.tmp.path());
    restore(
        &mut Session::new(false),
        &RestoreOptions {
            streams: &prior.chain,
            target: &dst.top,
            writable_name: Some("datos"),
        },
    )
    .unwrap();
    dst.unmount_all();
    assert!(dst.check().status.success());
    let m = rt.tmp.path().join("cadena-montada");
    dst.mount_subvol("datos", &m, ",ro");
    common::assert_same_tree(s, &m, &[]);
}

/// A sparse file of 3 GiB apparent size with little data, larger than the
/// 1 GiB temporary image: holes are not materialised on restore.
#[test]
fn caso_disperso_grande() {
    skip_unless_e2e!();
    round_trip(
        "disperso-grande",
        Options {
            source_size: 4 << 30,
            target_size: 8 << 30,
            exclude: vec![],
        },
        |d, _| content::sparse(d, 3 << 30),
    );
}

// ------------------------------------------------------------------- bugs
//
// Cases that fail today because of a bug in another module (not in the
// test). Run them with `cargo test --test regression -- --ignored`; the
// reason is in the attribute. Once the module is fixed, remove the #[ignore].

/// A very compressible file larger than the temporary verification
/// image: the source (compress=zstd) takes little space, `scratch_size` is
/// computed from `bytes_used` (lib.rs) and the temporary image is mounted
/// without compression (verify), so `btrfs receive` runs out of space.
#[test]

fn bug_compresible_grande_desborda_scratch() {
    skip_unless_e2e!();
    round_trip(
        "compresible-grande",
        Options {
            source_size: 4 << 30,
            target_size: 4 << 30,
            exclude: vec![],
        },
        |d, _| content::highly_compressible(d, 1536),
    );
}

fn verify_against(reference: &Path, chain: &[StreamRef], scratch: &Path) -> Verdict {
    verify(
        &mut Session::new(false),
        &VerifyOptions {
            streams: chain,
            reference: Some(reference),
            scratch_dir: scratch,
            scratch_size: 2 << 30,
        },
    )
    .unwrap()
    .verdict
}

/// `verify` does not compare xattrs: a reference without the xattr still passes.
#[test]

fn bug_verify_no_compara_xattrs() {
    skip_unless_e2e!();
    let rt = round_trip("verify-xattrs", Options::default(), |d, _| {
        content::xattrs(d)
    });
    let changed = rt.tmp.path().join("referencia");
    let snap = &rt.report.artifact.as_ref().unwrap().snapshot;
    sh(
        "cp",
        &[OsStr::new("-a"), snap.as_os_str(), changed.as_os_str()],
    );
    sh(
        "setfattr",
        &[
            OsStr::new("-x"),
            OsStr::new("user.comentario"),
            changed.join("xattrs/con-xattr").as_os_str(),
        ],
    );
    let v = verify_against(&changed, &rt.prior.chain, &rt.tmp.path().join("s2"));
    assert_eq!(v, Verdict::Invalid, "a lost xattr is not detected");
}

/// `verify` does not compare hardlinks: two independent copies still pass.
#[test]

fn bug_verify_no_compara_hardlinks() {
    skip_unless_e2e!();
    let rt = round_trip("verify-hardlinks", Options::default(), |d, _| {
        content::hardlinks(d)
    });
    let changed = rt.tmp.path().join("referencia");
    let snap = &rt.report.artifact.as_ref().unwrap().snapshot;
    sh(
        "cp",
        &[OsStr::new("-a"), snap.as_os_str(), changed.as_os_str()],
    );
    let dup = changed.join("enlaces/duro1");
    let data = fs::read(&dup).unwrap();
    fs::remove_file(&dup).unwrap();
    fs::write(&dup, data).unwrap();
    let v = verify_against(&changed, &rt.prior.chain, &rt.tmp.path().join("s2"));
    assert_eq!(v, Verdict::Invalid, "a broken hardlink is not detected");
}

/// Two verifications at once in the same process and the same temporary
/// directory: the image is called `partshield-verify-<pid>.img`, so both
/// use the same file.
#[test]

fn bug_verify_en_paralelo_mismo_scratch() {
    skip_unless_e2e!();
    let rt = round_trip("verify-paralelo", Options::default(), |d, _| {
        content::many_small(d, 2000)
    });
    let scratch = rt.tmp.path().join("compartido");
    let snap = rt.report.artifact.as_ref().unwrap().snapshot.clone();
    let verdicts: Vec<Verdict> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..2)
            .map(|_| sc.spawn(|| verify_against(&snap, &rt.prior.chain, &scratch)))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(verdicts, [Verdict::Valid, Verdict::Valid]);
}
