# PartShield 1.0.0

First release. PartShield is a live USB that backs up whole disks and
partitions and does not call a backup valid until it has restored it to
scratch space, mounted it and compared it with the original.

Keep more than one backup of anything you can't afford to lose, whatever
tool you use.

## Download

```
partshield-1.0.0-20261225-amd64.iso   932,184,064 bytes
SHA-256: 262c7d781e8d71fcf926897c2478c569ad9523b2b376af6e93bfdb4c9f4760c1
```

<https://partshield.io/descargas/partshield-1.0.0-20261225-amd64.iso>

Debian 13 "trixie", kernel 6.12 signed by Debian: it boots with Secure Boot
on, in UEFI and in BIOS. The system is loaded into memory at boot; a second
menu entry boots without that for machines with little RAM. Write it to a USB
drive with `dd`, balenaEtcher or Rufus in DD mode.

## What it does

- **Back up** a whole disk or chosen partitions from a simple screen: source,
  destination, one progress bar. Btrfs goes through `btrfs send`; NTFS, FAT,
  ext3/ext4 and the rest are copied sector by sector. The partition table is
  saved too.
- **Verify** every backup in five steps: restore to scratch space, structure
  check (the filesystem's own read-only fsck), read-only mount, comparison
  with the original, and a re-read sample of the source. The result is green
  (all five passed), amber (a step could not be done) or red (a step failed).
- **Warn before copying** about an NTFS that Windows left unclosed
  (hibernation, Fast Startup), BitLocker, and an ext3/ext4 with a pending
  journal. Those backups are never green.
- **Tell a damaged backup from a damaged original**: if the structure check
  fails but the backup is bit-for-bit identical to the source, the backup is
  shown as "identical to the original, with a note", and the note says in
  plain words what the original already had (for a FAT partition left marked
  as not cleanly closed, also how to clear the mark). In the report and on the
  command line that verdict is still `reduced`.
- A FAT whose only complaint from `fsck.vfat` is the free-space counter
  counts as passed: that field is a hint, and `chkdsk` doesn't correct it.
- **Restore** a whole disk from the GUI: pick the backup, pick the target,
  confirm by typing the end of the target's serial number. Onto a disk of
  the same size, a larger one, or a smaller one when the last partition is a
  Btrfs whose data fits. The disk holding the backups and the PartShield USB
  are never offered as targets.
- **Tools** on the live USB: GParted, TestDisk, PhotoRec and ddrescue.

The interface is in English. The live system boots with an English locale
and a US keyboard layout.

## What has been tested

Automated, on every change (loop devices and QEMU, never real disks):

- Backup, verification and restore end to end for Btrfs (subvolumes,
  incrementals, compression), ext3/ext4, NTFS, FAT and whole disks, including
  corrupted streams, a too-small target and unclosed filesystems.
- The ISO boots in QEMU in BIOS, UEFI and UEFI with Secure Boot enforced, runs
  its built-in self-test and reaches the GUI.
- A bootable Debian disk (EFI + Btrfs) backed up and restored four ways
  (partition by partition and as one file, onto a same-size and a larger
  disk): the original and the four restored disks boot in QEMU.

On real hardware:

- Whole-disk backup from the GUI of a triple-boot laptop (NVMe; Windows on
  NTFS 210 GiB, Linux on Btrfs 146 GiB, Android-x86 on ext4 118 GiB and two
  EFI partitions) to an external USB disk, with the ISO built on 25 December
  from the commit before the version bump. Four partitions verified green;
  the 2 GiB EFI partition "identical, with a note", because the original
  carries the dirty bit.
- That backup restored from the GUI onto the same NVMe disk: partition table
  written, the four sector-by-sector partitions bit-for-bit identical
  (BLAKE3) and the Btrfs with its seven subvolumes. The author reports the
  machine working after the restore.
- The same ISO run on a second laptop by the author, with nothing broken.

## What has not been tested

- This exact ISO on real hardware: the tests above used the previous build,
  whose interface was in Spanish. Since then every message was translated to
  English, the verification steps were renamed, the live system switched to
  an English locale and a US keyboard, and the restore screen shows
  "identical, with a note" instead of "not fully verified". This ISO was
  booted in QEMU up to the backup screen; the automated tests cover the rest.
- The MSR partition on real hardware ("not applicable" for structure and
  mount): seen in QEMU only.
- Restoring a backup marked red, and LUKS, on real hardware.
- BitLocker and Fast Startup with a real Windows installation (tested with
  simulated filesystems only).
- FAT and exFAT structure checks in CI: the CI kernel cannot mount them. FAT
  was exercised on real hardware.

Full list of manual cases and results: [`docs/PRUEBAS-T480.md`](PRUEBAS-T480.md)
(in Spanish).

## Known limits

- Sector-by-sector backups copy free space too: a half-empty NTFS partition
  takes as long as a full one.
- No byte progress during `fsck`, `btrfs check` and `btrfs scrub`: the bar
  waits there.
- A LUKS partition is copied as is, still encrypted, and cannot be checked
  inside.
- A slow destination makes for a very long backup. Check that an external
  disk is running at USB 3 speed (`lsusb -t` shows 5000M or more).

These are planned for 1.1: see the [roadmap](../ROADMAP.md).

## Background

PartShield exists because of a backup that restored into an unmountable
filesystem: [partclone#303](https://github.com/Thomas-Tsai/partclone/issues/303)
and [rescuezilla#672](https://github.com/rescuezilla/rescuezilla/issues/672)
(Btrfs with `BLOCK_GROUP_TREE`).

License: GPL-3.0.
