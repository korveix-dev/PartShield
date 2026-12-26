# Bienvenida en la consola del live USB.
if [ -t 1 ] && [ -z "${PARTSHIELD_WELCOMED:-}" ]; then
    export PARTSHIELD_WELCOMED=1
    cat <<'TXT'

  PartShield: Btrfs backups that are not trusted until they have been restored.

    sudo partshield inspect /dev/sdXN              which backup modes are safe
    sudo partshield backup /path --dest /mnt/usb   backup + verification
    sudo partshield --help                         everything else

  Graphical interface: partshield-gui

  Tools: ddrescue, testdisk, photorec, smartctl, nvme, sgdisk, cryptsetup.
  GParted, TestDisk, PhotoRec and ddrescue are also in the interface's
  "Tools" menu.
  https://partshield.io

TXT
fi
