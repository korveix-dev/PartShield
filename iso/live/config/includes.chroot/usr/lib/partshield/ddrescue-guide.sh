#!/bin/sh
# Lo que abre «ddrescue: disco que falla» en el menú Herramientas: explica
# cómo se usa y deja una consola de root. ddrescue no tiene menús.
cat <<'TXT'

  ddrescue: image a disk that gives read errors

  It first copies everything that reads well and leaves the hard parts for
  the end. The map file records progress: with it you can stop and resume.

    1. Find out which disk is failing and where you will save the image:
         lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINTS

    2. Mount the destination disk (another disk, with plenty of room):
         mount /dev/sdX1 /mnt

    3. First pass, without insisting on what fails:
         ddrescue -d -n /dev/sdY /mnt/disk.img /mnt/disk.map

    4. Second pass, retrying what was left three times:
         ddrescue -d -r3 /dev/sdY /mnt/disk.img /mnt/disk.map

  /dev/sdY is the failing disk: it is only read. The image and the map go
  to the destination. Afterwards PartShield can back up and verify that image:
         partshield backup --mode raw --dest /mnt/backups /mnt/disk.img

  Type "exit" to go back to PartShield.

TXT
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINTS 2>/dev/null
echo
exec "${SHELL:-/bin/bash}"
