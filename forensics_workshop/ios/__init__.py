# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""iOS FULL FILE SYSTEM extractions (DFW_ios_ffs_ingestion.md).

An iTunes/Finder backup (hashed names + Manifest.db) is read by
`artefacts/mobile.py`. A full file system extraction — Cellebrite / GrayKey /
checkm8-style, delivered as a ZIP, a TAR or a folder — has the phone's REAL
tree (`private/var/mobile/…`), apps in random-UUID containers, and far more
than any backup. This package reads that, through `evtree` (folder, archive
or image tree) and the Android package's store (working copies, WAL
provenance, deleted-row recovery, found-not-parsed), with `parser = "ios"`.

Analysis of an extracted image, NOT acquisition: no device protocols, no
exploits, no unlocking. Keychain items and data-protection-class files stay
encrypted unless the extraction already holds them decrypted.
"""
