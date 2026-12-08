"""DFW_android_ingestion.md A12: the ext4 and F2FS readers, and an Android
image's file systems as case evidence. Quick.

The pure-Python tests always run. The tests on REAL file systems build them
with `mke2fs` / `debugfs` / `mkfs.f2fs` / `sload.f2fs` and skip, saying so,
where those tools are missing (Windows) — they ran on Linux when built."""

from __future__ import annotations

import random
import shutil
import struct
import subprocess
import unittest
import uuid
import zlib

from _support import EXAMINER, TempDirCase

import androidsynth
from forensics_workshop import archivecase, imagefs
from forensics_workshop.android import artefacts, profile
from forensics_workshop.case import Case
from forensics_workshop.containers import android_image as AI
from forensics_workshop.containers import ext4, f2fs, fsopen

HAVE_E2FS = bool(shutil.which("mke2fs"))
HAVE_DEBUGFS = bool(shutil.which("debugfs"))
HAVE_F2FS = bool(shutil.which("mkfs.f2fs") and shutil.which("sload.f2fs"))


class FileReader:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.size = len(self.data)

    def read_at(self, o, n):
        return self.data[o:o + n]


def mkext4(src, img, size="32M", opts="inline_data,metadata_csum,64bit"):
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-b", "4096", "-O", opts,
                    "-d", str(src), str(img), size], check=True,
                   capture_output=True)
    return img


def mkf2fs(src, img, mb=128):
    with open(img, "wb") as fh:
        fh.truncate(mb << 20)
    subprocess.run(["mkfs.f2fs", "-q", "-O", "extra_attr,inode_crtime",
                    str(img)], check=True, capture_output=True)
    subprocess.run(["sload.f2fs", "-f", str(src), str(img)],
                   capture_output=True)
    return img


def build_gpt(parts, total_sectors):
    """parts: [(name, first_lba, data_bytes)] -> bytes of a GPT disk."""
    ss = 512
    disk = bytearray(total_sectors * ss)
    # protective MBR
    disk[446:462] = struct.pack("<BBBBBBBBII", 0, 0, 2, 0, 0xEE, 0xFF, 0xFF,
                                0xFF, 1, min(total_sectors - 1, 0xFFFFFFFF))
    disk[510:512] = b"\x55\xaa"
    linux = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
    entries = bytearray(128 * 128)
    for i, (name, first, data) in enumerate(parts):
        last = first + -(-len(data) // ss) - 1
        e = (linux + uuid.uuid4().bytes_le + struct.pack("<QQQ", first, last, 0)
             + name.encode("utf-16-le").ljust(72, b"\0"))
        entries[i * 128:(i + 1) * 128] = e
        disk[first * ss:first * ss + len(data)] = data
    ecrc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF
    disk_guid = uuid.uuid4().bytes_le

    def header(my, alt, entries_lba):
        h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000,
                                  92, 0, 0, my, alt, 34, total_sectors - 34,
                                  disk_guid, entries_lba, 128, 128, ecrc))
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
        return bytes(h)

    disk[ss:ss + 92] = header(1, total_sectors - 1, 2)
    disk[2 * ss:2 * ss + len(entries)] = entries
    back = total_sectors - 33
    disk[back * ss:back * ss + len(entries)] = entries
    disk[(total_sectors - 1) * ss:(total_sectors - 1) * ss + 92] = header(
        total_sectors - 1, 1, back)
    return bytes(disk)


class PurePython(unittest.TestCase):

    def test_ext4_time_epoch_bits_and_ns(self):
        t = ext4._time(0x80000000, (1 << 2) | 1)         # epoch bit 1
        self.assertEqual(t["unix_s"], -(1 << 31) + (1 << 32))
        self.assertEqual(t["ns"], 1)
        self.assertIsNone(ext4._time(0, None)["utc"])

    def test_f2fs_freed_dentry_slots_are_deleted_names(self):
        bitmap = bytearray(27)
        dent = bytearray(214 * 11)
        names = bytearray(214 * 8)
        struct.pack_into("<IIHB", dent, 0, 0, 5, 7, 1)
        names[0:7] = b"live.db"
        bitmap[0] |= 1
        struct.pack_into("<IIHB", dent, 11, 0, 9, 15, 1)   # 2 slots, freed
        names[8:23] = b"gone_message.db"
        live, dead = f2fs.F2fs._dentries(bytes(bitmap), bytes(dent),
                                         bytes(names), 214)
        self.assertEqual(live, [(5, b"live.db", 1)])
        self.assertEqual(dead, [(9, b"gone_message.db", 1)])

    def test_extent_reader_linear_and_zero(self):
        base = FileReaderBytes(bytes(range(256)) * 8)
        r = fsopen.ExtentReader(base, [
            {"sectors": 1, "type": "linear", "target_sector": 2},
            {"sectors": 1, "type": "zero"}])
        self.assertEqual(r.size, 1024)
        self.assertEqual(r.read_at(0, 4), base.read_at(1024, 4))
        self.assertEqual(r.read_at(510, 4), base.read_at(1534, 2) + b"\0\0")

    def test_mount_prefixes(self):
        self.assertEqual(fsopen.mount_prefix("userdata"), "data/")
        self.assertEqual(fsopen.mount_prefix("system_a"), "")
        self.assertEqual(fsopen.mount_prefix("vendor_b"), "vendor/")
        self.assertEqual(fsopen.mount_prefix("odd"), "odd/")


class FileReaderBytes:
    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, o, n):
        return self.data[o:o + n]


@unittest.skipUnless(HAVE_E2FS, "mke2fs not installed (Linux tool) — the "
                     "ext4 reader is tested where it is")
class Ext4Real(TempDirCase):

    def test_walk_read_inline_symlink_htree_and_deleted_name(self):
        src = self.tmp / "src"
        (src / "data" / "users").mkdir(parents=True)
        (src / "data" / "small.txt").write_bytes(b"hello inline")
        big = bytes(range(256)) * 1200
        (src / "data" / "big.bin").write_bytes(big)
        (src / "data" / "gone.txt").write_bytes(b"x" * 900)
        for i in range(300):                               # an htree dir
            (src / "data" / "users" / f"u{i:04d}.xml").write_bytes(b"u" * i)
        (src / "lnk").symlink_to("data/small.txt")
        img = mkext4(src, self.tmp / "e4.img")
        if HAVE_DEBUGFS:
            subprocess.run(["debugfs", "-w", "-R", "rm /data/gone.txt",
                            str(img)], capture_output=True)
        fs = ext4.Ext4(FileReader(img))
        self.assertIn("inline_data", fs.info()["features"]["incompat"])
        small = fs.lookup("data/small.txt")
        self.assertTrue(small.flags & ext4.FL_INLINE)
        self.assertEqual(fs.read_file(small), b"hello inline")
        self.assertEqual(fs.read_file(fs.lookup("data/big.bin")), big)
        self.assertEqual(fs.readlink(fs.lookup("lnk")), "data/small.txt")
        self.assertEqual(len(fs.listdir(fs.lookup("data/users"))[0]), 302)
        self.assertIsNotNone(small.times["crtime"])
        if HAVE_DEBUGFS:
            dead = [e.path for e in fs.walk() if e.deleted]
            self.assertIn("data/gone.txt", dead)
            self.assertTrue(fs.deleted_inodes())


@unittest.skipUnless(HAVE_E2FS, "mke2fs not installed (Linux tool)")
class Ext4Layouts(TempDirCase):
    """Not only phones: Linux disks use these layouts too."""

    def _files(self):
        src = self.tmp / "src" / "d"
        src.mkdir(parents=True)
        rnd = random.Random(3)
        for i in range(30):
            (src / f"f{i}.bin").write_bytes(
                bytes(rnd.randrange(256) for _ in range(997 * i)))
        return src.parent

    def test_meta_bg_every_group_descriptor(self):
        src = self._files()
        img = self.tmp / "meta.img"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-O",
                        "meta_bg,^resize_inode", "-b", "1024", "-d", str(src),
                        str(img), "300M"], check=True, capture_output=True)
        fs = ext4.Ext4(FileReader(img))
        self.assertTrue(fs.meta_bg)
        self.assertGreater(fs.groups, 32)                # several meta-groups
        for i in range(30):
            self.assertEqual(fs.read_file(fs.lookup(f"d/f{i}.bin")),
                             (src / "d" / f"f{i}.bin").read_bytes())
        if shutil.which("dumpe2fs"):
            out = subprocess.run(["dumpe2fs", str(img)], capture_output=True,
                                 text=True).stdout
            want = [int(x.split()[-1].split("-")[0]) for x in
                    out.splitlines() if "Inode table at" in x
                    for x in [x.strip().split(" (")[0]]]
            self.assertEqual([fs._inode_table(g) for g in range(fs.groups)],
                             want)

    def test_bigalloc(self):
        src = self._files()
        img = self.tmp / "big.img"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-O", "bigalloc", "-C",
                        "65536", "-d", str(src), str(img), "128M"], check=True,
                       capture_output=True)
        fs = ext4.Ext4(FileReader(img))
        self.assertEqual(fs.cluster_size, 65536)
        for i in range(30):
            self.assertEqual(fs.read_file(fs.lookup(f"d/f{i}.bin")),
                             (src / "d" / f"f{i}.bin").read_bytes())

    def test_linux_disk_boot_and_root(self):
        boot = self.tmp / "boot"
        (boot / "grub").mkdir(parents=True)
        (boot / "vmlinuz-6.8").write_bytes(b"k" * 5000)
        root = self.tmp / "root"
        (root / "etc").mkdir(parents=True)
        (root / "usr" / "bin").mkdir(parents=True)
        (root / "etc" / "passwd").write_bytes(b"root:x:0:0::/root:/bin/sh\n")
        imgs = []
        for d, size in ((boot, "16M"), (root, "32M")):
            imgs.append(mkext4(d, self.tmp / f"{d.name}.img", size,
                               "metadata_csum").read_bytes())
        disk = self.tmp / "linux.img"
        disk.write_bytes(build_gpt(
            [("", 2048, imgs[0]), ("", 2048 + len(imgs[0]) // 512, imgs[1])],
            2048 + (len(imgs[0]) + len(imgs[1])) // 512 + 2048))
        found = {f["name"]: f["mount"] for f in imagefs.describe(disk)}
        self.assertEqual(found, {"gpt1": "boot/", "gpt2": ""})
        case = Case.create(self.tmp / "case", case_id="LNX",
                           examiner=EXAMINER, description="suite")
        eid = case.add_image(disk).id
        s = imagefs.add_image_fs(case, eid)
        self.assertEqual(s["state"], "completed")
        from forensics_workshop.evtree import open_tree
        tree = open_tree(case, eid)
        self.assertEqual(tree.read("etc/passwd"), b"root:x:0:0::/root:/bin/sh\n")
        self.assertTrue(tree.exists("boot/vmlinuz-6.8"))
        imagefs.close_readers()


@unittest.skipUnless(HAVE_E2FS, "mke2fs not installed (Linux tool)")
class ImageAsEvidence(TempDirCase):
    """The synthetic phone's /data as a real ext4 userdata.img (also wrapped
    as a sparse image and as a super.img partition): the Android parsers
    must find exactly what they find in the same phone as a ZIP."""

    def setUp(self):
        super().setUp()
        folder = androidsynth.build_folder(self.tmp / "folder")
        self.ud = folder / "data"
        self.case = Case.create(self.tmp / "case", case_id="IMG",
                                examiner=EXAMINER, description="suite")
        z = androidsynth.build_zip(self.tmp / "phone.zip")
        zid = self.case.add_archive(z).id
        archivecase.ingest_archive(self.case, zid)
        self.baseline = artefacts.parse_android(
            self.case, zid, groups=["system", "comms"])["rows"]

    def tearDown(self):
        imagefs.close_readers()
        archivecase.close_readers()
        super().tearDown()

    def _check(self, img, mount="data/"):
        eid = self.case.add_image(img).id
        s = imagefs.add_image_fs(self.case, eid)
        self.assertEqual(s["state"], "completed")
        self.assertEqual(s["file_systems"][0]["mount"], mount)
        prof = profile.build_profile(self.case, eid)
        self.assertEqual(prof["user_ids"], ["0", "150"])
        out = artefacts.parse_android(self.case, eid,
                                      groups=["system", "comms"])
        self.assertEqual(out["state"], "completed", out["groups_failed"])
        self.assertEqual(out["rows"], self.baseline)
        return eid

    def test_userdata_img(self):
        self._check(mkext4(self.ud, self.tmp / "userdata.img"))

    def test_sparse_userdata_img(self):
        raw = mkext4(self.ud, self.tmp / "raw.img").read_bytes()
        bs = 4096
        n = len(raw) // bs
        hdr = struct.pack("<IHHHHIIII", AI.SPARSE_MAGIC, 1, 0, 28, 12, bs, n,
                          1, 0)
        chunk = struct.pack("<HHII", AI.CHUNK_RAW, 0, n, 12 + len(raw)) + raw
        p = self.tmp / "userdata_sparse.img"
        p.write_bytes(hdr + chunk)
        self._check(p)

    def test_super_img_partition(self):
        raw = mkext4(self.ud, self.tmp / "raw.img").read_bytes()
        img = bytearray(1 << 20)
        struct.pack_into("<II", img, 4096, AI.LP_GEOMETRY_MAGIC, 52)
        struct.pack_into("<III", img, 4096 + 40, 65536, 2, 4096)
        meta, hsize = 12288, 128
        tables = b"userdata".ljust(36, b"\0") + struct.pack("<IIII", 0, 0, 1,
                                                             0)
        ext_off = len(tables)
        tables += struct.pack("<QIQI", len(raw) // 512, 0, len(img) // 512, 0)
        struct.pack_into("<IHHI", img, meta, AI.LP_HEADER_MAGIC, 10, 0, hsize)
        struct.pack_into("<I", img, meta + 44, len(tables))
        struct.pack_into("<III", img, meta + 80, 0, 1, 52)
        struct.pack_into("<III", img, meta + 92, ext_off, 1, 24)
        img[meta + hsize:meta + hsize + len(tables)] = tables
        p = self.tmp / "super.img"
        p.write_bytes(bytes(img) + raw)
        self._check(p)

    @unittest.skipUnless(HAVE_F2FS, "mkfs.f2fs / sload.f2fs not installed")
    def test_gpt_dump_with_f2fs_userdata(self):
        meta = self.tmp / "meta.img"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", str(meta), "8M"],
                       check=True, capture_output=True)
        ud = mkf2fs(self.ud, self.tmp / "ud.img")
        m, u = meta.read_bytes(), ud.read_bytes()
        disk = build_gpt([("metadata", 2048, m),
                          ("userdata", 2048 + len(m) // 512, u)],
                         2048 + (len(m) + len(u)) // 512 + 2048)
        p = self.tmp / "chip.img"
        p.write_bytes(disk)
        found = {f["name"]: f for f in imagefs.describe(p)}
        self.assertEqual(found["userdata"]["ident"]["fs"], "f2fs")
        self.assertEqual(found["metadata"]["mount"], "metadata/")
        eid = self.case.add_image(p).id
        s = imagefs.add_image_fs(self.case, eid, names=["userdata"])
        self.assertEqual([f["fs"] for f in s["file_systems"]], ["f2fs"])
        out = artefacts.parse_android(self.case, eid,
                                      groups=["system", "comms"])
        self.assertEqual(out["rows"], self.baseline)
