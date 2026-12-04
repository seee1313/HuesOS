#!/usr/bin/env python3
"""FAT32 directory walker for HuesOS ESP images (test tooling).

Decodes 8.3 + LFN directory entries exactly the way the installer and the
driver-manager ESP marker pass see them, so the A/B rollback gate can
inspect the ESP from the host without booting (read-only).

Usage:
    ab-fs.py ls <img> [path]        # list a directory (default /)
    ab-fs.py cat <img> <path>       # print a small file
"""

import struct
import sys

ESP_BASE_LBA = 2048
LBA = 512
EOC_MIN = 0x0FFF_FFF7


class Fat:
    def __init__(self, img_path):
        self.f = open(img_path, "rb")
        self.base = ESP_BASE_LBA * LBA
        self.f.seek(self.base)
        boot = self.f.read(LBA)
        if boot[510:512] != b"\x55\xaa":
            raise SystemExit("ab-fs: ESP boot signature missing")
        self.bps = struct.unpack_from("<H", boot, 11)[0]
        self.spc = boot[13]
        self.res = struct.unpack_from("<H", boot, 14)[0]
        self.nfat = boot[16]
        self.spf = struct.unpack_from("<I", boot, 36)[0]
        self.root_cluster = struct.unpack_from("<I", boot, 44)[0]
        if self.nfat != 2:
            raise SystemExit("ab-fs: not a 2-FAT volume")
        self.data_start = self.base + (self.res + self.nfat * self.spf) * LBA
        self.csize = self.spc * LBA

    def close(self):
        self.f.close()

    def fat_value(self, cluster):
        self.f.seek(self.base + self.res * LBA + cluster * 4)
        return struct.unpack("<I", self.f.read(4))[0] & 0x0FFF_FFFF

    def cluster_off(self, cluster):
        return self.data_start + (cluster - 2) * self.csize

    def read_cluster(self, cluster):
        self.f.seek(self.cluster_off(cluster))
        return self.f.read(self.csize)

    def chain(self, start):
        out = []
        seen = set()
        cluster = start
        while 2 <= cluster < EOC_MIN and cluster not in seen:
            seen.add(cluster)
            out.append(cluster)
            cluster = self.fat_value(cluster)
        return out

    def read_file_bytes(self, cluster, size):
        data = b""
        for cl in self.chain(cluster):
            data += self.read_cluster(cl)
            if len(data) >= size:
                break
        return data[:size]

    @staticmethod
    def decode_name(ent):
        """Return the short (8.3) name for a non-LFN entry, else None."""
        raw = ent[0:11]
        if raw[0] == 0x0F:
            return None
        name = raw.decode("latin-1").strip()
        return name or None

    def find(self, dir_cluster, wanted):
        """Find `wanted` (short or LFN name, case-insensitive) in a directory.

        Returns (dir_cluster, offset, entry32, first_cluster, size) or None.
        LFN entries are matched by concatenating their fragments; the match
        is reported on the following short entry (as the FAT drivers do).
        """
        wanted = wanted.upper()
        lfn_parts = []
        for cl in self.chain(dir_cluster):
            data = self.read_cluster(cl)
            for off in range(0, len(data), 32):
                ent = data[off : off + 32]
                if ent[0] == 0x00:
                    return None
                if ent[0] == 0xE5:
                    lfn_parts = []
                    continue
                if ent[11] & 0x0F:  # LFN entry
                    seq = ent[0]
                    if seq & 0x40:
                        lfn_parts = []
                    frag = ent[1:11] + ent[14:26] + ent[28:32]
                    text = frag.decode("utf-16-le", errors="replace")
                    # LFN fragments are UTF-16 with 0x0000 padding after the
                    # name and 0xFFFF in the final slot; cut at the first
                    # terminator, then drop any stray NULs.
                    text = text.split("\x00")[0].split("\uffff")[0]
                    if text:
                        lfn_parts.append((seq & 0x3F, text))
                    continue
                short = self.decode_name(ent)
                if short is None:
                    continue
                lfn_name = None
                if lfn_parts:
                    lfn_parts.sort()
                    lfn_name = "".join(t for _, t in lfn_parts)
                # FAT32 32-bit first cluster, split across two 16-bit fields
                # exactly as crates/huesos-fat's DirEntry decodes it:
                # High at bytes 20..21, Low at bytes 26..27.
                hi = struct.unpack_from("<H", ent, 20)[0]
                lo = struct.unpack_from("<H", ent, 26)[0]
                first = (hi << 16) | lo
                size = struct.unpack_from("<I", ent, 28)[0]
                if short == wanted or (lfn_name is not None and lfn_name.upper() == wanted):
                    return (cl, off, ent, first, size)
                lfn_parts = []
        return None

    def read_path(self, path):
        parts = [p for p in path.strip("/").split("/") if p]
        cluster = self.root_cluster
        for part in parts:
            ent = self.find(cluster, part.upper())
            if ent is None:
                return None
            _, _, ent_bytes, first, size = ent
            if ent_bytes[11] & 0x10:  # directory
                cluster = first
                continue
            return self.read_file_bytes(first, size)
        return None

    def ls(self, path):
        parts = [p for p in path.strip("/").split("/") if p]
        cluster = self.root_cluster
        for part in parts:
            ent = self.find(cluster, part.upper())
            if ent is None:
                raise SystemExit(f"ab-fs: {part} not found")
            if not (ent[2][11] & 0x10):
                raise SystemExit(f"ab-fs: {part} is not a directory")
            cluster = ent[3]
        rows = []
        for cl in self.chain(cluster):
            data = self.read_cluster(cl)
            for off in range(0, len(data), 32):
                ent = data[off : off + 32]
                if ent[0] == 0x00:
                    continue
                if ent[0] == 0xE5 or ent[11] & 0x0F:
                    continue
                short = self.decode_name(ent)
                if short is None:
                    continue
                hi = struct.unpack_from("<H", ent, 20)[0]
                lo = struct.unpack_from("<H", ent, 26)[0]
                first = (hi << 16) | lo
                size = struct.unpack_from("<I", ent, 28)[0]
                kind = "dir " if ent[11] & 0x10 else "file"
                rows.append((kind, short, first, size))
        for kind, short, first, size in sorted(rows):
            print(f"{kind} {short:12s} cluster={first:<6} size={size}")


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd, img = sys.argv[1], sys.argv[2]
    fat = Fat(img)
    try:
        if cmd == "ls":
            fat.ls(sys.argv[3] if len(sys.argv) > 3 else "/")
        elif cmd == "cat":
            data = fat.read_path(sys.argv[3])
            if data is None:
                raise SystemExit(f"ab-fs: {sys.argv[3]} not found")
            sys.stdout.write(data.decode("latin-1"))
        else:
            raise SystemExit(f"ab-fs: unknown command {cmd}")
    finally:
        fat.close()


if __name__ == "__main__":
    main()