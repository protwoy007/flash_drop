// Pure Node.js ZIP64 Store-mode (method 0) streaming helpers.
// Supports arbitrary file counts, filenames with UTF-8, and archives >4 GB (100 GB+).

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32Update(crc, buf) {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const UINT32_MAX = 0xffffffffn;
const UINT16_MAX = 0xffff;

function dosDateTime(date = new Date()) {
  const year = Math.max(1980, date.getFullYear());
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  return { dosDate, dosTime };
}

export function sanitizeZipPath(rawPath) {
  const parts = String(rawPath || "file")
    .replace(/\\/g, "/")
    .replace(/[\x00-\x1f\x7f]/g, "")
    .split("/")
    .map((p) => p.trim())
    .filter((p) => p && p !== "." && p !== "..");
  return parts.length ? parts.join("/") : "file";
}

function makeUniqueZipPath(rawPath, used) {
  const base = sanitizeZipPath(rawPath);
  if (!used.has(base)) {
    used.add(base);
    return base;
  }
  const slash = base.lastIndexOf("/");
  const dir = slash >= 0 ? base.slice(0, slash + 1) : "";
  const file = slash >= 0 ? base.slice(slash + 1) : base;
  const dot = file.lastIndexOf(".");
  const stem = dot > 0 ? file.slice(0, dot) : file;
  const ext = dot > 0 ? file.slice(dot) : "";
  let n = 2;
  while (used.has(`${dir}${stem} (${n})${ext}`)) n++;
  const unique = `${dir}${stem} (${n})${ext}`;
  used.add(unique);
  return unique;
}

export function planZip64Archive(files) {
  const used = new Set();
  const { dosDate, dosTime } = dosDateTime();
  const entries = [];
  let offset = 0n;
  let cdSize = 0n;

  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const zipPath = makeUniqueZipPath(f.relPath || f.name, used);
    const nameBuf = Buffer.from(zipPath, "utf8");
    const sizeBig = BigInt(Math.max(0, Math.floor(Number(f.size) || 0)));
    const useZip64File = sizeBig >= UINT32_MAX;
    const localOffset = offset;
    const needsOffset64 = localOffset >= UINT32_MAX;

    const localExtraLen = useZip64File ? 20 : 0;
    const localHeaderLen = 30 + nameBuf.length + localExtraLen;
    const dataDescLen = useZip64File ? 24 : 16;

    const cdZip64Fields = (useZip64File ? 16 : 0) + (needsOffset64 ? 8 : 0);
    const cdExtraLen = cdZip64Fields > 0 ? 4 + cdZip64Fields : 0;
    const cdHeaderLen = 46 + nameBuf.length + cdExtraLen;

    entries.push({
      fileIndex: i,
      nameBuf,
      sizeBig,
      useZip64File,
      needsOffset64,
      localOffset,
      dosDate,
      dosTime,
      crc32: 0,
    });

    offset += BigInt(localHeaderLen) + sizeBig + BigInt(dataDescLen);
    cdSize += BigInt(cdHeaderLen);
  }

  const cdOffset = offset;
  const useZip64Eocd =
    entries.length >= UINT16_MAX || cdSize >= UINT32_MAX || cdOffset >= UINT32_MAX;
  const totalSize = cdOffset + cdSize + (useZip64Eocd ? 76n : 0n) + 22n;

  return { entries, cdOffset, cdSize, useZip64Eocd, totalSize };
}

export function buildLocalFileHeader(entry) {
  const { nameBuf, sizeBig, useZip64File, dosDate, dosTime } = entry;
  const extraLen = useZip64File ? 20 : 0;
  const buf = Buffer.alloc(30 + nameBuf.length + extraLen);

  buf.writeUInt32LE(0x04034b50, 0); // local file header signature
  buf.writeUInt16LE(useZip64File ? 45 : 20, 4); // version needed to extract
  buf.writeUInt16LE(0x0808, 6); // flags: bit 3 (data descriptor) + bit 11 (UTF-8)
  buf.writeUInt16LE(0, 8); // compression method: 0 (STORE)
  buf.writeUInt16LE(dosTime, 10);
  buf.writeUInt16LE(dosDate, 12);
  buf.writeUInt32LE(0, 14); // crc32 in data descriptor
  buf.writeUInt32LE(useZip64File ? 0xffffffff : 0, 18); // comp size
  buf.writeUInt32LE(useZip64File ? 0xffffffff : 0, 22); // uncomp size
  buf.writeUInt16LE(nameBuf.length, 26);
  buf.writeUInt16LE(extraLen, 28);
  nameBuf.copy(buf, 30);

  if (useZip64File) {
    const x = 30 + nameBuf.length;
    buf.writeUInt16LE(0x0001, x); // ZIP64 extended info header ID
    buf.writeUInt16LE(16, x + 2);
    buf.writeBigUInt64LE(sizeBig, x + 4); // uncompressed size
    buf.writeBigUInt64LE(sizeBig, x + 12); // compressed size
  }

  return buf;
}

export function buildDataDescriptor(entry) {
  if (entry.useZip64File) {
    const buf = Buffer.alloc(24);
    buf.writeUInt32LE(0x08074b50, 0);
    buf.writeUInt32LE(entry.crc32 >>> 0, 4);
    buf.writeBigUInt64LE(entry.sizeBig, 8);
    buf.writeBigUInt64LE(entry.sizeBig, 16);
    return buf;
  }
  const buf = Buffer.alloc(16);
  buf.writeUInt32LE(0x08074b50, 0);
  buf.writeUInt32LE(entry.crc32 >>> 0, 4);
  buf.writeUInt32LE(Number(entry.sizeBig), 8);
  buf.writeUInt32LE(Number(entry.sizeBig), 12);
  return buf;
}

export function buildCentralDirectoryAndEnd(plan) {
  const { entries, cdOffset, cdSize, useZip64Eocd } = plan;
  const parts = [];

  for (const entry of entries) {
    const { nameBuf, sizeBig, useZip64File, needsOffset64, localOffset, dosDate, dosTime, crc32 } =
      entry;
    const zip64FieldsLen = (useZip64File ? 16 : 0) + (needsOffset64 ? 8 : 0);
    const extraLen = zip64FieldsLen > 0 ? 4 + zip64FieldsLen : 0;
    const buf = Buffer.alloc(46 + nameBuf.length + extraLen);

    buf.writeUInt32LE(0x02014b50, 0); // central directory file header signature
    buf.writeUInt16LE(45, 4); // version made by (Unix/ZIP64)
    buf.writeUInt16LE(useZip64File || needsOffset64 ? 45 : 20, 6); // version needed
    buf.writeUInt16LE(0x0808, 8); // flags: data descriptor + UTF-8
    buf.writeUInt16LE(0, 10); // method: STORE
    buf.writeUInt16LE(dosTime, 12);
    buf.writeUInt16LE(dosDate, 14);
    buf.writeUInt32LE(crc32 >>> 0, 16);
    buf.writeUInt32LE(useZip64File ? 0xffffffff : Number(sizeBig), 20);
    buf.writeUInt32LE(useZip64File ? 0xffffffff : Number(sizeBig), 24);
    buf.writeUInt16LE(nameBuf.length, 28);
    buf.writeUInt16LE(extraLen, 30);
    buf.writeUInt16LE(0, 32); // file comment length
    buf.writeUInt16LE(0, 34); // disk number start
    buf.writeUInt16LE(0, 36); // internal file attrs
    buf.writeUInt32LE(0, 38); // external file attrs
    buf.writeUInt32LE(needsOffset64 ? 0xffffffff : Number(localOffset), 42);
    nameBuf.copy(buf, 46);

    if (extraLen > 0) {
      let x = 46 + nameBuf.length;
      buf.writeUInt16LE(0x0001, x);
      buf.writeUInt16LE(zip64FieldsLen, x + 2);
      x += 4;
      if (useZip64File) {
        buf.writeBigUInt64LE(sizeBig, x);
        buf.writeBigUInt64LE(sizeBig, x + 8);
        x += 16;
      }
      if (needsOffset64) {
        buf.writeBigUInt64LE(localOffset, x);
      }
    }

    parts.push(buf);
  }

  if (useZip64Eocd) {
    const z64 = Buffer.alloc(56);
    z64.writeUInt32LE(0x06064b50, 0);
    z64.writeBigUInt64LE(44n, 4); // size of zip64 end of central directory record
    z64.writeUInt16LE(45, 12); // version made by
    z64.writeUInt16LE(45, 14); // version needed
    z64.writeUInt32LE(0, 16); // disk number
    z64.writeUInt32LE(0, 20); // disk with CD
    z64.writeBigUInt64LE(BigInt(entries.length), 24);
    z64.writeBigUInt64LE(BigInt(entries.length), 32);
    z64.writeBigUInt64LE(cdSize, 40);
    z64.writeBigUInt64LE(cdOffset, 48);
    parts.push(z64);

    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    loc.writeUInt32LE(0, 4); // disk with zip64 EOCD
    loc.writeBigUInt64LE(cdOffset + cdSize, 8); // offset to zip64 EOCD
    loc.writeUInt32LE(1, 16); // total disks
    parts.push(loc);
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length >= UINT16_MAX ? UINT16_MAX : entries.length, 8);
  eocd.writeUInt16LE(entries.length >= UINT16_MAX ? UINT16_MAX : entries.length, 10);
  eocd.writeUInt32LE(cdSize >= UINT32_MAX ? 0xffffffff : Number(cdSize), 12);
  eocd.writeUInt32LE(cdOffset >= UINT32_MAX ? 0xffffffff : Number(cdOffset), 16);
  eocd.writeUInt16LE(0, 20);
  parts.push(eocd);

  return Buffer.concat(parts);
}
