package com.example.fwtool

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale

data class MaxPartitionStatus(
    val partitionName: String,
    val sourcePath: String,
    val fsType: String, // "EXT4" | "EROFS" | "SPARSE->EXT4" | "SUPER" | "BOOT" | "DTB" | "DISK_DIR" | "ENCRYPTED" | "UNEXTRACTED" | "UNREADABLE"
    val status: String, // "SCANNED" | "PARTIAL" | "ENCRYPTED" | "UNEXTRACTED" | "UNREADABLE"
    val sizeBytes: Long,
    val note: String
)

data class ErofsSuperblock(
    val blockSize: Int,
    val blkszBits: Int,
    val rootNid: Int,
    val metaBlkAddr: Long,
    val blocksCount: Long,
    val volumeName: String,
    val featureIncompat: Long
)

data class ErofsEntry(
    val name: String,
    val fullPath: String,
    val parentDirPath: String,
    val nid: Long,
    val size: Long,
    val mode: Int,
    val isDir: Boolean,
    val isSymlink: Boolean,
    val isCompressed: Boolean
)

data class LpDynamicPartitionExtent(
    val name: String,
    val offsetBytes: Long,
    val sizeBytes: Long
)

object MaxPartitionScanner {

    private const val SPARSE_HEADER_MAGIC = 0xED26FF3AL
    private const val CHUNK_TYPE_RAW = 0xCAC1
    private const val CHUNK_TYPE_FILL = 0xCAC2
    private const val CHUNK_TYPE_DONT_CARE = 0xCAC3
    private const val CHUNK_TYPE_CRC32 = 0xCAC4

    private const val EROFS_SUPER_MAGIC_V1 = 0xE0F5E1E2L
    private const val EROFS_SUPER_OFFSET = 1024L

    private const val LP_GEOMETRY_MAGIC = 0x616C4467L
    private const val LP_METADATA_HEADER_MAGIC = 0x414C5030L

    private const val MAX_UNSPARSE_BYTES = 1536L * 1024L * 1024L
    private const val MAX_EXTRACT_SLICE_BYTES = 1024L * 1024L * 1024L

    // ==================== 1. Android Sparse Image Unpacker ====================

    fun unsparseToTempFile(
        sparseFile: File,
        outRawFile: File,
        maxOutputBytes: Long = MAX_UNSPARSE_BYTES
    ): Long? {
        if (!Ext4Engine.isSparseImage(sparseFile)) return null
        return runCatching {
            RandomAccessFile(sparseFile, "r").use { raf ->
                val hdr = ByteArray(28)
                raf.seek(0L)
                raf.readFully(hdr)
                val magic = readU32LE(hdr, 0)
                if (magic != SPARSE_HEADER_MAGIC) return null
                val fileHdrSz = readU16LE(hdr, 8).coerceAtLeast(28)
                val chunkHdrSz = readU16LE(hdr, 10).coerceAtLeast(12)
                val blkSz = readU32LE(hdr, 12).toInt()
                val totalBlks = readU32LE(hdr, 16)
                val totalChunks = readU32LE(hdr, 20)
                if (blkSz <= 0 || blkSz > 65536 || totalBlks <= 0L) return null
                val expectedOut = totalBlks * blkSz.toLong()
                if (expectedOut <= 0L || expectedOut > maxOutputBytes) return null

                outRawFile.parentFile?.mkdirs()
                if (outRawFile.exists()) outRawFile.delete()
                if (fileHdrSz > 28) raf.seek(fileHdrSz.toLong())

                val chunkHdr = ByteArray(chunkHdrSz)
                val copyBuf = ByteArray(64 * 1024)
                val zeroBuf = ByteArray(minOf(64 * 1024, blkSz))
                var written = 0L

                FileOutputStream(outRawFile).use { out ->
                    for (c in 0 until totalChunks.toInt().coerceAtMost(500_000)) {
                        val rHdr = raf.read(chunkHdr, 0, chunkHdrSz)
                        if (rHdr < 12) break
                        val chunkType = readU16LE(chunkHdr, 0)
                        val chunkBlks = readU32LE(chunkHdr, 4)
                        val totalSz = readU32LE(chunkHdr, 8)
                        val outBytes = chunkBlks * blkSz.toLong()
                        val dataBytes = (totalSz - chunkHdrSz.toLong()).coerceAtLeast(0L)

                        when (chunkType) {
                            CHUNK_TYPE_RAW -> {
                                var rem = minOf(dataBytes, outBytes)
                                while (rem > 0L) {
                                    val n = raf.read(copyBuf, 0, minOf(copyBuf.size.toLong(), rem).toInt())
                                    if (n <= 0) break
                                    out.write(copyBuf, 0, n)
                                    written += n.toLong()
                                    rem -= n.toLong()
                                }
                                if (dataBytes > outBytes) {
                                    raf.seek(raf.filePointer + (dataBytes - outBytes))
                                }
                            }
                            CHUNK_TYPE_FILL -> {
                                val fillWord = ByteArray(4)
                                if (dataBytes >= 4L) {
                                    raf.readFully(fillWord)
                                    if (dataBytes > 4L) raf.seek(raf.filePointer + (dataBytes - 4L))
                                }
                                val fillBlock = ByteArray(64 * 1024)
                                for (i in fillBlock.indices step 4) {
                                    fillBlock[i] = fillWord[0]
                                    if (i + 1 < fillBlock.size) fillBlock[i + 1] = fillWord[1]
                                    if (i + 2 < fillBlock.size) fillBlock[i + 2] = fillWord[2]
                                    if (i + 3 < fillBlock.size) fillBlock[i + 3] = fillWord[3]
                                }
                                var rem = outBytes
                                while (rem > 0L) {
                                    val w = minOf(fillBlock.size.toLong(), rem).toInt()
                                    out.write(fillBlock, 0, w)
                                    written += w.toLong()
                                    rem -= w.toLong()
                                }
                            }
                            CHUNK_TYPE_DONT_CARE -> {
                                if (dataBytes > 0L) raf.seek(raf.filePointer + dataBytes)
                                var rem = outBytes
                                while (rem > 0L) {
                                    val w = minOf(zeroBuf.size.toLong(), rem).toInt()
                                    out.write(zeroBuf, 0, w)
                                    written += w.toLong()
                                    rem -= w.toLong()
                                }
                            }
                            CHUNK_TYPE_CRC32 -> {
                                if (dataBytes > 0L) raf.seek(raf.filePointer + dataBytes)
                            }
                            else -> {
                                if (dataBytes > 0L) raf.seek(raf.filePointer + dataBytes)
                            }
                        }
                    }
                }
                written
            }
        }.getOrNull()
    }

    // ==================== 2. Android super.img (LP_METADATA) ====================

    fun isSuperImage(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < 16384L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val buf = ByteArray(4)
                val offsets = longArrayOf(4096L, 0L)
                offsets.any { off ->
                    if (off + 4L <= file.length()) {
                        raf.seek(off)
                        raf.readFully(buf)
                        val m = readU32LE(buf, 0)
                        m == LP_GEOMETRY_MAGIC || m == LP_METADATA_HEADER_MAGIC
                    } else {
                        false
                    }
                }
            }
        }.getOrDefault(false)
    }

    fun parseSuperPartitions(superFile: File): List<LpDynamicPartitionExtent> {
        if (!superFile.exists() || !superFile.isFile || superFile.length() < 16384L) return emptyList()
        return runCatching {
            RandomAccessFile(superFile, "r").use { raf ->
                val candidateOffsets = longArrayOf(0x3000L, 0x2000L, 0x1000L, 0x0L)
                val probe = ByteArray(128)
                var headerOff = -1L
                for (off in candidateOffsets) {
                    if (off + 128L > superFile.length()) continue
                    raf.seek(off)
                    raf.readFully(probe)
                    if (readU32LE(probe, 0) == LP_METADATA_HEADER_MAGIC) {
                        headerOff = off
                        break
                    }
                }
                if (headerOff < 0L) return emptyList()

                val headerSize = readU32LE(probe, 0x08).toInt().coerceIn(128, 512)
                val tablesSize = readU32LE(probe, 0x2C).toInt().coerceIn(0, 512 * 1024)
                val partsOffRel = readU32LE(probe, 0x50).toInt()
                val partsCount = readU32LE(probe, 0x54).toInt().coerceIn(0, 256)
                val partEntrySz = readU32LE(probe, 0x58).toInt().coerceAtLeast(52)

                val extsOffRel = readU32LE(probe, 0x5C).toInt()
                val extsCount = readU32LE(probe, 0x60).toInt().coerceIn(0, 1024)
                val extEntrySz = readU32LE(probe, 0x64).toInt().coerceAtLeast(24)

                val tablesStart = headerOff + headerSize.toLong()
                if (tablesStart + tablesSize.toLong() > superFile.length()) return emptyList()
                val tables = ByteArray(tablesSize)
                raf.seek(tablesStart)
                raf.readFully(tables)

                val out = mutableListOf<LpDynamicPartitionExtent>()
                for (pIdx in 0 until partsCount) {
                    val pOff = partsOffRel + pIdx * partEntrySz
                    if (pOff + 52 > tables.size) break
                    val rawName = readCString(tables, pOff, 36)
                    val firstExt = readU32LE(tables, pOff + 0x28).toInt()
                    val numExt = readU32LE(tables, pOff + 0x2C).toInt()
                    if (rawName.isBlank() || numExt <= 0) continue

                    // Берём linear-экстенты; если одиночный или подряд, отдаём линейный срез
                    val eOff = extsOffRel + firstExt * extEntrySz
                    if (eOff + 24 > tables.size) continue
                    val targetType = readU32LE(tables, eOff + 0x08).toInt()
                    if (targetType != 0) continue // only LINEAR
                    val firstSector = readU64LE(tables, eOff + 0x0C)
                    var totalSectors = 0L
                    var contiguous = true
                    var expectedNextSector = firstSector
                    for (k in 0 until numExt) {
                        val kOff = extsOffRel + (firstExt + k) * extEntrySz
                        if (kOff + 24 > tables.size) break
                        val kType = readU32LE(tables, kOff + 0x08).toInt()
                        val kNumSec = readU64LE(tables, kOff + 0x00)
                        val kStartSec = readU64LE(tables, kOff + 0x0C)
                        if (kType != 0 || kStartSec != expectedNextSector) {
                            contiguous = false
                            break
                        }
                        totalSectors += kNumSec
                        expectedNextSector += kNumSec
                    }
                    if (!contiguous || totalSectors <= 0L) continue
                    val byteOff = firstSector * 512L
                    val byteLen = totalSectors * 512L
                    if (byteOff >= 0L && byteLen > 0L && byteOff + byteLen <= superFile.length()) {
                        out.add(LpDynamicPartitionExtent(rawName, byteOff, byteLen))
                    }
                }
                out
            }
        }.getOrDefault(emptyList())
    }

    fun sliceSuperPartitionToTempFile(
        superFile: File,
        extent: LpDynamicPartitionExtent,
        destFile: File
    ): Boolean {
        if (extent.sizeBytes <= 0L || extent.sizeBytes > MAX_EXTRACT_SLICE_BYTES) return false
        return runCatching {
            destFile.parentFile?.mkdirs()
            RandomAccessFile(superFile, "r").use { raf ->
                raf.seek(extent.offsetBytes)
                FileOutputStream(destFile).use { out ->
                    val buf = ByteArray(64 * 1024)
                    var rem = extent.sizeBytes
                    while (rem > 0L) {
                        val r = raf.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                        if (r <= 0) break
                        out.write(buf, 0, r)
                        rem -= r.toLong()
                    }
                }
            }
            destFile.exists() && destFile.length() == extent.sizeBytes
        }.getOrDefault(false)
    }

    // ==================== 3. EROFS Filesystem Reader (0xE0F5E1E2) ====================

    fun isErofsImage(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < EROFS_SUPER_OFFSET + 128L) return false
        return runCatching {
            val buf = ByteArray(4)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(EROFS_SUPER_OFFSET)
                raf.readFully(buf)
            }
            readU32LE(buf, 0) == EROFS_SUPER_MAGIC_V1
        }.getOrDefault(false)
    }

    fun parseErofsSuperblock(file: File): ErofsSuperblock? {
        if (!file.exists() || !file.isFile || file.length() < EROFS_SUPER_OFFSET + 128L) return null
        return runCatching {
            val sb = ByteArray(128)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(EROFS_SUPER_OFFSET)
                raf.readFully(sb)
            }
            if (readU32LE(sb, 0) != EROFS_SUPER_MAGIC_V1) return null
            val blkszBits = (sb[0x0C].toInt() and 0xFF).coerceIn(9, 16)
            val blockSize = 1 shl blkszBits
            val rootNid = readU16LE(sb, 0x0E)
            val blocksCount = readU32LE(sb, 0x24)
            val metaBlkAddr = readU32LE(sb, 0x28)
            val volumeName = readCString(sb, 0x40, 16)
            val featureIncompat = readU32LE(sb, 0x50)
            ErofsSuperblock(
                blockSize = blockSize,
                blkszBits = blkszBits,
                rootNid = rootNid,
                metaBlkAddr = metaBlkAddr,
                blocksCount = blocksCount,
                volumeName = volumeName,
                featureIncompat = featureIncompat
            )
        }.getOrNull()
    }

    fun walkErofsAllFiles(file: File, sb: ErofsSuperblock): List<ErofsEntry> {
        val result = ArrayList<ErofsEntry>()
        val visitedNids = HashSet<Long>()
        val maxEntries = 30_000

        RandomAccessFile(file, "r").use { raf ->
            fun walkDir(dirNid: Long, dirPath: String) {
                if (result.size >= maxEntries || !visitedNids.add(dirNid)) return
                val dirBytes = readErofsInodeDataInternal(raf, file.length(), sb, dirNid, maxBytes = 2L * 1024L * 1024L)
                    ?: return
                val blkSz = sb.blockSize
                var blkOff = 0
                while (blkOff + 12 <= dirBytes.size && result.size < maxEntries) {
                    val firstNameOff = readU16LE(dirBytes, blkOff + 8)
                    if (firstNameOff < 12 || firstNameOff > blkSz || firstNameOff % 12 != 0) {
                        blkOff += blkSz
                        continue
                    }
                    val count = firstNameOff / 12
                    val blockEnd = minOf(blkOff + blkSz, dirBytes.size)
                    for (i in 0 until count) {
                        val dOff = blkOff + i * 12
                        val childNid = readU64LE(dirBytes, dOff)
                        val nameOff = readU16LE(dirBytes, dOff + 8)
                        val fType = dirBytes[dOff + 10].toInt() and 0xFF
                        val nextNameOff = if (i + 1 < count) {
                            readU16LE(dirBytes, dOff + 12 + 8)
                        } else {
                            blockEnd - blkOff
                        }
                        val absNameStart = blkOff + nameOff
                        val absNameEnd = minOf(blkOff + nextNameOff, blockEnd)
                        if (absNameStart < blkOff || absNameStart >= absNameEnd) continue
                        var cleanLen = absNameEnd - absNameStart
                        while (cleanLen > 0 && dirBytes[absNameStart + cleanLen - 1].toInt() == 0) {
                            cleanLen--
                        }
                        if (cleanLen <= 0) continue
                        val name = String(dirBytes, absNameStart, cleanLen, StandardCharsets.UTF_8)
                        if (name == "." || name == "..") continue

                        val fullPath = if (dirPath == "/") "/$name" else "$dirPath/$name"
                        val inodeMeta = readErofsInodeMeta(raf, file.length(), sb, childNid)
                        val isDir = inodeMeta?.isDir ?: (fType == 2)
                        val isSymlink = inodeMeta?.isSymlink ?: (fType == 7)
                        val entry = ErofsEntry(
                            name = name,
                            fullPath = fullPath,
                            parentDirPath = dirPath,
                            nid = childNid,
                            size = inodeMeta?.size ?: 0L,
                            mode = inodeMeta?.mode ?: 0,
                            isDir = isDir,
                            isSymlink = isSymlink,
                            isCompressed = inodeMeta?.isCompressed ?: false
                        )
                        result.add(entry)
                        if (isDir && !isSymlink) {
                            walkDir(childNid, fullPath)
                        }
                    }
                    blkOff += blkSz
                }
            }
            walkDir(sb.rootNid.toLong(), "/")
        }
        return result
    }

    fun extractErofsEntryToFile(
        imgFile: File,
        sb: ErofsSuperblock,
        entry: ErofsEntry,
        destFile: File,
        maxBytes: Long = 192L * 1024L * 1024L
    ): Boolean {
        if (entry.isDir || entry.isCompressed) return false
        return runCatching {
            RandomAccessFile(imgFile, "r").use { raf ->
                val data = readErofsInodeDataInternal(raf, imgFile.length(), sb, entry.nid, maxBytes)
                    ?: return false
                destFile.parentFile?.mkdirs()
                destFile.writeBytes(data)
            }
            true
        }.getOrDefault(false)
    }

    fun readErofsTextSnippet(
        imgFile: File,
        sb: ErofsSuperblock,
        entry: ErofsEntry,
        maxBytes: Long = 512L * 1024L
    ): String {
        if (entry.isDir || entry.isCompressed) return ""
        return runCatching {
            RandomAccessFile(imgFile, "r").use { raf ->
                val data = readErofsInodeDataInternal(raf, imgFile.length(), sb, entry.nid, maxBytes)
                    ?: return ""
                String(data, StandardCharsets.UTF_8)
            }
        }.getOrDefault("")
    }

    private data class ErofsInodeMeta(
        val version: Int,
        val dataLayout: Int,
        val inodeSize: Int,
        val xattrBytes: Int,
        val mode: Int,
        val size: Long,
        val rawBlkAddr: Long
    ) {
        val isDir: Boolean get() = (mode and 0xF000) == 0x4000
        val isSymlink: Boolean get() = (mode and 0xF000) == 0xA000
        val isCompressed: Boolean get() = dataLayout == 1 || dataLayout == 3
    }

    private fun readErofsInodeMeta(
        raf: RandomAccessFile,
        fileLen: Long,
        sb: ErofsSuperblock,
        nid: Long
    ): ErofsInodeMeta? {
        val inoOff = sb.metaBlkAddr * sb.blockSize.toLong() + nid * 32L
        if (inoOff < 0L || inoOff + 32L > fileLen) return null
        val hdr = ByteArray(64)
        raf.seek(inoOff)
        val n = raf.read(hdr, 0, minOf(64L, fileLen - inoOff).toInt())
        if (n < 32) return null

        val format = readU16LE(hdr, 0)
        val version = format and 0x01
        val dataLayout = (format ushr 1) and 0x07
        val inodeSize = if (version == 0) 32 else 64
        if (n < inodeSize) return null

        val xattrIcount = readU16LE(hdr, 2)
        val xattrBytes = if (xattrIcount == 0) 0 else 12 + (xattrIcount - 1) * 4
        val mode = readU16LE(hdr, 4)
        val size: Long
        val rawBlkAddr: Long
        if (version == 0) {
            size = readU32LE(hdr, 8)
            rawBlkAddr = readU32LE(hdr, 16)
        } else {
            size = readU64LE(hdr, 8)
            rawBlkAddr = readU32LE(hdr, 16)
        }
        return ErofsInodeMeta(version, dataLayout, inodeSize, xattrBytes, mode, size, rawBlkAddr)
    }

    private fun readErofsInodeDataInternal(
        raf: RandomAccessFile,
        fileLen: Long,
        sb: ErofsSuperblock,
        nid: Long,
        maxBytes: Long
    ): ByteArray? {
        val meta = readErofsInodeMeta(raf, fileLen, sb, nid) ?: return null
        if (meta.isCompressed || meta.size < 0L || meta.size > maxBytes) return null
        val totalSize = meta.size.toInt()
        if (totalSize == 0) return ByteArray(0)

        val blkSz = sb.blockSize
        val out = ByteArrayOutputStream(totalSize)
        val inoOff = sb.metaBlkAddr * blkSz.toLong() + nid * 32L

        when (meta.dataLayout) {
            0 -> { // EROFS_INODE_FLAT_PLAIN
                val dataOff = meta.rawBlkAddr * blkSz.toLong()
                if (dataOff < 0L || dataOff >= fileLen) return null
                raf.seek(dataOff)
                val toRead = minOf(totalSize.toLong(), fileLen - dataOff).toInt()
                val buf = ByteArray(minOf(64 * 1024, toRead))
                var rem = toRead
                while (rem > 0) {
                    val r = raf.read(buf, 0, minOf(buf.size, rem))
                    if (r <= 0) break
                    out.write(buf, 0, r)
                    rem -= r
                }
            }
            2 -> { // EROFS_INODE_FLAT_INLINE (n_full_blocks по rawBlkAddr + tail после inode+xattr)
                val fullBlocks = totalSize / blkSz
                val tailSize = totalSize % blkSz
                if (fullBlocks > 0) {
                    val dataOff = meta.rawBlkAddr * blkSz.toLong()
                    val fullBytes = fullBlocks * blkSz
                    if (dataOff >= 0L && dataOff + fullBytes <= fileLen) {
                        raf.seek(dataOff)
                        val buf = ByteArray(minOf(64 * 1024, fullBytes))
                        var rem = fullBytes
                        while (rem > 0) {
                            val r = raf.read(buf, 0, minOf(buf.size, rem))
                            if (r <= 0) break
                            out.write(buf, 0, r)
                            rem -= r
                        }
                    }
                }
                if (tailSize > 0) {
                    val tailOff = inoOff + meta.inodeSize.toLong() + meta.xattrBytes.toLong()
                    if (tailOff >= 0L && tailOff + tailSize.toLong() <= fileLen) {
                        raf.seek(tailOff)
                        val tailBuf = ByteArray(tailSize)
                        raf.readFully(tailBuf)
                        out.write(tailBuf)
                    }
                }
            }
            else -> return null
        }
        return out.toByteArray()
    }

    // ==================== 4. Device Tree (DTB / DTBO) ASCII Node Extractor ====================

    fun isDtbOrDtbo(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < 8L) return false
        return runCatching {
            val b = ByteArray(4)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(0L)
                raf.readFully(b)
            }
            val be = ((b[0].toInt() and 0xFF) shl 24) or
                ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
            be.toLong() and 0xFFFFFFFFL == 0xD00DFEEDL ||
                be.toLong() and 0xFFFFFFFFL == 0xD7B7AB1EL
        }.getOrDefault(false)
    }

    fun scanDtbAutomotiveStrings(
        file: File,
        keywords: List<String>,
        maxStrings: Int = 120
    ): List<String> {
        if (!file.exists() || !file.isFile) return emptyList()
        val found = LinkedHashSet<String>()
        val maxRead = minOf(file.length(), 16L * 1024L * 1024L)
        RandomAccessFile(file, "r").use { raf ->
            val buf = ByteArray(256 * 1024)
            val sb = StringBuilder(128)
            var offset = 0L
            while (offset < maxRead && found.size < maxStrings) {
                val n = raf.read(buf, 0, minOf(buf.size.toLong(), maxRead - offset).toInt())
                if (n <= 0) break
                offset += n.toLong()
                for (i in 0 until n) {
                    val c = buf[i].toInt() and 0xFF
                    if (c in 0x20..0x7E) {
                        if (sb.length < 160) sb.append(c.toChar())
                    } else {
                        if (sb.length >= 4) {
                            val str = sb.toString().trim()
                            val low = str.lowercase(Locale.US)
                            if (keywords.any { kw -> low.contains(kw) } ||
                                low.contains("/dev/") ||
                                low.contains("uart") ||
                                low.contains("tty") ||
                                low.contains("can") ||
                                low.contains("spi") ||
                                low.contains("i2c")
                            ) {
                                found.add(str)
                            }
                        }
                        sb.setLength(0)
                    }
                }
            }
        }
        return found.toList()
    }

    // ==================== Utilities ====================

    private fun readCString(buf: ByteArray, offset: Int, maxLen: Int): String {
        val end = minOf(buf.size, offset + maxLen)
        var len = 0
        while (offset + len < end && buf[offset + len].toInt() != 0) {
            len++
        }
        return String(buf, offset, len, StandardCharsets.UTF_8).trim()
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readU32LE(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFFL)) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 3].toLong() and 0xFFL) shl 24)

    private fun readU64LE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = v or ((buf[offset + i].toLong() and 0xFFL) shl (i * 8))
        }
        return v
    }
}
