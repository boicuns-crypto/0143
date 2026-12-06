package com.example.fwtool

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.ZipException
import java.util.zip.ZipInputStream

data class MaxPartitionStatus(
    val partitionName: String,
    val sourcePath: String,
    val fsType: String, // "EXT4" | "EROFS" | "SPARSE->EXT4" | "SUPER" | "BOOT" | "DTB" | "DISK_DIR" | "GZIP" | "TAR" | "CPIO" | "GPT" | "ENCRYPTED" | "UNEXTRACTED" | "UNREADABLE"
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
    val featureIncompat: Long,
    val baseOffset: Long = 0L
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

    fun isSuperImage(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + 16384L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val buf = ByteArray(4)
                val offsets = longArrayOf(4096L, 0L)
                offsets.any { rel ->
                    val off = baseOffset + rel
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

    fun parseSuperPartitions(superFile: File, baseOffset: Long = 0L): List<LpDynamicPartitionExtent> {
        if (!superFile.exists() || !superFile.isFile || baseOffset < 0L || superFile.length() < baseOffset + 16384L) return emptyList()
        return runCatching {
            RandomAccessFile(superFile, "r").use { raf ->
                val candidateOffsets = longArrayOf(0x3000L, 0x2000L, 0x1000L, 0x0L)
                val probe = ByteArray(128)
                var headerOff = -1L
                for (rel in candidateOffsets) {
                    val off = baseOffset + rel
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
                    val byteOff = baseOffset + firstSector * 512L
                    val byteLen = totalSectors * 512L
                    if (byteOff >= baseOffset && byteLen > 0L && byteOff + byteLen <= superFile.length()) {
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

    fun isErofsImage(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + EROFS_SUPER_OFFSET + 128L) return false
        return runCatching {
            val buf = ByteArray(4)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset + EROFS_SUPER_OFFSET)
                raf.readFully(buf)
            }
            readU32LE(buf, 0) == EROFS_SUPER_MAGIC_V1
        }.getOrDefault(false)
    }

    fun parseErofsSuperblock(file: File, baseOffset: Long = 0L): ErofsSuperblock? {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + EROFS_SUPER_OFFSET + 128L) return null
        return runCatching {
            val sb = ByteArray(128)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset + EROFS_SUPER_OFFSET)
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
                featureIncompat = featureIncompat,
                baseOffset = baseOffset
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
        if (entry.isDir) return false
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
        if (entry.isDir) return ""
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
        val inoOff = sb.baseOffset + sb.metaBlkAddr * sb.blockSize.toLong() + nid * 32L
        if (inoOff < sb.baseOffset || inoOff + 32L > fileLen) return null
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
        if (meta.size < 0L || meta.size > maxBytes) return null
        val totalSize = meta.size.toInt()
        if (totalSize == 0) return ByteArray(0)

        val blkSz = sb.blockSize
        val out = ByteArrayOutputStream(totalSize)
        val inoOff = sb.baseOffset + sb.metaBlkAddr * blkSz.toLong() + nid * 32L

        when (meta.dataLayout) {
            0 -> { // EROFS_INODE_FLAT_PLAIN
                val dataOff = sb.baseOffset + meta.rawBlkAddr * blkSz.toLong()
                if (dataOff < sb.baseOffset || dataOff >= fileLen) return null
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
                    val dataOff = sb.baseOffset + meta.rawBlkAddr * blkSz.toLong()
                    val fullBytes = fullBlocks * blkSz
                    if (dataOff >= sb.baseOffset && dataOff + fullBytes <= fileLen) {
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
            1 -> { // EROFS_INODE_FLAT_COMPRESSION_LEGACY (8-byte z_erofs_map_header + 8-byte lcluster indexes)
                return readErofsCompressedLegacy(raf, fileLen, sb, inoOff, meta, totalSize)
            }
            else -> return null
        }
        return out.toByteArray()
    }

    private fun readErofsCompressedLegacy(
        raf: RandomAccessFile,
        fileLen: Long,
        sb: ErofsSuperblock,
        inoOff: Long,
        meta: ErofsInodeMeta,
        totalSize: Int
    ): ByteArray? {
        val mapOff = inoOff + meta.inodeSize.toLong() + meta.xattrBytes.toLong()
        if (mapOff < sb.baseOffset || mapOff + 8L > fileLen) return null
        val hdr = ByteArray(8)
        raf.seek(mapOff)
        raf.readFully(hdr)
        val advise = readU16LE(hdr, 2)
        if ((advise and 0x01) != 0) return null // compacted 2B не относится к layout=1
        val algo = hdr[4].toInt() and 0x0F // 0=LZ4, 2=DEFLATE
        val clusterBits = 12 + (hdr[5].toInt() and 0x07)
        if (clusterBits !in 12..16) return null
        val lclusterSz = 1 shl clusterBits
        val numClusters = ((totalSize.toLong() + lclusterSz.toLong() - 1L) / lclusterSz.toLong()).toInt()
        if (numClusters <= 0 || numClusters > 262_144) return null

        val idxTableOff = mapOff + 8L
        val idxTableBytes = numClusters * 8
        if (idxTableOff + idxTableBytes.toLong() > fileLen) return null
        val idxBuf = ByteArray(idxTableBytes)
        raf.seek(idxTableOff)
        raf.readFully(idxBuf)

        val outBuf = ByteArray(totalSize)
        val blkSz = sb.blockSize
        val hasZeroPad = (sb.featureIncompat and 0x01L) != 0L
        val pclusterBuf = ByteArray(lclusterSz)

        var cIdx = 0
        while (cIdx < numClusters) {
            val cOff = cIdx * 8
            val cAdv = readU16LE(idxBuf, cOff)
            val cType = cAdv and 0x03
            val clusterOfs = readU16LE(idxBuf, cOff + 2)
            val blkAddr = readU32LE(idxBuf, cOff + 4)

            val outStart = cIdx * lclusterSz
            val remFile = totalSize - outStart
            if (remFile <= 0) break

            if (cType == 0) { // PLAIN
                val physOff = sb.baseOffset + blkAddr * blkSz.toLong()
                if (physOff < sb.baseOffset || physOff >= fileLen) return null
                val copyLen = minOf(lclusterSz - clusterOfs, remFile)
                if (copyLen > 0) {
                    val srcPos = physOff + clusterOfs.toLong()
                    if (srcPos + copyLen.toLong() > fileLen) return null
                    raf.seek(srcPos)
                    raf.readFully(outBuf, outStart, copyLen)
                }
                cIdx++
            } else if (cType == 1) { // HEAD
                var span = 1
                while (cIdx + span < numClusters) {
                    val nType = readU16LE(idxBuf, (cIdx + span) * 8) and 0x03
                    if (nType == 2) span++ else break
                }
                val expectedSpanBytes = minOf(span * lclusterSz - clusterOfs, remFile)
                val physOff = sb.baseOffset + blkAddr * blkSz.toLong()
                if (physOff < sb.baseOffset || physOff + lclusterSz.toLong() > fileLen) return null
                raf.seek(physOff)
                raf.readFully(pclusterBuf)

                val decomp = when (algo) {
                    0 -> decompressErofsLz4Pcluster(pclusterBuf, expectedSpanBytes + clusterOfs, hasZeroPad)
                    2 -> decompressErofsDeflatePcluster(pclusterBuf, expectedSpanBytes + clusterOfs, hasZeroPad)
                    else -> null
                } ?: return null

                val srcStart = clusterOfs.coerceIn(0, decomp.size)
                val avail = (decomp.size - srcStart).coerceAtLeast(0)
                val copyLen = minOf(expectedSpanBytes, avail)
                if (copyLen <= 0) return null
                System.arraycopy(decomp, srcStart, outBuf, outStart, copyLen)
                cIdx += span
            } else {
                // Одиночный NONHEAD без HEAD — некорректный индекс
                return null
            }
        }
        return outBuf
    }

    private fun decompressErofsLz4Pcluster(
        pcluster: ByteArray,
        targetOutLen: Int,
        hasZeroPad: Boolean
    ): ByteArray? {
        if (targetOutLen <= 0) return ByteArray(0)
        val startCandidates = if (hasZeroPad) {
            var leadZero = 0
            while (leadZero < pcluster.size && pcluster[leadZero].toInt() == 0) leadZero++
            intArrayOf(leadZero, 0)
        } else {
            intArrayOf(0)
        }
        for (startOff in startCandidates.distinct()) {
            if (startOff >= pcluster.size) continue
            val dec = decompressLz4RawBlock(pcluster, startOff, pcluster.size - startOff, targetOutLen)
            if (dec != null && dec.size >= minOf(targetOutLen, 1)) return dec
        }
        return null
    }

    private fun decompressErofsDeflatePcluster(
        pcluster: ByteArray,
        targetOutLen: Int,
        hasZeroPad: Boolean
    ): ByteArray? {
        val startOff = if (hasZeroPad) {
            var leadZero = 0
            while (leadZero < pcluster.size && pcluster[leadZero].toInt() == 0) leadZero++
            leadZero
        } else 0
        if (startOff >= pcluster.size) return null
        return runCatching {
            val inflater = Inflater(true)
            try {
                inflater.setInput(pcluster, startOff, pcluster.size - startOff)
                val out = ByteArray(targetOutLen)
                val n = inflater.inflate(out)
                if (n > 0) out.copyOf(n) else null
            } finally {
                inflater.end()
            }
        }.getOrNull()
    }

    internal fun decompressLz4RawBlock(
        src: ByteArray,
        srcOff: Int,
        srcLen: Int,
        maxOutLen: Int
    ): ByteArray? {
        if (srcOff < 0 || srcLen <= 0 || srcOff + srcLen > src.size || maxOutLen <= 0) return null
        val out = ByteArray(maxOutLen)
        var ip = srcOff
        val ipEnd = srcOff + srcLen
        var op = 0
        while (ip < ipEnd) {
            val token = src[ip++].toInt() and 0xFF
            var litLen = token ushr 4
            if (litLen == 15) {
                while (ip < ipEnd) {
                    val b = src[ip++].toInt() and 0xFF
                    litLen += b
                    if (b != 255) break
                }
            }
            if (litLen < 0 || ip + litLen > ipEnd || op + litLen > maxOutLen) return null
            if (litLen > 0) {
                System.arraycopy(src, ip, out, op, litLen)
                ip += litLen
                op += litLen
            }
            if (ip >= ipEnd || op >= maxOutLen) break

            if (ip + 2 > ipEnd) return null
            val matchOffset = (src[ip].toInt() and 0xFF) or ((src[ip + 1].toInt() and 0xFF) shl 8)
            ip += 2
            if (matchOffset <= 0 || matchOffset > op) return null

            var matchLen = token and 0x0F
            if (matchLen == 15) {
                while (ip < ipEnd) {
                    val b = src[ip++].toInt() and 0xFF
                    matchLen += b
                    if (b != 255) break
                }
            }
            matchLen += 4
            if (op + matchLen > maxOutLen) return null
            var matchPos = op - matchOffset
            for (k in 0 until matchLen) {
                out[op++] = out[matchPos++]
            }
        }
        return if (op > 0) out.copyOf(op) else null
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

    // ==================== 5. GZIP, TAR, GPT, Deep Carving & Automotive Binary Scan ====================

    enum class CarvedKind {
        EXT4,
        EROFS,
        SPARSE,
        SUPER,
        ANDROID_BOOT,
        VNDRBOOT,
        DTB,
        DTBO,
        SQUASHFS,
        GZIP,
        ZIP_APK,
        TAR,
        CPIO,
        DESA,
        CRAU,
        ELF,
        QNX_IFS
    }

    data class CarvedContainerRegion(
        val kind: CarvedKind,
        val offsetBytes: Long,
        val estimatedSizeBytes: Long,
        val label: String,
        val hasExactBounds: Boolean = false
    )

    data class GptPartitionEntry(
        val name: String,
        val offsetBytes: Long,
        val sizeBytes: Long
    )

    data class BinaryAutoSignalSummary(
        val devNodes: List<String>,
        val matchedKeywords: List<String>,
        val props: List<Pair<String, String>>,
        val initCommands: List<String>
    )

    fun isGzipStreamAt(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + 10L) return false
        return runCatching {
            val h = ByteArray(10)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(h)
            }
            isValidGzipHeader(h, 0, h.size)
        }.getOrDefault(false)
    }

    /**
     * Распаковывает GZIP-поток из файла (включая нарезанные сегменты с нулевым/бинарным хвостом).
     * Если после конца первого GZIP-члена идёт padding и GZIPInputStream бросает ZipException/EOFException,
     * уже распакованные валидные байты сохраняются полностью.
     */
    fun decompressGzipResilient(
        gzipFile: File,
        outFile: File,
        baseOffset: Long = 0L,
        maxSourceBytes: Long = gzipFile.length() - baseOffset,
        maxOutputBytes: Long = 512L * 1024L * 1024L
    ): Long {
        if (!isGzipStreamAt(gzipFile, baseOffset)) return 0L
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        val limitSrc = maxSourceBytes.coerceAtMost(gzipFile.length() - baseOffset).coerceAtLeast(10L)
        var written = 0L
        val buf = ByteArray(64 * 1024)
        RandomAccessFile(gzipFile, "r").use { raf ->
            raf.seek(baseOffset)
            val bounded = BufferedInputStream(BoundedRafInputStream(raf, limitSrc), 64 * 1024)
            try {
                GZIPInputStream(bounded, 64 * 1024).use { gz ->
                    FileOutputStream(outFile).use { out ->
                        while (written < maxOutputBytes) {
                            val toRead = minOf(buf.size.toLong(), maxOutputBytes - written).toInt()
                            val r = try {
                                gz.read(buf, 0, toRead)
                            } catch (e: ZipException) {
                                if (written > 0L) -1 else throw e
                            } catch (e: EOFException) {
                                if (written > 0L) -1 else throw e
                            }
                            if (r <= 0) break
                            out.write(buf, 0, r)
                            written += r.toLong()
                        }
                    }
                }
            } catch (_: Throwable) {
                if (written <= 0L && outFile.exists()) {
                    runCatching { outFile.delete() }
                }
            }
        }
        return if (written > 0L && outFile.exists()) written else 0L
    }

    fun isTarFile(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + 512L) return false
        return runCatching {
            val hdr = ByteArray(512)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(hdr)
            }
            hasTarUstarMagic(hdr, 0)
        }.getOrDefault(false)
    }

    fun extractTarArchiveToDir(
        tarFile: File,
        outDir: File,
        baseOffset: Long = 0L,
        maxSourceBytes: Long = tarFile.length() - baseOffset,
        maxEntryBytes: Long = 256L * 1024L * 1024L,
        maxEntries: Int = 25_000
    ): List<Pair<String, File?>> {
        val results = mutableListOf<Pair<String, File?>>()
        if (!isTarFile(tarFile, baseOffset)) return results
        outDir.mkdirs()
        val hdr = ByteArray(512)
        val buf = ByteArray(64 * 1024)
        RandomAccessFile(tarFile, "r").use { raf ->
            raf.seek(baseOffset)
            val inp = BufferedInputStream(BoundedRafInputStream(raf, maxSourceBytes), 64 * 1024)
            while (results.size < maxEntries) {
                val readHdr = readExact(inp, hdr, 512)
                if (readHdr < 512 || hdr.all { it == 0.toByte() }) break
                val name = parseTarString(hdr, 0, 100)
                val prefix = parseTarString(hdr, 345, 155)
                val fullName = if (prefix.isNotEmpty()) "$prefix/$name" else name
                val size = parseTarOctal(hdr, 124, 12).coerceAtLeast(0L)
                val typeFlag = hdr[156].toInt().toChar()
                val paddedSize = ((size + 511L) / 512L) * 512L

                if (fullName.isNotBlank() && typeFlag != '5' && typeFlag != '2' && typeFlag != '1' && !fullName.endsWith("/")) {
                    val safeRel = fullName.replace('\\', '/').trimStart('/')
                        .split('/').filter { it.isNotBlank() && it != "." && it != ".." }.joinToString("/")
                    if (safeRel.isNotBlank() && size in 1L..maxEntryBytes) {
                        val dest = File(outDir, safeRel)
                        dest.parentFile?.mkdirs()
                        dest.outputStream().use { out ->
                            var rem = size
                            while (rem > 0L) {
                                val r = inp.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                                if (r <= 0) break
                                out.write(buf, 0, r)
                                rem -= r.toLong()
                            }
                        }
                        results.add("/$safeRel" to dest)
                        val padSkip = paddedSize - size
                        if (padSkip > 0L) skipStreamBytes(inp, padSkip)
                    } else {
                        results.add("/$safeRel" to null)
                        if (paddedSize > 0L) skipStreamBytes(inp, paddedSize)
                    }
                } else {
                    if (paddedSize > 0L) skipStreamBytes(inp, paddedSize)
                }
            }
        }
        return results
    }

    fun isDtbOrDtboAt(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + 16L) return false
        return runCatching {
            val b = ByteArray(8)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(b)
            }
            val be = readU32BE(b, 0)
            be == 0xD00DFEEDL || be == 0xD7B7AB1EL
        }.getOrDefault(false)
    }

    fun isZipAt(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() < baseOffset + 30L) return false
        return runCatching {
            val h = ByteArray(4)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(h)
            }
            h[0] == 0x50.toByte() && h[1] == 0x4B.toByte() && h[2] == 0x03.toByte() && h[3] == 0x04.toByte()
        }.getOrDefault(false)
    }

    fun parseGptPartitions(file: File, baseOffset: Long = 0L): List<GptPartitionEntry> {
        if (!file.exists() || !file.isFile || file.length() < baseOffset + 4096L) return emptyList()
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val fileLen = raf.length()
                val sectorSizes = intArrayOf(512, 4096)
                for (sectorSz in sectorSizes) {
                    val hdrOff = baseOffset + sectorSz.toLong()
                    if (hdrOff + 92L > fileLen) continue
                    val hdr = ByteArray(92)
                    raf.seek(hdrOff)
                    raf.readFully(hdr)
                    if (String(hdr, 0, 8, StandardCharsets.US_ASCII) != "EFI PART") continue

                    val partEntryLba = readU64LE(hdr, 72)
                    val numEntries = readU32LE(hdr, 80).toInt().coerceIn(0, 256)
                    val entrySize = readU32LE(hdr, 84).toInt().coerceIn(128, 512)
                    val entriesOff = baseOffset + partEntryLba * sectorSz.toLong()
                    if (entriesOff < baseOffset || entriesOff + numEntries.toLong() * entrySize.toLong() > fileLen) continue

                    val out = mutableListOf<GptPartitionEntry>()
                    val entryBuf = ByteArray(entrySize)
                    for (i in 0 until numEntries) {
                        raf.seek(entriesOff + i.toLong() * entrySize.toLong())
                        raf.readFully(entryBuf)
                        var allZeroType = true
                        for (j in 0 until 16) {
                            if (entryBuf[j].toInt() != 0) {
                                allZeroType = false
                                break
                            }
                        }
                        if (allZeroType) continue
                        val firstLba = readU64LE(entryBuf, 32)
                        val lastLba = readU64LE(entryBuf, 40)
                        if (lastLba < firstLba) continue
                        val partOff = baseOffset + firstLba * sectorSz.toLong()
                        val partSz = (lastLba - firstLba + 1L) * sectorSz.toLong()
                        if (partOff < baseOffset || partSz <= 0L || partOff + partSz > fileLen) continue

                        val nameSb = StringBuilder(36)
                        var off = 56
                        while (off + 1 < entrySize && nameSb.length < 36) {
                            val ch = readU16LE(entryBuf, off)
                            if (ch == 0) break
                            if (ch in 0x20..0x7E) nameSb.append(ch.toChar())
                            off += 2
                        }
                        val cleanName = nameSb.toString().trim().ifBlank { "gpt_part_$i" }
                        out.add(GptPartitionEntry(cleanName, partOff, partSz))
                    }
                    if (out.isNotEmpty()) return@use out
                }
                emptyList()
            }
        }.getOrDefault(emptyList())
    }

    private const val CARVE_CHUNK_SIZE = 4 * 1024 * 1024
    private const val CARVE_PRE_RESERVE = 1152
    private const val CARVE_LOOKAHEAD = 512
    private const val CARVE_OVERLAP = CARVE_PRE_RESERVE + CARVE_LOOKAHEAD
    private const val MAX_CARVED_REGIONS = 512

    private val CARVE_START_LUT = BooleanArray(256).apply {
        this[0x53] = true // EXT4 53 EF (+0x438)
        this[0xE2] = true // EROFS E2 E1 F5 E0 (+0x400)
        this[0x3A] = true // Sparse 3A FF 26 ED
        this['g'.code] = true // Super geometry 67 44 6C 61 ("gDla")
        this['0'.code] = true // Super metadata 30 50 4C 41 ("0PLA")
        this['A'.code] = true // ANDROID!
        this['V'.code] = true // VNDRBOOT
        this['D'.code] = true // DESA
        this['C'.code] = true // CrAU
        this[0xD0] = true // DTB D0 0D FE ED
        this[0xD7] = true // DTBO D7 B7 AB 1E
        this['h'.code] = true // SquashFS hsqs
        this['s'.code] = true // SquashFS sqsh
        this[0x1F] = true // GZIP 1F 8B 08
        this['P'.code] = true // PK\x03\x04
        this['u'.code] = true // TAR ustar (+257)
        this[0x30] = true // CPIO 070701 / 070702
        this[0x7F] = true // ELF
        this[0xEB] = true // QNX IFS
        this[0x00] = true // QNX IFS BE
    }

    /**
     * Находит точный конец ZIP/APK-архива через EOCD (PK\x05\x06) и проверку Central Directory (PK\x01\x02).
     * Возвращает пару (trueZipStart, zipEndExclusive), чтобы при попадании в середину APK восстановить его начало.
     */
    fun findZipArchiveBounds(
        raf: RandomAccessFile,
        localHeaderPos: Long,
        fileLen: Long,
        maxSearchBytes: Long = 128L * 1024L * 1024L
    ): Pair<Long, Long>? {
        if (localHeaderPos < 0L || localHeaderPos + 30L > fileLen) return null
        val savedPos = runCatching { raf.filePointer }.getOrNull()
        try {
            val scanLimitEnd = minOf(fileLen, localHeaderPos + maxSearchBytes)
            val chunkSz = 256 * 1024
            val overlap = 32
            val buf = ByteArray(chunkSz + overlap)
            var carry = 0
            var cursor = localHeaderPos
            val hdrCheck = ByteArray(4)

            while (cursor < scanLimitEnd) {
                val toRead = minOf(chunkSz.toLong(), scanLimitEnd - cursor).toInt()
                raf.seek(cursor)
                val r = readExactRaf(raf, buf, carry, toRead)
                if (r <= 0) break
                val valid = carry + r
                val bufAbsStart = cursor - carry.toLong()
                val limit = valid - 22

                var i = 0
                while (i <= limit) {
                    if (buf[i] == 0x50.toByte() && buf[i + 1] == 0x4B.toByte() &&
                        buf[i + 2] == 0x05.toByte() && buf[i + 3] == 0x06.toByte()
                    ) {
                        val totalEntries = readU16LE(buf, i + 10)
                        val cdSize = readU32LE(buf, i + 12)
                        val cdOffset = readU32LE(buf, i + 16)
                        val commentLen = readU16LE(buf, i + 20)
                        val eocdAbs = bufAbsStart + i.toLong()
                        val zipEndAbs = eocdAbs + 22L + commentLen.toLong()
                        val cdStartAbs = eocdAbs - cdSize
                        val trueStartAbs = cdStartAbs - cdOffset

                        if (totalEntries in 1..65534 &&
                            cdSize in 46L..(32L * 1024L * 1024L) &&
                            cdOffset >= 30L &&
                            cdStartAbs > trueStartAbs &&
                            trueStartAbs >= 0L &&
                            trueStartAbs <= localHeaderPos &&
                            zipEndAbs <= fileLen
                        ) {
                            // Проверяем PK\x01\x02 в начале Central Directory и PK\x03\x04 в trueStartAbs
                            raf.seek(cdStartAbs)
                            if (readExactRaf(raf, hdrCheck, 0, 4) == 4 &&
                                hdrCheck[0] == 0x50.toByte() && hdrCheck[1] == 0x4B.toByte() &&
                                hdrCheck[2] == 0x01.toByte() && hdrCheck[3] == 0x02.toByte()
                            ) {
                                raf.seek(trueStartAbs)
                                if (readExactRaf(raf, hdrCheck, 0, 4) == 4 &&
                                    hdrCheck[0] == 0x50.toByte() && hdrCheck[1] == 0x4B.toByte() &&
                                    hdrCheck[2] == 0x03.toByte() && hdrCheck[3] == 0x04.toByte()
                                ) {
                                    return trueStartAbs to zipEndAbs
                                }
                            }
                        }
                    }
                    i++
                }
                cursor += r.toLong()
                if (cursor < scanLimitEnd) {
                    val keep = minOf(overlap, valid)
                    System.arraycopy(buf, valid - keep, buf, 0, keep)
                    carry = keep
                }
            }
            return null
        } finally {
            if (savedPos != null) runCatching { raf.seek(savedPos) }
        }
    }

    fun findZipArchiveEndOffset(
        raf: RandomAccessFile,
        zipStartOffset: Long,
        fileLen: Long,
        maxSearchBytes: Long = 128L * 1024L * 1024L
    ): Long? {
        val bounds = findZipArchiveBounds(raf, zipStartOffset, fileLen, maxSearchBytes) ?: return null
        return if (bounds.first == zipStartOffset) bounds.second else null
    }

    /**
     * Глубокий потоковый поиск вложенных ФС и контейнеров (EXT4, EROFS, Sparse, Super, Boot,
     * DTB, SquashFS, GZIP, ZIP/APK, TAR, CPIO, DESA, CrAU, ELF, QNX) внутри большого .bin/.img.
     */
    fun carveCompositeContainerRegions(
        file: File,
        existingGzipOffsets: Set<Long> = emptySet(),
        maxFileScanBytes: Long = Long.MAX_VALUE,
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): List<CarvedContainerRegion> {
        if (!file.exists() || !file.isFile || file.length() < 512L) return emptyList()
        val fileLen = minOf(file.length(), maxFileScanBytes)
        val regions = mutableListOf<CarvedContainerRegion>()
        val seenOffsets = HashSet<Long>()
        val coveredFsRanges = mutableListOf<LongRange>()
        val coveredExactArchiveRanges = mutableListOf<LongRange>()
        val buf = ByteArray(CARVE_CHUNK_SIZE + CARVE_OVERLAP)
        var carryLen = 0
        var streamPos = 0L
        var lastReportedBytes = -1L

        RandomAccessFile(file, "r").use { raf ->
            while (streamPos < fileLen && regions.size < MAX_CARVED_REGIONS) {
                val toRead = minOf(CARVE_CHUNK_SIZE.toLong(), fileLen - streamPos).toInt()
                var readTotal = 0
                while (readTotal < toRead) {
                    val r = raf.read(buf, carryLen + readTotal, toRead - readTotal)
                    if (r <= 0) break
                    readTotal += r
                }
                if (readTotal <= 0) break

                val validLen = carryLen + readTotal
                val isLast = (streamPos + readTotal.toLong()) >= fileLen
                val bufAbsStart = streamPos - carryLen.toLong()
                val scanStart = if (streamPos == 0L || carryLen == 0) 0 else CARVE_PRE_RESERVE
                val scanEnd = if (isLast) validLen else (validLen - CARVE_LOOKAHEAD).coerceAtLeast(scanStart)

                var jumpedOut = false
                var pos = scanStart
                while (pos < scanEnd && regions.size < MAX_CARVED_REGIONS) {
                    val b = buf[pos].toInt() and 0xFF
                    if (!CARVE_START_LUT[b]) {
                        pos++
                        continue
                    }

                    val candidateAbsHere = bufAbsStart + pos.toLong()
                    if (coveredExactArchiveRanges.any { candidateAbsHere in it }) {
                        pos++
                        continue
                    }
                    // Не ищем вторичные артефакты (APK/ELF/GZIP) внутри уже найденных разделов EXT4/EROFS
                    val insideFs = coveredFsRanges.any { candidateAbsHere in it }

                    val carved = detectCarvedRegionAt(
                        raf = raf,
                        fileLen = file.length(),
                        buf = buf,
                        validLen = validLen,
                        pos = pos,
                        bufAbsStart = bufAbsStart,
                        insideCoveredFs = insideFs,
                        existingGzipOffsets = existingGzipOffsets
                    )
                    if (carved != null && seenOffsets.add(carved.offsetBytes)) {
                        regions.add(carved)
                        if (carved.kind == CarvedKind.EXT4 || carved.kind == CarvedKind.EROFS) {
                            val endExcl = (carved.offsetBytes + carved.estimatedSizeBytes).coerceAtMost(fileLen)
                            if (endExcl > carved.offsetBytes) {
                                coveredFsRanges.add(carved.offsetBytes until endExcl)
                            }
                        }
                        if (carved.kind == CarvedKind.ZIP_APK && carved.hasExactBounds) {
                            val endExcl = (carved.offsetBytes + carved.estimatedSizeBytes).coerceAtMost(fileLen)
                            if (endExcl > carved.offsetBytes) {
                                coveredExactArchiveRanges.add(carved.offsetBytes until endExcl)
                                val chunkAbsEnd = bufAbsStart + scanEnd.toLong()
                                if (endExcl < chunkAbsEnd) {
                                    pos = (endExcl - bufAbsStart).toInt().coerceAtLeast(pos + 1)
                                    continue
                                } else if (endExcl > streamPos + readTotal.toLong() && endExcl < fileLen) {
                                    // Быстрый скачок потока сразу за границу найденного APK/ZIP
                                    raf.seek(endExcl)
                                    streamPos = endExcl
                                    carryLen = 0
                                    jumpedOut = true
                                    break
                                }
                            }
                        }
                        if (carved.kind == CarvedKind.GZIP || carved.kind == CarvedKind.ZIP_APK ||
                            carved.kind == CarvedKind.ELF || carved.kind == CarvedKind.ANDROID_BOOT
                        ) {
                            pos += 64
                            continue
                        }
                    }
                    pos++
                }

                if (jumpedOut) {
                    if (streamPos - lastReportedBytes >= 16L * 1024L * 1024L) {
                        lastReportedBytes = streamPos
                        val mbDone = streamPos / (1024L * 1024L)
                        val mbTot = (fileLen / (1024L * 1024L)).coerceAtLeast(1L)
                        onProgress(
                            (streamPos.toFloat() / fileLen.toFloat()).coerceIn(0f, 1f),
                            "Сканирование контейнера ${file.name} ($mbDone / $mbTot МБ)…"
                        )
                    }
                    continue
                }

                streamPos += readTotal.toLong()
                if (streamPos - lastReportedBytes >= 16L * 1024L * 1024L || isLast) {
                    lastReportedBytes = streamPos
                    val mbDone = streamPos / (1024L * 1024L)
                    val mbTot = (fileLen / (1024L * 1024L)).coerceAtLeast(1L)
                    onProgress(
                        (streamPos.toFloat() / fileLen.toFloat()).coerceIn(0f, 1f),
                        "Сканирование контейнера ${file.name} ($mbDone / $mbTot МБ)…"
                    )
                }

                if (!isLast && regions.size < MAX_CARVED_REGIONS) {
                    val nextCarry = minOf(CARVE_OVERLAP, validLen)
                    if (nextCarry > 0) {
                        System.arraycopy(buf, validLen - nextCarry, buf, 0, nextCarry)
                    }
                    carryLen = nextCarry
                }
            }
        }
        return regions.sortedBy { it.offsetBytes }
    }

    private fun detectCarvedRegionAt(
        raf: RandomAccessFile,
        fileLen: Long,
        buf: ByteArray,
        validLen: Int,
        pos: Int,
        bufAbsStart: Long,
        insideCoveredFs: Boolean,
        existingGzipOffsets: Set<Long>
    ): CarvedContainerRegion? {
        val b = buf[pos].toInt() and 0xFF
        val absPos = bufAbsStart + pos.toLong()

        // 1. EXT4 magic 53 EF (+0x438 от начала образа)
        if (b == 0x53 && pos >= 0x438 && pos + 1 < validLen && (buf[pos + 1].toInt() and 0xFF) == 0xEF) {
            val sb = pos - 0x38
            val fsStart = absPos - 0x438L
            if (fsStart >= 0L && sb + 0x100 <= validLen && isStrictExt4Superblock(buf, sb, fsStart, fileLen)) {
                val logBlk = readU32LE(buf, sb + 0x18).toInt().coerceIn(0, 6)
                val blkSz = 1024L shl logBlk
                val blocksLo = readU32LE(buf, sb + 0x04)
                val totalSz = minOf(blocksLo * blkSz, fileLen - fsStart)
                val vol = readCString(buf, sb + 0x78, 16)
                    .replace(Regex("[^a-zA-Z0-9._-]"), "_")
                    .trim('_')
                    .ifBlank { "ext4_0x${fsStart.toString(16)}" }
                return CarvedContainerRegion(CarvedKind.EXT4, fsStart, totalSz, vol)
            }
        }

        // 2. EROFS magic E2 E1 F5 E0 (+0x400 от начала образа)
        if (b == 0xE2 && pos >= 0x400 && pos + 0x54 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0xE1 &&
            (buf[pos + 2].toInt() and 0xFF) == 0xF5 &&
            (buf[pos + 3].toInt() and 0xFF) == 0xE0
        ) {
            val fsStart = absPos - 0x400L
            val blkszBits = buf[pos + 0x0C].toInt() and 0xFF
            val blocksCount = readU32LE(buf, pos + 0x24)
            val metaBlkAddr = readU32LE(buf, pos + 0x28)
            val rootNid = readU16LE(buf, pos + 0x0E)
            if (fsStart >= 0L && blkszBits in 9..16 && blocksCount >= 2L &&
                metaBlkAddr < blocksCount && rootNid > 0
            ) {
                val blkSz = 1L shl blkszBits
                val totalSz = minOf(blocksCount * blkSz, fileLen - fsStart)
                val vol = readCString(buf, pos + 0x40, 16)
                    .replace(Regex("[^a-zA-Z0-9._-]"), "_")
                    .trim('_')
                    .ifBlank { "erofs_0x${fsStart.toString(16)}" }
                return CarvedContainerRegion(CarvedKind.EROFS, fsStart, totalSz, vol)
            }
        }

        if (insideCoveredFs) return null

        // 3. Android Sparse 3A FF 26 ED
        if (b == 0x3A && pos + 28 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0xFF &&
            (buf[pos + 2].toInt() and 0xFF) == 0x26 &&
            (buf[pos + 3].toInt() and 0xFF) == 0xED
        ) {
            val major = readU16LE(buf, pos + 4)
            val fileHdrSz = readU16LE(buf, pos + 8)
            val chunkHdrSz = readU16LE(buf, pos + 10)
            val blkSz = readU32LE(buf, pos + 12)
            val totalBlks = readU32LE(buf, pos + 16)
            val totalChunks = readU32LE(buf, pos + 20)
            if (major == 1 && fileHdrSz in 28..64 && chunkHdrSz in 12..32 &&
                blkSz in setOf(512L, 1024L, 2048L, 4096L, 8192L, 16384L) &&
                totalBlks in 1L..2_000_000L && totalChunks in 1L..500_000L
            ) {
                val estSz = minOf(fileLen - absPos, 1024L * 1024L * 1024L)
                return CarvedContainerRegion(CarvedKind.SPARSE, absPos, estSz, "sparse_0x${absPos.toString(16)}")
            }
        }

        // 4. Super LP_METADATA ("gDla" at +0x1000 or "0PLA" at +0x3000/0)
        if (b == 'g'.code && pos + 8 <= validLen &&
            buf[pos + 1] == 'D'.code.toByte() && buf[pos + 2] == 'l'.code.toByte() && buf[pos + 3] == 'a'.code.toByte() &&
            absPos >= 0x1000L
        ) {
            val superStart = absPos - 0x1000L
            return CarvedContainerRegion(CarvedKind.SUPER, superStart, fileLen - superStart, "super_0x${superStart.toString(16)}")
        }

        // 5. Android Boot / VNDRBOOT
        if (b == 'A'.code && pos + 48 <= validLen &&
            buf[pos + 1] == 'N'.code.toByte() && buf[pos + 2] == 'D'.code.toByte() && buf[pos + 3] == 'R'.code.toByte() &&
            buf[pos + 4] == 'O'.code.toByte() && buf[pos + 5] == 'I'.code.toByte() && buf[pos + 6] == 'D'.code.toByte() && buf[pos + 7] == '!'.code.toByte()
        ) {
            val kernelSz = readU32LE(buf, pos + 8)
            val ramdiskSz = readU32LE(buf, pos + 16)
            val pageSz = readU32LE(buf, pos + 36)
            if ((pageSz in setOf(2048L, 4096L, 8192L, 16384L) || (pageSz == 0L && readU32LE(buf, pos + 40) in 3L..4L)) &&
                kernelSz in 1024L..128L * 1024L * 1024L && absPos + kernelSz <= fileLen
            ) {
                return CarvedContainerRegion(CarvedKind.ANDROID_BOOT, absPos, kernelSz + ramdiskSz + 8192L, "boot_0x${absPos.toString(16)}")
            }
        }
        if (b == 'V'.code && pos + 32 <= validLen &&
            buf[pos + 1] == 'N'.code.toByte() && buf[pos + 2] == 'D'.code.toByte() && buf[pos + 3] == 'R'.code.toByte() &&
            buf[pos + 4] == 'B'.code.toByte() && buf[pos + 5] == 'O'.code.toByte() && buf[pos + 6] == 'O'.code.toByte() && buf[pos + 7] == 'T'.code.toByte()
        ) {
            return CarvedContainerRegion(CarvedKind.VNDRBOOT, absPos, minOf(64L * 1024L * 1024L, fileLen - absPos), "vendor_boot_0x${absPos.toString(16)}")
        }

        // 6. DESA / CrAU
        if (b == 'D'.code && pos + 28 <= validLen &&
            buf[pos + 1] == 'E'.code.toByte() && buf[pos + 2] == 'S'.code.toByte() && buf[pos + 3] == 'A'.code.toByte()
        ) {
            val cnt = readU32LE(buf, pos + 4)
            if (cnt in 1L..256L) {
                return CarvedContainerRegion(CarvedKind.DESA, absPos, fileLen - absPos, "desa_0x${absPos.toString(16)}")
            }
        }
        if (b == 'C'.code && pos + 24 <= validLen &&
            buf[pos + 1] == 'r'.code.toByte() && buf[pos + 2] == 'A'.code.toByte() && buf[pos + 3] == 'U'.code.toByte()
        ) {
            val ver = readU64BE(buf, pos + 4)
            val mSz = readU64BE(buf, pos + 12)
            if (ver in 1L..4L && mSz in 16L..64L * 1024L * 1024L) {
                return CarvedContainerRegion(CarvedKind.CRAU, absPos, fileLen - absPos, "payload_0x${absPos.toString(16)}")
            }
        }

        // 7. DTB / DTBO
        if (b == 0xD0 && pos + 40 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0x0D &&
            (buf[pos + 2].toInt() and 0xFF) == 0xFE &&
            (buf[pos + 3].toInt() and 0xFF) == 0xED
        ) {
            val totalSz = readU32BE(buf, pos + 4)
            val offStruct = readU32BE(buf, pos + 8)
            val offStrings = readU32BE(buf, pos + 12)
            if (totalSz in 64L..32L * 1024L * 1024L && offStruct in 40L..totalSz && offStrings in offStruct..totalSz && absPos + totalSz <= fileLen) {
                return CarvedContainerRegion(CarvedKind.DTB, absPos, totalSz, "dtb_0x${absPos.toString(16)}")
            }
        }
        if (b == 0xD7 && pos + 32 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0xB7 &&
            (buf[pos + 2].toInt() and 0xFF) == 0xAB &&
            (buf[pos + 3].toInt() and 0xFF) == 0x1E
        ) {
            val totalSz = readU32BE(buf, pos + 4)
            val hdrSz = readU32BE(buf, pos + 8)
            if (hdrSz >= 32L && totalSz in 64L..64L * 1024L * 1024L && absPos + totalSz <= fileLen) {
                return CarvedContainerRegion(CarvedKind.DTBO, absPos, totalSz, "dtbo_0x${absPos.toString(16)}")
            }
        }

        // 8. SquashFS (hsqs / sqsh)
        if ((b == 'h'.code || b == 's'.code) && pos + 96 <= validLen) {
            val isLe = buf[pos] == 'h'.code.toByte() && buf[pos + 1] == 's'.code.toByte() &&
                buf[pos + 2] == 'q'.code.toByte() && buf[pos + 3] == 's'.code.toByte()
            val isBe = buf[pos] == 's'.code.toByte() && buf[pos + 1] == 'q'.code.toByte() &&
                buf[pos + 2] == 's'.code.toByte() && buf[pos + 3] == 'h'.code.toByte()
            if (isLe || isBe) {
                val blkSz = if (isLe) readU32LE(buf, pos + 12) else readU32BE(buf, pos + 12)
                val major = if (isLe) readU16LE(buf, pos + 28) else readU16BE(buf, pos + 28)
                val bytesUsed = if (major >= 4) {
                    if (isLe) readU64LE(buf, pos + 40) else readU64BE(buf, pos + 40)
                } else 0L
                if (major in 1..5 && blkSz in 4096L..1048576L && (blkSz and (blkSz - 1L)) == 0L && bytesUsed in 96L..(fileLen - absPos)) {
                    return CarvedContainerRegion(CarvedKind.SQUASHFS, absPos, bytesUsed, "squashfs_0x${absPos.toString(16)}")
                }
            }
        }

        // 9. GZIP (1F 8B 08) — проверяем deflate-заголовок перед регистрацией
        if (b == 0x1F && pos + 32 <= validLen && isValidGzipHeader(buf, pos, validLen) &&
            absPos !in existingGzipOffsets
        ) {
            if (probeValidGzipDeflateStream(buf, pos, validLen)) {
                return CarvedContainerRegion(CarvedKind.GZIP, absPos, fileLen - absPos, "gzip_0x${absPos.toString(16)}")
            }
        }

        // 10. PKZIP / Embedded APK (PK\x03\x04) — с восстановлением точного диапазона [start..EOCD]
        if (b == 'P'.code && pos + 34 <= validLen &&
            buf[pos + 1] == 'K'.code.toByte() &&
            (buf[pos + 2].toInt() and 0xFF) == 0x03 &&
            (buf[pos + 3].toInt() and 0xFF) == 0x04
        ) {
            val ver = readU16LE(buf, pos + 4)
            val method = readU16LE(buf, pos + 8)
            val nameLen = readU16LE(buf, pos + 26)
            if (ver in 10..63 && method in setOf(0, 8, 9, 12, 14) && nameLen in 1..256 &&
                pos + 30 + nameLen <= validLen
            ) {
                val entryName = readPrintableTagOrNull(buf, pos + 30, nameLen)
                if (entryName != null && (entryName.contains('.') || entryName.contains('/'))) {
                    val exactBounds = findZipArchiveBounds(raf, absPos, fileLen)
                    if (exactBounds != null) {
                        val (trueStart, zipEnd) = exactBounds
                        val exactLen = (zipEnd - trueStart).coerceAtLeast(22L)
                        return CarvedContainerRegion(
                            kind = CarvedKind.ZIP_APK,
                            offsetBytes = trueStart,
                            estimatedSizeBytes = exactLen,
                            label = "zip_0x${trueStart.toString(16)}",
                            hasExactBounds = true
                        )
                    }
                    return CarvedContainerRegion(
                        kind = CarvedKind.ZIP_APK,
                        offsetBytes = absPos,
                        estimatedSizeBytes = minOf(fileLen - absPos, 128L * 1024L * 1024L),
                        label = "zip_0x${absPos.toString(16)}",
                        hasExactBounds = false
                    )
                }
            }
        }

        // 11. TAR ("ustar" на +257)
        if (b == 'u'.code && pos >= 257 && hasTarUstarMagic(buf, pos - 257) && (absPos - 257L) >= 0L) {
            val tarStart = absPos - 257L
            val tarName = parseTarString(buf, pos - 257, 100)
            if (tarName.isNotBlank() && tarName.all { it.code in 0x20..0x7E }) {
                return CarvedContainerRegion(CarvedKind.TAR, tarStart, fileLen - tarStart, "tar_0x${tarStart.toString(16)}")
            }
        }

        // 12. CPIO newc ("070701" / "070702")
        if (b == 0x30 && pos + 110 <= validLen &&
            buf[pos + 1] == '7'.code.toByte() && buf[pos + 2] == '0'.code.toByte() &&
            buf[pos + 3] == '7'.code.toByte() && buf[pos + 4] == '0'.code.toByte() &&
            (buf[pos + 5] == '1'.code.toByte() || buf[pos + 5] == '2'.code.toByte())
        ) {
            val nameSz = String(buf, pos + 94, 8, StandardCharsets.US_ASCII).toLongOrNull(16) ?: 0L
            if (nameSz in 2L..512L) {
                return CarvedContainerRegion(CarvedKind.CPIO, absPos, fileLen - absPos, "cpio_0x${absPos.toString(16)}")
            }
        }

        // 13. ELF binary (\x7FELF) — выровненный по 4 байтам
        if (b == 0x7F && (absPos % 4L == 0L) && pos + 20 <= validLen &&
            buf[pos + 1] == 'E'.code.toByte() && buf[pos + 2] == 'L'.code.toByte() && buf[pos + 3] == 'F'.code.toByte() &&
            (buf[pos + 4].toInt() and 0xFF) in 1..2 &&
            (buf[pos + 5].toInt() and 0xFF) in 1..2 &&
            (buf[pos + 6].toInt() and 0xFF) == 1
        ) {
            return CarvedContainerRegion(CarvedKind.ELF, absPos, minOf(fileLen - absPos, 64L * 1024L * 1024L), "elf_0x${absPos.toString(16)}")
        }

        // 14. QNX IFS Startup (EB 7E FF 00)
        if ((absPos % 4L == 0L) && pos + 0x30 <= validLen &&
            ((b == 0xEB && (buf[pos + 1].toInt() and 0xFF) == 0x7E && (buf[pos + 2].toInt() and 0xFF) == 0xFF && (buf[pos + 3].toInt() and 0xFF) == 0x00) ||
                (b == 0x00 && (buf[pos + 1].toInt() and 0xFF) == 0xFF && (buf[pos + 2].toInt() and 0xFF) == 0x7E && (buf[pos + 3].toInt() and 0xFF) == 0xEB))
        ) {
            val isLe = b == 0xEB
            val hdrSz = if (isLe) readU16LE(buf, pos + 4) else readU16BE(buf, pos + 4)
            val storedSz = if (isLe) readU32LE(buf, pos + 0x24) else readU32BE(buf, pos + 0x24)
            if (hdrSz in 64..4096 && storedSz in 4096L..(fileLen - absPos)) {
                return CarvedContainerRegion(CarvedKind.QNX_IFS, absPos, storedSz, "qnx_0x${absPos.toString(16)}")
            }
        }

        return null
    }

    fun scanBinaryAutomotiveSignals(
        file: File,
        baseOffset: Long = 0L,
        maxScanBytes: Long = 64L * 1024L * 1024L,
        keywords: List<String>,
        maxMatchedStrings: Int = 180
    ): BinaryAutoSignalSummary {
        if (!file.exists() || !file.isFile || baseOffset < 0L || file.length() <= baseOffset) {
            return BinaryAutoSignalSummary(emptyList(), emptyList(), emptyList(), emptyList())
        }
        val devNodes = LinkedHashSet<String>()
        val matchedStrings = LinkedHashSet<String>()
        val props = LinkedHashMap<String, String>()
        val initCmds = LinkedHashSet<String>()
        val devRegex = Regex("(/dev/[a-zA-Z0-9_./-]+)")
        val propRegex = Regex("\\b((?:ro|persist|sys|vendor|hw|car|vag|vw|ebo|desay)\\.[a-zA-Z0-9_.-]{2,48})=([^\\s;\"'<>]{1,64})")

        val toScan = minOf(maxScanBytes, file.length() - baseOffset)
        val ioBuf = ByteArray(256 * 1024)
        val runBuf = StringBuilder(200)
        var runTooLong = false

        fun flushRun() {
            if (!runTooLong && runBuf.length >= 5) {
                val str = runBuf.toString().trim()
                val low = str.lowercase(Locale.US)
                devRegex.findAll(str).forEach { m ->
                    if (devNodes.size < 64) devNodes.add(m.groupValues[1])
                }
                propRegex.findAll(str).forEach { m ->
                    if (props.size < 80) props.putIfAbsent(m.groupValues[1], m.groupValues[2])
                }
                if (str.startsWith("service ") && str.contains('/')) {
                    if (initCmds.size < 40) initCmds.add(str.take(140))
                }
                if (matchedStrings.size < maxMatchedStrings &&
                    (keywords.any { kw -> kw.length >= 4 && low.contains(kw) } ||
                        low.contains("defrost") || low.contains("windshield") ||
                        low.contains("climatronic") || low.contains("svadapter") ||
                        low.contains("generalcarservice") || low.contains("2q0980653"))
                ) {
                    matchedStrings.add(str.take(160))
                }
            }
            runBuf.setLength(0)
            runTooLong = false
        }

        RandomAccessFile(file, "r").use { raf ->
            raf.seek(baseOffset)
            var rem = toScan
            while (rem > 0L) {
                val r = raf.read(ioBuf, 0, minOf(ioBuf.size.toLong(), rem).toInt())
                if (r <= 0) break
                for (i in 0 until r) {
                    val b = ioBuf[i].toInt() and 0xFF
                    if (b in 0x20..0x7E) {
                        if (!runTooLong) {
                            if (runBuf.length < 180) runBuf.append(b.toChar()) else runTooLong = true
                        }
                    } else {
                        flushRun()
                    }
                }
                rem -= r.toLong()
            }
            flushRun()
        }
        return BinaryAutoSignalSummary(
            devNodes = devNodes.toList(),
            matchedKeywords = matchedStrings.toList(),
            props = props.entries.map { it.key to it.value },
            initCommands = initCmds.toList()
        )
    }

    private fun isStrictExt4Superblock(buf: ByteArray, sb: Int, fsStart: Long, fileLen: Long): Boolean {
        if (sb < 0 || sb + 0x100 > buf.size) return false
        val inodesCount = readU32LE(buf, sb + 0x00)
        val blocksCountLo = readU32LE(buf, sb + 0x04)
        val logBlockSize = readU32LE(buf, sb + 0x18)
        val blocksPerGroup = readU32LE(buf, sb + 0x20)
        val inodesPerGroup = readU32LE(buf, sb + 0x28)
        val revLevel = readU32LE(buf, sb + 0x4C)
        val inodeSize = readU16LE(buf, sb + 0x58)
        if (inodesCount < 4L || blocksCountLo < 8L) return false
        if (logBlockSize > 6L) return false
        if (blocksPerGroup == 0L || inodesPerGroup == 0L || inodesPerGroup > inodesCount) return false
        if (revLevel > 2L) return false
        if (revLevel >= 1L && (inodeSize < 128 || inodeSize > 4096 || (inodeSize and (inodeSize - 1)) != 0)) {
            return false
        }
        val blkSz = 1024L shl logBlockSize.toInt()
        val fsMinBytes = fsStart + maxOf(blkSz * 4L, 4096L)
        return fsMinBytes <= fileLen + 4096L
    }

    private fun isValidGzipHeader(buf: ByteArray, pos: Int, len: Int): Boolean {
        if (pos + 10 > len) return false
        val b0 = buf[pos].toInt() and 0xFF
        val b1 = buf[pos + 1].toInt() and 0xFF
        val cm = buf[pos + 2].toInt() and 0xFF
        val flg = buf[pos + 3].toInt() and 0xFF
        val xfl = buf[pos + 8].toInt() and 0xFF
        val os = buf[pos + 9].toInt() and 0xFF
        return b0 == 0x1F && b1 == 0x8B && cm == 0x08 &&
            (flg and 0xE0) == 0 && xfl in setOf(0, 2, 4) && (os <= 13 || os == 255)
    }

    private fun probeValidGzipDeflateStream(buf: ByteArray, pos: Int, validLen: Int): Boolean {
        val sampleLen = minOf(validLen - pos, 8192)
        if (sampleLen < 16) return false
        return runCatching {
            val outProbe = ByteArray(64)
            GZIPInputStream(buf.inputStream(pos, sampleLen), 512).use { gz ->
                val n = try {
                    gz.read(outProbe, 0, outProbe.size)
                } catch (_: EOFException) {
                    0
                }
                n > 0
            }
        }.getOrDefault(false)
    }

    private fun readExactRaf(raf: RandomAccessFile, buf: ByteArray, dstOff: Int, target: Int): Int {
        var tot = 0
        while (tot < target) {
            val r = raf.read(buf, dstOff + tot, target - tot)
            if (r <= 0) break
            tot += r
        }
        return tot
    }

    private fun hasTarUstarMagic(buf: ByteArray, base: Int): Boolean {
        return base + 263 <= buf.size &&
            buf[base + 257] == 'u'.code.toByte() &&
            buf[base + 258] == 's'.code.toByte() &&
            buf[base + 259] == 't'.code.toByte() &&
            buf[base + 260] == 'a'.code.toByte() &&
            buf[base + 261] == 'r'.code.toByte()
    }

    private fun parseTarString(buf: ByteArray, offset: Int, maxLen: Int): String {
        val end = minOf(buf.size, offset + maxLen)
        var len = 0
        while (offset + len < end && buf[offset + len].toInt() != 0) len++
        return String(buf, offset, len, StandardCharsets.UTF_8).trim()
    }

    private fun parseTarOctal(buf: ByteArray, offset: Int, maxLen: Int): Long {
        val raw = parseTarString(buf, offset, maxLen).trim()
        if (raw.isEmpty()) return 0L
        return raw.toLongOrNull(8) ?: 0L
    }

    private fun readPrintableTagOrNull(buf: ByteArray, offset: Int, len: Int): String? {
        if (offset < 0 || offset + len > buf.size) return null
        val sb = StringBuilder(len)
        for (i in 0 until len) {
            val c = buf[offset + i].toInt() and 0xFF
            if (c !in 0x20..0x7E) return null
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    private fun readExact(input: InputStream, buf: ByteArray, target: Int): Int {
        var tot = 0
        while (tot < target) {
            val r = input.read(buf, tot, target - tot)
            if (r <= 0) break
            tot += r
        }
        return tot
    }

    private fun skipStreamBytes(input: InputStream, count: Long) {
        var rem = count
        val discard = ByteArray(64 * 1024)
        while (rem > 0L) {
            val r = input.read(discard, 0, minOf(rem, discard.size.toLong()).toInt())
            if (r <= 0) break
            rem -= r.toLong()
        }
    }

    private class BoundedRafInputStream(
        private val raf: RandomAccessFile,
        private var remaining: Long
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = raf.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = raf.read(b, off, toRead)
            if (n > 0) remaining -= n.toLong()
            return n
        }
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

    private fun readU16BE(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun readU32LE(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFFL)) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 3].toLong() and 0xFFL) shl 24)

    private fun readU32BE(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFFL) shl 24) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 8) or
            (buf[offset + 3].toLong() and 0xFFL)

    private fun readU64LE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = v or ((buf[offset + i].toLong() and 0xFFL) shl (i * 8))
        }
        return v
    }

    private fun readU64BE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (buf[offset + i].toLong() and 0xFFL)
        }
        return v
    }
}
