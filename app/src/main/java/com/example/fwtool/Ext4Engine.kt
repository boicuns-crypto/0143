package com.example.fwtool

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.Locale

data class Ext4Superblock(
    val inodesCount: Long,
    val totalBlocks: Long,
    val blockSize: Long,
    val blocksPerGroup: Long,
    val inodesPerGroup: Long,
    val inodeSize: Int,
    val descSize: Int,
    val is64Bit: Boolean,
    val volumeName: String,
    val imageSizeBytes: Long,
    val featureRoCompat: Long = 0L,
    val baseOffset: Long = 0L
) {
    val bgdtOffset: Long
        get() = baseOffset + (if (blockSize == 1024L) 2048L else blockSize)

    val hasMetadataCsum: Boolean
        get() = (featureRoCompat and 0x0400L) != 0L
}

data class Ext4ToggleResult(
    val oldFullPath: String,
    val newFullPath: String,
    val oldFileName: String,
    val newFileName: String,
    val isDisabled: Boolean,
    val patchedByteOffset: Long,
    val blockSize: Long,
    val blockNumber: Long,
    val metadataCsumWarning: Boolean,
    val verifiedOnDisk: Boolean,
    val message: String
) {
    val patchedBlockStartOffset: Long
        get() = if (blockSize > 0L) (patchedByteOffset / blockSize) * blockSize else patchedByteOffset
}

data class Ext4Inode(
    val inodeNumber: Long,
    val mode: Int,
    val size: Long,
    val flags: Long,
    val iBlock: ByteArray
) {
    val fileTypeBits: Int get() = mode and 0xF000
    val isDir: Boolean get() = fileTypeBits == 0x4000
    val isRegularFile: Boolean get() = fileTypeBits == 0x8000
    val isSymlink: Boolean get() = fileTypeBits == 0xA000
    val usesExtents: Boolean
        get() = (flags and 0x80000L) != 0L &&
            iBlock.size >= 2 &&
            (iBlock[0].toInt() and 0xFF) == 0x0A &&
            (iBlock[1].toInt() and 0xFF) == 0xF3
}

data class Ext4Entry(
    val inodeNumber: Long,
    val name: String,
    val fullPath: String,
    val parentDirPath: String,
    val size: Long,
    val mode: Int,
    val isDir: Boolean,
    val isSymlink: Boolean
) {
    val permissionsString: String
        get() = Ext4Engine.formatPermissions(mode, isDir, isSymlink)

    val isApk: Boolean
        get() = !isDir && !isSymlink && name.endsWith(".apk", ignoreCase = true)

    val isBak: Boolean
        get() = !isDir && !isSymlink && name.endsWith(".bak", ignoreCase = true)

    val isApkOrBak: Boolean
        get() = isApk || isBak

    val isTextCandidate: Boolean
        get() {
            if (isDir || isSymlink) return false
            val lower = name.lowercase(Locale.US)
            val ext = lower.substringAfterLast('.', "")
            return lower == "build.prop" ||
                lower.startsWith("fstab") ||
                lower.startsWith("init.") ||
                ext in setOf("prop", "rc", "sh", "cfg", "conf", "xml", "json", "txt", "ini", "list", "policy")
        }

    val isImageCandidate: Boolean
        get() {
            if (isDir || isSymlink) return false
            val ext = name.lowercase(Locale.US).substringAfterLast('.', "")
            return ext in setOf("png", "jpg", "jpeg", "webp")
        }

    val isBootAnimationZip: Boolean
        get() = !isDir && !isSymlink && name.equals("bootanimation.zip", ignoreCase = true)
}

object Ext4Engine {

    private const val EXT4_MAGIC = 0xEF53
    private const val EXT4_SUPERBLOCK_OFFSET = 0x400L
    private const val EXT4_ROOT_INODE = 2L
    private const val EXT4_EXTENT_MAGIC = 0xF30A
    private const val EXT4_INIT_MAX_LEN = 32768
    private const val SPARSE_MAGIC_LE = 0xED26FF3AL
    private const val MAX_DIR_READ_BYTES = 16L * 1024L * 1024L

    private val QUICK_PATH_CANDIDATES = listOf(
        "/app",
        "/priv-app",
        "/media",
        "/build.prop",
        "/system/app",
        "/system/priv-app",
        "/system/media",
        "/system/build.prop",
        "/system_ext",
        "/system/system_ext",
        "/vendor/app",
        "/vendor/priv-app",
        "/product/app",
        "/oem",
        "/odm",
        "/preload"
    )

    val DEBLOAT_SCAN_ROOTS = listOf(
        "/app",
        "/priv-app",
        "/preinstall",
        "/preload",
        "/my_preload",
        "/cust",
        "/data/app",
        "/system/app",
        "/system/priv-app",
        "/system_ext",
        "/system/system_ext",
        "/vendor/app",
        "/vendor/priv-app",
        "/product/app",
        "/product/priv-app",
        "/oem",
        "/odm"
    )

    fun isExt4Image(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || baseOffset < 0L || file.length() < baseOffset + 2048L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val magicBuf = ByteArray(2)
                raf.seek(baseOffset + EXT4_SUPERBLOCK_OFFSET + 0x38L)
                raf.readFully(magicBuf)
                readU16LE(magicBuf, 0) == EXT4_MAGIC
            }
        }.getOrDefault(false)
    }

    fun isSparseImage(file: File): Boolean {
        if (!file.exists() || file.length() < 28L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val hdr = ByteArray(4)
                raf.seek(0L)
                raf.readFully(hdr)
                readU32LE(hdr, 0) == SPARSE_MAGIC_LE
            }
        }.getOrDefault(false)
    }

    fun parseSuperblock(file: File, baseOffset: Long = 0L): Ext4Superblock {
        require(file.exists() && baseOffset >= 0L && file.length() >= baseOffset + 2048L) {
            "Файл .img слишком мал для EXT4"
        }
        return RandomAccessFile(file, "r").use { raf ->
            parseSuperblock(raf, baseOffset)
        }
    }

    fun parseSuperblock(raf: RandomAccessFile, baseOffset: Long = 0L): Ext4Superblock {
        val sb = ByteArray(1024)
        raf.seek(baseOffset + EXT4_SUPERBLOCK_OFFSET)
        raf.readFully(sb)
        val magic = readU16LE(sb, 0x38)
        require(magic == EXT4_MAGIC) {
            "Сигнатура EXT4 (0xEF53) не найдена по смещению 0x438"
        }

        val inodesCount = readU32LE(sb, 0x00)
        val blocksCountLo = readU32LE(sb, 0x04)
        val logBlockSize = readU32LE(sb, 0x18).toInt().coerceIn(0, 6)
        val blockSize = 1024L shl logBlockSize
        val blocksPerGroup = readU32LE(sb, 0x20).coerceAtLeast(1L)
        val inodesPerGroup = readU32LE(sb, 0x28).coerceAtLeast(1L)
        val revLevel = readU32LE(sb, 0x4C)
        val inodeSize = if (revLevel >= 1L) readU16LE(sb, 0x58).coerceAtLeast(128) else 128
        val featureIncompat = readU32LE(sb, 0x60)
        val featureRoCompat = readU32LE(sb, 0x64)
        val is64Bit = (featureIncompat and 0x80L) != 0L
        val rawDescSize = readU16LE(sb, 0xFE)
        val descSize = if (is64Bit) rawDescSize.coerceAtLeast(64) else 32
        val blocksCountHi = if (is64Bit) readU32LE(sb, 0x150) else 0L
        val totalBlocks = blocksCountLo or (blocksCountHi shl 32)
        val volumeName = readNullTerminatedAscii(sb, 0x78, 16)

        return Ext4Superblock(
            inodesCount = inodesCount,
            totalBlocks = totalBlocks,
            blockSize = blockSize,
            blocksPerGroup = blocksPerGroup,
            inodesPerGroup = inodesPerGroup,
            inodeSize = inodeSize,
            descSize = descSize,
            is64Bit = is64Bit,
            volumeName = volumeName,
            imageSizeBytes = raf.length(),
            featureRoCompat = featureRoCompat,
            baseOffset = baseOffset
        )
    }

    fun listDirectory(
        imgFile: File,
        superblock: Ext4Superblock,
        dirPath: String
    ): List<Ext4Entry> {
        val normPath = normalizePath(dirPath)
        return RandomAccessFile(imgFile, "r").use { raf ->
            val targetInodeNum = resolvePathInode(raf, superblock, normPath)
                ?: error("Каталог не найден: $normPath")
            val dirInode = readInode(raf, superblock, targetInodeNum)
            require(dirInode.isDir) { "Путь не является каталогом: $normPath" }
            readDirectoryEntries(raf, superblock, dirInode, normPath)
        }
    }

    fun findExistingQuickPaths(
        imgFile: File,
        superblock: Ext4Superblock
    ): List<String> {
        return RandomAccessFile(imgFile, "r").use { raf ->
            QUICK_PATH_CANDIDATES.filter { candidate ->
                resolvePathInode(raf, superblock, candidate) != null
            }
        }
    }

    fun resolveEntry(
        imgFile: File,
        superblock: Ext4Superblock,
        fullPath: String
    ): Ext4Entry? {
        val norm = normalizePath(fullPath)
        return RandomAccessFile(imgFile, "r").use { raf ->
            val inodeNum = resolvePathInode(raf, superblock, norm) ?: return@use null
            val inode = readInode(raf, superblock, inodeNum)
            val parent = if (norm == "/") "/" else norm.substringBeforeLast('/').ifBlank { "/" }
            val name = if (norm == "/") "/" else norm.substringAfterLast('/')
            Ext4Entry(
                inodeNumber = inodeNum,
                name = name,
                fullPath = norm,
                parentDirPath = parent,
                size = inode.size,
                mode = inode.mode,
                isDir = inode.isDir,
                isSymlink = inode.isSymlink
            )
        }
    }

    fun findAllApks(
        imgFile: File,
        superblock: Ext4Superblock,
        roots: List<String> = listOf(
            "/app", "/priv-app", "/preinstall", "/preload", "/my_preload", "/cust", "/data/app",
            "/system/app", "/system/priv-app", "/system_ext", "/system/system_ext",
            "/vendor/app", "/vendor/priv-app", "/product/app", "/product/priv-app",
            "/oem", "/odm", "/system", "/vendor", "/product"
        ),
        includeBak: Boolean = false,
        onProgress: ((String, Int) -> Unit)? = null
    ): List<Ext4Entry> {
        return RandomAccessFile(imgFile, "r").use { raf ->
            val resolvedRoots = roots.mapNotNull { root ->
                val norm = normalizePath(root)
                resolvePathInode(raf, superblock, norm)?.let { inode -> norm to inode }
            }
            val startQueue = if (resolvedRoots.isNotEmpty()) {
                resolvedRoots
            } else {
                listOf("/" to EXT4_ROOT_INODE)
            }
            val found = collectApksBfs(raf, superblock, startQueue, includeBak, onProgress)
            if (found.isEmpty() && resolvedRoots.isNotEmpty() && resolvedRoots.none { it.first == "/" }) {
                collectApksBfs(raf, superblock, listOf("/" to EXT4_ROOT_INODE), includeBak, onProgress)
            } else {
                found
            }
        }
    }

    fun findDebloatCandidateApks(
        imgFile: File,
        superblock: Ext4Superblock,
        includeBak: Boolean = false,
        onDirScanned: ((String, Int) -> Unit)? = null
    ): List<Ext4Entry> {
        return RandomAccessFile(imgFile, "r").use { raf ->
            val resolvedRoots = DEBLOAT_SCAN_ROOTS.mapNotNull { root ->
                val norm = normalizePath(root)
                resolvePathInode(raf, superblock, norm)?.let { inode -> norm to inode }
            }
            val effectiveRoots = if (resolvedRoots.isNotEmpty()) {
                resolvedRoots
            } else {
                listOf("/" to EXT4_ROOT_INODE)
            }
            val found = collectApksBfs(raf, superblock, effectiveRoots, includeBak, onDirScanned)
            if (found.isEmpty() && resolvedRoots.isNotEmpty() && resolvedRoots.none { it.first == "/" }) {
                collectApksBfs(raf, superblock, listOf("/" to EXT4_ROOT_INODE), includeBak, onDirScanned)
            } else {
                found
            }
        }
    }

    private fun collectApksBfs(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        startRoots: List<Pair<String, Long>>,
        includeBak: Boolean,
        onProgress: ((String, Int) -> Unit)?
    ): List<Ext4Entry> {
        val queue = ArrayDeque<Pair<String, Long>>()
        val visitedInodes = HashSet<Long>()
        val seenPaths = HashSet<String>()
        val foundApks = mutableListOf<Ext4Entry>()

        for ((path, inodeNum) in startRoots) {
            if (visitedInodes.add(inodeNum)) {
                queue.add(path to inodeNum)
            }
        }

        while (queue.isNotEmpty()) {
            val (dirPath, dirInodeNum) = queue.removeFirst()
            onProgress?.invoke(dirPath, foundApks.size)

            val dirInode = runCatching { readInode(raf, sb, dirInodeNum) }.getOrNull() ?: continue
            if (!dirInode.isDir) continue

            val children = runCatching { readDirectoryEntries(raf, sb, dirInode, dirPath) }.getOrNull()
                ?: continue

            for (child in children) {
                if (child.isSymlink) {
                    val resolved = resolveSymlinkTargetEntry(raf, sb, child, dirPath) ?: continue
                    if (resolved.isDir) {
                        if (child.name == "lost+found" || child.name == "proc" || child.name == "sys" || child.name == "dev") {
                            continue
                        }
                        if (visitedInodes.add(resolved.inodeNumber)) {
                            queue.add(resolved.fullPath to resolved.inodeNumber)
                        }
                    } else if (resolved.isApk || (includeBak && resolved.isBak)) {
                        if (seenPaths.add(resolved.fullPath)) {
                            foundApks.add(resolved)
                        }
                    }
                    continue
                }
                if (child.isDir) {
                    if (child.name == "lost+found" || child.name == "proc" || child.name == "sys" || child.name == "dev") {
                        continue
                    }
                    if (visitedInodes.add(child.inodeNumber)) {
                        queue.add(child.fullPath to child.inodeNumber)
                    }
                } else if (child.isApk || (includeBak && child.isBak)) {
                    if (seenPaths.add(child.fullPath)) {
                        foundApks.add(child)
                    }
                }
            }
        }
        return foundApks.sortedBy { it.fullPath.lowercase(Locale.US) }
    }

    fun walkAllFiles(
        imgFile: File,
        superblock: Ext4Superblock,
        roots: List<String> = listOf("/"),
        onDirScanned: ((String, Int) -> Unit)? = null
    ): List<Ext4Entry> {
        return RandomAccessFile(imgFile, "r").use { raf ->
            val resolvedRoots = roots.mapNotNull { root ->
                val norm = normalizePath(root)
                resolvePathInode(raf, superblock, norm)?.let { inode -> norm to inode }
            }
            val startRoots = if (resolvedRoots.isNotEmpty()) {
                resolvedRoots
            } else {
                listOf("/" to EXT4_ROOT_INODE)
            }
            val queue = ArrayDeque<Pair<String, Long>>()
            val visitedInodes = HashSet<Long>()
            val seenPaths = HashSet<String>()
            val files = mutableListOf<Ext4Entry>()

            for ((path, inodeNum) in startRoots) {
                if (visitedInodes.add(inodeNum)) {
                    queue.add(path to inodeNum)
                }
            }

            while (queue.isNotEmpty()) {
                val (dirPath, dirInodeNum) = queue.removeFirst()
                onDirScanned?.invoke(dirPath, files.size)

                val dirInode = runCatching { readInode(raf, superblock, dirInodeNum) }.getOrNull() ?: continue
                if (!dirInode.isDir) continue

                val children = runCatching { readDirectoryEntries(raf, sb = superblock, dirInode = dirInode, dirPath = dirPath) }.getOrNull()
                    ?: continue

                for (child in children) {
                    if (child.isSymlink) {
                        val resolved = resolveSymlinkTargetEntry(raf, superblock, child, dirPath) ?: continue
                        if (resolved.isDir) {
                            if (child.name == "lost+found" || child.name == "proc" || child.name == "sys" || child.name == "dev") {
                                continue
                            }
                            if (visitedInodes.add(resolved.inodeNumber)) {
                                queue.add(resolved.fullPath to resolved.inodeNumber)
                            }
                        } else if (seenPaths.add(resolved.fullPath)) {
                            files.add(resolved)
                        }
                        continue
                    }
                    if (child.isDir) {
                        if (child.name == "lost+found" || child.name == "proc" || child.name == "sys" || child.name == "dev") {
                            continue
                        }
                        if (visitedInodes.add(child.inodeNumber)) {
                            queue.add(child.fullPath to child.inodeNumber)
                        }
                    } else if (seenPaths.add(child.fullPath)) {
                        files.add(child)
                    }
                }
            }
            files.sortedBy { it.fullPath.lowercase(Locale.US) }
        }
    }

    fun streamScanEntryData(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        maxBytes: Long = 16L * 1024L * 1024L,
        onChunk: (ByteArray, Int, Int) -> Unit
    ): Long {
        if (entry.isDir) return 0L
        return RandomAccessFile(imgFile, "r").use { raf ->
            val inode = readInode(raf, superblock, entry.inodeNumber)
            val sink = object : OutputStream() {
                override fun write(b: Int) {
                    onChunk(byteArrayOf(b.toByte()), 0, 1)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    if (len > 0) onChunk(b, off, len)
                }
            }
            streamInodeData(raf, superblock, inode, sink, maxBytes = maxBytes)
        }
    }

    fun extractEntryToTempFile(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        destFile: File
    ): Long {
        require(!entry.isDir) { "Нельзя извлечь каталог как файл" }
        destFile.parentFile?.mkdirs()
        if (destFile.exists()) destFile.delete()
        return RandomAccessFile(imgFile, "r").use { raf ->
            val inode = readInode(raf, superblock, entry.inodeNumber)
            destFile.outputStream().use { out ->
                streamInodeData(raf, superblock, inode, out, maxBytes = inode.size)
            }
        }
    }

    fun exportEntryToUri(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        outputUri: Uri
    ): Long {
        require(!entry.isDir) { "Нельзя экспортировать каталог" }
        return RandomAccessFile(imgFile, "r").use { raf ->
            val inode = readInode(raf, superblock, entry.inodeNumber)
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                streamInodeData(raf, superblock, inode, out, maxBytes = inode.size)
            } ?: error("Не удалось открыть файл для экспорта ${entry.name}")
        }
    }

    fun exportImgFileToUri(
        context: Context,
        imgFile: File,
        outputUri: Uri,
        onProgress: (Float) -> Unit = {}
    ): Long {
        require(imgFile.exists()) { "Файл образа .img не найден" }
        val totalSize = imgFile.length().coerceAtLeast(1L)
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        var written = 0L
        imgFile.inputStream().use { input ->
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    out.write(buffer, 0, read)
                    written += read.toLong()
                    onProgress((written.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f))
                }
            } ?: error("Не удалось открыть файл для сохранения .img")
        }
        return written
    }

    /**
     * Точечно переименовывает файл в ext4_dir_entry_2 на диске: последние 3 байта имени
     * `.apk` <-> `.bak` без изменения длины имени и без пересборки всей ФС.
     */
    fun toggleApkInExt4(
        imgFile: File,
        fullPath: String,
        disable: Boolean
    ): Ext4ToggleResult {
        require(imgFile.exists() && imgFile.canWrite()) {
            "Образ ${imgFile.name} недоступен для записи"
        }
        val normPath = normalizePath(fullPath)
        require(normPath != "/" && normPath.contains('/')) {
            "Некорректный путь в EXT4: $fullPath"
        }
        val parentPath = normPath.substringBeforeLast('/').ifEmpty { "/" }
        val requestedName = normPath.substringAfterLast('/')
        require(requestedName.length >= 5) {
            "Имя файла слишком короткое для замены расширения: $requestedName"
        }

        val targetExt = if (disable) "bak" else "apk"
        val expectedOldExts = if (disable) listOf("apk") else listOf("bak")
        val searchCandidates = buildList {
            add(requestedName)
            if (!disable && requestedName.endsWith(".apk", ignoreCase = true)) {
                add(requestedName.dropLast(3) + "bak")
            } else if (disable && requestedName.endsWith(".bak", ignoreCase = true)) {
                add(requestedName.dropLast(3) + "apk")
            }
        }.distinct()

        var patchedOffset = -1L
        var patchedBlockNumber = -1L
        var patchedBlockSize = 0L
        var oldEntryName = ""
        var newEntryName = ""
        var targetInodeNum = 0L
        var csumWarn = false

        RandomAccessFile(imgFile, "rw").use { raf ->
            val sb = parseSuperblock(raf)
            val parentInodeNum = resolvePathInode(raf, sb, parentPath)
                ?: error("Родительская папка не найдена в EXT4: $parentPath")
            val parentInode = readInode(raf, sb, parentInodeNum)
            require(parentInode.isDir) { "Путь не является каталогом: $parentPath" }

            val blockSizeInt = sb.blockSize.toInt().coerceIn(512, 65536)
            val totalDirBlocks = ((minOf(parentInode.size, MAX_DIR_READ_BYTES) + sb.blockSize - 1L) / sb.blockSize)
                .coerceAtLeast(1L)
            val runs = if (parentInode.usesExtents) {
                collectExtentRuns(raf, sb, parentInode.iBlock)
            } else {
                collectClassicRuns(raf, sb, parentInode.iBlock, totalDirBlocks)
            }

            val blockBuf = ByteArray(blockSizeInt)
            var found = false
            outer@ for (run in runs) {
                if (run.isZero || run.physicalBlock == 0L) continue
                for (blkIdx in 0 until run.blockCount) {
                    val physBlock = run.physicalBlock + blkIdx
                    val blockDiskOffset = physBlock * sb.blockSize
                    if (blockDiskOffset < 0L || blockDiskOffset + blockSizeInt > sb.imageSizeBytes) continue

                    raf.seek(blockDiskOffset)
                    raf.readFully(blockBuf)

                    var pos = 0
                    while (pos + 8 <= blockSizeInt) {
                        val inodeNum = readU32LE(blockBuf, pos)
                        val recLen = readU16LE(blockBuf, pos + 4)
                        val nameLen = blockBuf[pos + 6].toInt() and 0xFF
                        val fileType = blockBuf[pos + 7].toInt() and 0xFF
                        if (recLen < 8 || pos + recLen > blockSizeInt) break

                        if (inodeNum != 0L && fileType != 0xDE && nameLen >= 4 && pos + 8 + nameLen <= pos + recLen) {
                            val entryName = String(blockBuf, pos + 8, nameLen, StandardCharsets.UTF_8)
                            val matched = searchCandidates.any { it.equals(entryName, ignoreCase = true) }
                            if (matched) {
                                val suffix = entryName.takeLast(3).lowercase(Locale.US)
                                require(suffix in expectedOldExts) {
                                    if (disable) {
                                        "Файл $entryName уже имеет расширение .$suffix (ожидалось .apk)"
                                    } else {
                                        "Файл $entryName уже имеет расширение .$suffix (ожидалось .bak)"
                                    }
                                }
                                val extDiskOffset = blockDiskOffset + pos.toLong() + 8L + (nameLen - 3).toLong()
                                raf.seek(extDiskOffset)
                                raf.write(targetExt.toByteArray(StandardCharsets.US_ASCII))
                                raf.fd.sync()

                                patchedOffset = extDiskOffset
                                patchedBlockNumber = physBlock
                                patchedBlockSize = sb.blockSize
                                oldEntryName = entryName
                                newEntryName = entryName.dropLast(3) + targetExt
                                targetInodeNum = inodeNum
                                csumWarn = sb.hasMetadataCsum
                                found = true
                                break@outer
                            }
                        }
                        pos += recLen
                    }
                }
            }
            if (!found) {
                error("Запись $requestedName не найдена в каталоге $parentPath")
            }
        }

        // Обязательный Read-Back Check с диска через новый дескриптор RandomAccessFile("r")
        val verifiedOnDisk = RandomAccessFile(imgFile, "r").use { verifyRaf ->
            val verifySb = parseSuperblock(verifyRaf)
            val parentInodeNum = resolvePathInode(verifyRaf, verifySb, parentPath) ?: return@use false
            val parentInode = readInode(verifyRaf, verifySb, parentInodeNum)
            val dirEntries = readDirectoryEntries(verifyRaf, verifySb, parentInode, parentPath)
            val verifiedEntry = dirEntries.firstOrNull { entry ->
                entry.inodeNumber == targetInodeNum && entry.name.equals(newEntryName, ignoreCase = true)
            } ?: dirEntries.firstOrNull { entry ->
                entry.name.equals(newEntryName, ignoreCase = true)
            }
            verifiedEntry != null && verifiedEntry.name.takeLast(3).equals(targetExt, ignoreCase = true)
        }
        if (!verifiedOnDisk) {
            throw IllegalStateException("Ошибка записи в .img: файл не изменился")
        }

        val oldFullPath = if (parentPath == "/") "/$oldEntryName" else "$parentPath/$oldEntryName"
        val newFullPath = if (parentPath == "/") "/$newEntryName" else "$parentPath/$newEntryName"
        val offsetHex = "0x" + patchedOffset.toString(16).uppercase(Locale.US)
        val baseMsg = "[OK] Проверено на диске: $oldEntryName → $newEntryName (смещение $offsetHex, блок $patchedBlockNumber)"
        val finalMsg = if (csumWarn) {
            "$baseMsg\nВнимание: в суперблоке EXT4 активен флаг METADATA_CSUM (0x0400) — при проблемах монтирования потребуется пересчёт контрольных сумм."
        } else {
            baseMsg
        }
        return Ext4ToggleResult(
            oldFullPath = oldFullPath,
            newFullPath = newFullPath,
            oldFileName = oldEntryName,
            newFileName = newEntryName,
            isDisabled = disable,
            patchedByteOffset = patchedOffset,
            blockSize = patchedBlockSize,
            blockNumber = patchedBlockNumber,
            metadataCsumWarning = csumWarn,
            verifiedOnDisk = true,
            message = finalMsg
        )
    }

    fun readTextLimited(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        maxBytes: Int = 512 * 1024
    ): Pair<String, Boolean> {
        val bytes = readBytesLimited(imgFile, superblock, entry, maxBytes)
        val truncated = entry.size > bytes.size.toLong()
        return String(bytes, StandardCharsets.UTF_8) to truncated
    }

    fun readBytesLimited(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        maxBytes: Int
    ): ByteArray {
        return RandomAccessFile(imgFile, "r").use { raf ->
            val inode = readInode(raf, superblock, entry.inodeNumber)
            val targetLen = minOf(inode.size, maxBytes.toLong()).coerceAtLeast(0L)
            val baos = ByteArrayOutputStream(targetLen.toInt().coerceAtMost(1024 * 1024))
            streamInodeData(raf, superblock, inode, baos, maxBytes = targetLen)
            baos.toByteArray()
        }
    }

    fun decodeImagePreview(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry,
        maxBytes: Int = 8 * 1024 * 1024
    ): Triple<Int, Int, ImageBitmap?> {
        val bytes = readBytesLimited(imgFile, superblock, entry, maxBytes)
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOpts)
        val w = boundsOpts.outWidth.coerceAtLeast(0)
        val h = boundsOpts.outHeight.coerceAtLeast(0)
        if (w <= 0 || h <= 0) return Triple(0, 0, null)

        var sample = 1
        while ((w / sample) > 1024 || (h / sample) > 1024) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
        return Triple(w, h, bmp?.asImageBitmap())
    }

    private fun readSymlinkTarget(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        inode: Ext4Inode
    ): String? {
        if (!inode.isSymlink || inode.size <= 0L || inode.size > 4096L) return null
        val baos = ByteArrayOutputStream(inode.size.toInt().coerceIn(1, 4096))
        val written = runCatching {
            streamInodeData(raf, sb, inode, baos, maxBytes = inode.size)
        }.getOrDefault(0L)
        if (written <= 0L) return null
        return String(baos.toByteArray(), StandardCharsets.UTF_8)
            .trimEnd('\u0000')
            .trim()
            .takeIf { it.isNotBlank() }
    }

    private fun resolveSymlinkTargetEntry(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        symlinkChild: Ext4Entry,
        parentDirPath: String
    ): Ext4Entry? {
        val linkInode = runCatching { readInode(raf, sb, symlinkChild.inodeNumber) }.getOrNull() ?: return null
        val rawTarget = readSymlinkTarget(raf, sb, linkInode) ?: return null
        val targetPath = if (rawTarget.startsWith("/")) {
            normalizePath(rawTarget)
        } else {
            val base = parentDirPath.trimEnd('/').ifEmpty { "" }
            normalizePath("$base/$rawTarget")
        }
        val targetInodeNum = resolvePathInode(raf, sb, targetPath, depth = 1) ?: return null
        val targetInode = runCatching { readInode(raf, sb, targetInodeNum) }.getOrNull() ?: return null
        return Ext4Entry(
            inodeNumber = targetInodeNum,
            name = symlinkChild.name,
            fullPath = symlinkChild.fullPath,
            parentDirPath = symlinkChild.parentDirPath,
            size = targetInode.size,
            mode = targetInode.mode,
            isDir = targetInode.isDir,
            isSymlink = false
        )
    }

    private fun resolvePathInode(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        normPath: String,
        depth: Int = 0
    ): Long? {
        if (depth > 8) return null
        if (normPath == "/") return EXT4_ROOT_INODE
        val segments = normPath.trim('/').split('/').filter { it.isNotEmpty() }
        var curInodeNum = EXT4_ROOT_INODE
        var curPath = ""
        for ((segIdx, segment) in segments.withIndex()) {
            val curInode = runCatching { readInode(raf, sb, curInodeNum) }.getOrNull() ?: return null
            if (!curInode.isDir) return null
            val entries = runCatching {
                readDirectoryEntries(raf, sb, curInode, curPath.ifEmpty { "/" })
            }.getOrNull() ?: return null
            val match = entries.firstOrNull { it.name == segment } ?: return null
            if (match.isSymlink) {
                val symInode = runCatching { readInode(raf, sb, match.inodeNumber) }.getOrNull() ?: return null
                val rawTarget = readSymlinkTarget(raf, sb, symInode) ?: return null
                val resolvedTarget = if (rawTarget.startsWith("/")) {
                    normalizePath(rawTarget)
                } else {
                    val base = curPath.ifEmpty { "" }
                    normalizePath("$base/$rawTarget")
                }
                val rest = segments.drop(segIdx + 1)
                val fullRewritten = if (rest.isEmpty()) resolvedTarget else {
                    normalizePath("${resolvedTarget.trimEnd('/')}/${rest.joinToString("/")}")
                }
                return resolvePathInode(raf, sb, fullRewritten, depth + 1)
            }
            curInodeNum = match.inodeNumber
            curPath = "$curPath/$segment"
        }
        return curInodeNum
    }

    private fun readInode(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        inodeNumber: Long
    ): Ext4Inode {
        require(inodeNumber in 1L..sb.inodesCount) {
            "Некорректный inode: $inodeNumber"
        }
        val group = (inodeNumber - 1L) / sb.inodesPerGroup
        val index = (inodeNumber - 1L) % sb.inodesPerGroup

        val descOffset = sb.bgdtOffset + group * sb.descSize.toLong()
        val descLen = minOf(sb.descSize, 64)
        val descBuf = ByteArray(descLen)
        raf.seek(descOffset)
        raf.readFully(descBuf)

        val inodeTableLo = readU32LE(descBuf, 0x08)
        val inodeTableHi = if (sb.descSize >= 64) readU32LE(descBuf, 0x28) else 0L
        val inodeTableBlock = inodeTableLo or (inodeTableHi shl 32)

        val inodeOffset = sb.baseOffset + inodeTableBlock * sb.blockSize + index * sb.inodeSize.toLong()
        require(inodeOffset >= sb.baseOffset && inodeOffset + 128L <= sb.imageSizeBytes) {
            "Смещение inode $inodeNumber ($inodeOffset) выходит за границы образа"
        }

        val toRead = minOf(sb.inodeSize, 160)
        val buf = ByteArray(toRead)
        raf.seek(inodeOffset)
        raf.readFully(buf)

        val mode = readU16LE(buf, 0x00)
        val sizeLo = readU32LE(buf, 0x04)
        val flags = readU32LE(buf, 0x20)
        val iBlock = buf.copyOfRange(0x28, 0x64)
        val isRegular = (mode and 0xF000) == 0x8000
        val sizeHi = if (isRegular && toRead >= 0x70) readU32LE(buf, 0x6C) else 0L
        val size = sizeLo or (sizeHi shl 32)

        return Ext4Inode(
            inodeNumber = inodeNumber,
            mode = mode,
            size = size,
            flags = flags,
            iBlock = iBlock
        )
    }

    private fun readDirectoryEntries(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        dirInode: Ext4Inode,
        dirPath: String
    ): List<Ext4Entry> {
        val dirSize = minOf(dirInode.size, MAX_DIR_READ_BYTES).coerceAtLeast(0L)
        if (dirSize == 0L) return emptyList()

        val baos = ByteArrayOutputStream(dirSize.toInt().coerceAtMost(256 * 1024))
        streamInodeData(raf, sb, dirInode, baos, maxBytes = dirSize)
        val dirBytes = baos.toByteArray()
        val blockSize = sb.blockSize.toInt()
        val entries = mutableListOf<Ext4Entry>()

        var blockStart = 0
        while (blockStart < dirBytes.size) {
            val blockEnd = minOf(blockStart + blockSize, dirBytes.size)
            var pos = blockStart
            while (pos + 8 <= blockEnd) {
                val inodeNum = readU32LE(dirBytes, pos)
                val recLen = readU16LE(dirBytes, pos + 4)
                val nameLen = dirBytes[pos + 6].toInt() and 0xFF
                val fileType = dirBytes[pos + 7].toInt() and 0xFF

                if (recLen < 8 || pos + recLen > blockEnd) {
                    break
                }

                if (inodeNum != 0L && fileType != 0xDE && nameLen > 0 && pos + 8 + nameLen <= pos + recLen) {
                    val name = String(dirBytes, pos + 8, nameLen, StandardCharsets.UTF_8)
                    if (name != "." && name != "..") {
                        val childInode = runCatching { readInode(raf, sb, inodeNum) }.getOrNull()
                        val isDir = when {
                            childInode != null -> childInode.isDir
                            else -> fileType == 2
                        }
                        val isSymlink = when {
                            childInode != null -> childInode.isSymlink
                            else -> fileType == 7
                        }
                        val childSize = childInode?.size ?: 0L
                        val childMode = childInode?.mode ?: when (fileType) {
                            2 -> 0x41ED
                            7 -> 0xA1FF
                            else -> 0x81A4
                        }
                        val fullPath = if (dirPath == "/") "/$name" else "$dirPath/$name"
                        entries.add(
                            Ext4Entry(
                                inodeNumber = inodeNum,
                                name = name,
                                fullPath = fullPath,
                                parentDirPath = dirPath,
                                size = childSize,
                                mode = childMode,
                                isDir = isDir,
                                isSymlink = isSymlink
                            )
                        )
                    }
                }
                pos += recLen
            }
            blockStart += blockSize
        }

        return entries.sortedWith(compareBy<Ext4Entry> { !it.isDir }.thenBy { it.name.lowercase(Locale.US) })
    }

    private data class PhysicalRun(
        val logicalBlock: Long,
        val physicalBlock: Long,
        val blockCount: Long,
        val isZero: Boolean
    )

    private fun streamInodeData(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        inode: Ext4Inode,
        out: OutputStream,
        maxBytes: Long = inode.size
    ): Long {
        val targetBytes = minOf(inode.size, maxBytes).coerceAtLeast(0L)
        if (targetBytes == 0L) return 0L

        if (inode.isSymlink && !inode.usesExtents && inode.size <= 60L) {
            val len = minOf(targetBytes, inode.iBlock.size.toLong()).toInt()
            out.write(inode.iBlock, 0, len)
            return len.toLong()
        }

        val runs = if (inode.usesExtents) {
            collectExtentRuns(raf, sb, inode.iBlock)
        } else {
            collectClassicRuns(raf, sb, inode.iBlock, (targetBytes + sb.blockSize - 1L) / sb.blockSize)
        }

        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val zeroBuf = ByteArray(minOf(FirmwareEngine.STREAM_BUFFER_SIZE, 256 * 1024))
        var bytesWritten = 0L
        var curLogicalBlock = 0L

        fun emitZeros(count: Long) {
            var rem = minOf(count, targetBytes - bytesWritten)
            while (rem > 0L) {
                val chunk = minOf(rem, zeroBuf.size.toLong()).toInt()
                out.write(zeroBuf, 0, chunk)
                bytesWritten += chunk.toLong()
                rem -= chunk.toLong()
            }
        }

        for (run in runs) {
            if (bytesWritten >= targetBytes) break

            if (run.logicalBlock > curLogicalBlock) {
                emitZeros((run.logicalBlock - curLogicalBlock) * sb.blockSize)
                curLogicalBlock = run.logicalBlock
            }
            if (bytesWritten >= targetBytes) break

            val runByteCount = run.blockCount * sb.blockSize
            if (run.isZero || run.physicalBlock == 0L) {
                emitZeros(runByteCount)
            } else {
                var remaining = minOf(runByteCount, targetBytes - bytesWritten)
                var diskOffset = sb.baseOffset + run.physicalBlock * sb.blockSize
                while (remaining > 0L) {
                    if (diskOffset >= sb.imageSizeBytes) {
                        emitZeros(remaining)
                        break
                    }
                    val availInFile = sb.imageSizeBytes - diskOffset
                    val toRead = minOf(remaining, availInFile, buffer.size.toLong()).toInt()
                    if (toRead <= 0) break
                    raf.seek(diskOffset)
                    val read = readUpTo(raf, buffer, toRead)
                    if (read <= 0) break
                    out.write(buffer, 0, read)
                    bytesWritten += read.toLong()
                    diskOffset += read.toLong()
                    remaining -= read.toLong()
                }
            }
            curLogicalBlock = maxOf(curLogicalBlock, run.logicalBlock + run.blockCount)
        }

        if (bytesWritten < targetBytes) {
            emitZeros(targetBytes - bytesWritten)
        }
        return bytesWritten
    }

    private fun collectExtentRuns(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        nodeBytes: ByteArray
    ): List<PhysicalRun> {
        val runs = mutableListOf<PhysicalRun>()

        fun walk(buf: ByteArray) {
            if (buf.size < 12) return
            val magic = readU16LE(buf, 0)
            if (magic != EXT4_EXTENT_MAGIC) return
            val entries = readU16LE(buf, 2)
            val depth = readU16LE(buf, 6)
            val maxEntries = (buf.size - 12) / 12
            val count = minOf(entries, maxEntries)

            if (depth == 0) {
                for (i in 0 until count) {
                    val off = 12 + i * 12
                    val eeBlock = readU32LE(buf, off)
                    val rawLen = readU16LE(buf, off + 4)
                    val isUninit = rawLen > EXT4_INIT_MAX_LEN
                    val eeLen = (if (isUninit) rawLen - EXT4_INIT_MAX_LEN else rawLen).toLong()
                    if (eeLen <= 0L) continue
                    val startHi = readU16LE(buf, off + 6).toLong()
                    val startLo = readU32LE(buf, off + 8)
                    val startPhys = startLo or (startHi shl 32)
                    runs.add(
                        PhysicalRun(
                            logicalBlock = eeBlock,
                            physicalBlock = startPhys,
                            blockCount = eeLen,
                            isZero = isUninit
                        )
                    )
                }
            } else {
                val childBlockSize = sb.blockSize.toInt().coerceIn(512, 65536)
                val childBuf = ByteArray(childBlockSize)
                for (i in 0 until count) {
                    val off = 12 + i * 12
                    val leafLo = readU32LE(buf, off + 4)
                    val leafHi = readU16LE(buf, off + 8).toLong()
                    val leafBlock = leafLo or (leafHi shl 32)
                    val childOffset = sb.baseOffset + leafBlock * sb.blockSize
                    if (childOffset >= sb.baseOffset && childOffset + childBlockSize <= sb.imageSizeBytes) {
                        raf.seek(childOffset)
                        raf.readFully(childBuf)
                        walk(childBuf)
                    }
                }
            }
        }

        walk(nodeBytes)
        return runs.sortedBy { it.logicalBlock }
    }

    private fun collectClassicRuns(
        raf: RandomAccessFile,
        sb: Ext4Superblock,
        iBlock: ByteArray,
        totalLogicalBlocks: Long
    ): List<PhysicalRun> {
        val runs = mutableListOf<PhysicalRun>()
        val ptrsPerBlock = (sb.blockSize / 4L).toInt().coerceAtLeast(1)
        var logical = 0L

        fun addBlock(physBlock: Long) {
            if (logical >= totalLogicalBlocks) return
            if (physBlock == 0L) {
                runs.add(PhysicalRun(logical, 0L, 1L, isZero = true))
            } else {
                val last = runs.lastOrNull()
                if (last != null && !last.isZero &&
                    last.logicalBlock + last.blockCount == logical &&
                    last.physicalBlock + last.blockCount == physBlock
                ) {
                    runs[runs.lastIndex] = last.copy(blockCount = last.blockCount + 1L)
                } else {
                    runs.add(PhysicalRun(logical, physBlock, 1L, isZero = false))
                }
            }
            logical++
        }

        fun readIndirect(blockNum: Long, depth: Int) {
            if (logical >= totalLogicalBlocks) return
            if (blockNum == 0L) {
                var span = 1L
                repeat(depth) { span *= ptrsPerBlock.toLong() }
                val step = minOf(span, totalLogicalBlocks - logical)
                runs.add(PhysicalRun(logical, 0L, step, isZero = true))
                logical += step
                return
            }
            val blockOffset = sb.baseOffset + blockNum * sb.blockSize
            if (blockOffset < sb.baseOffset || blockOffset + sb.blockSize > sb.imageSizeBytes) return
            val buf = ByteArray(sb.blockSize.toInt())
            raf.seek(blockOffset)
            raf.readFully(buf)
            for (i in 0 until ptrsPerBlock) {
                if (logical >= totalLogicalBlocks) break
                val ptr = readU32LE(buf, i * 4)
                if (depth == 1) addBlock(ptr) else readIndirect(ptr, depth - 1)
            }
        }

        for (i in 0 until 12) {
            if (logical >= totalLogicalBlocks || i * 4 + 4 > iBlock.size) break
            addBlock(readU32LE(iBlock, i * 4))
        }
        if (logical < totalLogicalBlocks && iBlock.size >= 52) {
            readIndirect(readU32LE(iBlock, 12 * 4), 1)
        }
        if (logical < totalLogicalBlocks && iBlock.size >= 56) {
            readIndirect(readU32LE(iBlock, 13 * 4), 2)
        }
        if (logical < totalLogicalBlocks && iBlock.size >= 60) {
            readIndirect(readU32LE(iBlock, 14 * 4), 3)
        }
        return runs
    }

    fun normalizePath(raw: String): String {
        val trimmed = raw.trim().replace('\\', '/')
        if (trimmed.isEmpty() || trimmed == "/") return "/"
        val parts = trimmed.split('/').filter { it.isNotEmpty() && it != "." }
        val stack = ArrayDeque<String>()
        for (p in parts) {
            if (p == "..") {
                if (stack.isNotEmpty()) stack.removeLast()
            } else {
                stack.addLast(p)
            }
        }
        return if (stack.isEmpty()) "/" else "/" + stack.joinToString("/")
    }

    fun formatPermissions(mode: Int, isDir: Boolean, isSymlink: Boolean): String {
        val typeChar = when {
            isDir -> 'd'
            isSymlink -> 'l'
            else -> '-'
        }
        val chars = charArrayOf(
            typeChar,
            if ((mode and 0x100) != 0) 'r' else '-',
            if ((mode and 0x80) != 0) 'w' else '-',
            if ((mode and 0x40) != 0) 'x' else '-',
            if ((mode and 0x20) != 0) 'r' else '-',
            if ((mode and 0x10) != 0) 'w' else '-',
            if ((mode and 0x08) != 0) 'x' else '-',
            if ((mode and 0x04) != 0) 'r' else '-',
            if ((mode and 0x02) != 0) 'w' else '-',
            if ((mode and 0x01) != 0) 'x' else '-'
        )
        return String(chars)
    }

    private fun readNullTerminatedAscii(buf: ByteArray, offset: Int, maxLen: Int): String {
        val end = minOf(buf.size, offset + maxLen)
        var len = 0
        while (offset + len < end && buf[offset + len].toInt() != 0) {
            len++
        }
        return String(buf, offset, len, StandardCharsets.UTF_8).trim()
    }

    private fun readUpTo(raf: RandomAccessFile, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val r = raf.read(buf, total, target - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int {
        val b0 = buf[offset].toInt() and 0xFF
        val b1 = buf[offset + 1].toInt() and 0xFF
        return b0 or (b1 shl 8)
    }

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }
}
