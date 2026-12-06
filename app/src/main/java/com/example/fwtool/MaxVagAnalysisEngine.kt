package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.FileInputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import org.apache.commons.compress.archivers.zip.ZipArchiveInputStream

enum class MaxCategoryTab(val id: String, val label: String) {
    ALL_AND_RELATIONS("relations", "Связи"),
    APPS("apps", "1. VAG / APK"),
    CERTS_XML("certs", "2. Подписи / XML"),
    DRIVERS_NATIVE("drivers", "3. Драйверы / .so"),
    LOGIC_DEX("logic", "4. Логика / DEX")
}

data class MaxAppFinding(
    val artifactKind: String, // "APK" | "JAR"
    val partition: String,
    val fullPath: String,
    val sizeBytes: Long,
    val packageName: String,
    val versionName: String,
    val versionCode: Long?,
    val sharedUserId: String?,
    val appLabel: String?,
    val matchedKeywords: List<String>,
    val activities: List<ApkComponentDecl>,
    val services: List<ApkComponentDecl>,
    val receivers: List<ApkComponentDecl>,
    val providers: List<ApkComponentDecl>,
    val metaData: List<ApkMetaDataEntry>,
    val usesPermissions: List<String>,
    val declaredPermissions: List<String>,
    val manifestIntentActions: List<String>,
    val certificates: List<ApkCertificateInfo>,
    val dexSignals: DexDeepSignals,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val usesLibraries: List<ApkUsesLibraryDecl> = emptyList(),
    val isCarSettingsApp: Boolean = false,
    val carSettingsScore: Int = 0,
    val carSettingsCategories: List<String> = emptyList(),
    val carSettingsReasons: List<String> = emptyList(),
    val uiLayouts: List<String> = emptyList(),
    val uiDialogsAndOverlays: List<String> = emptyList(),
    val uiCarStrings: List<String> = emptyList()
)

data class MaxCertGroup(
    val sha256: String,
    val sha1: String,
    val subject: String,
    val issuer: String,
    val serialNumberHex: String,
    val notBeforeIso: String,
    val notAfterIso: String,
    val scheme: String,
    val keyRoleHint: String,
    val packages: List<String>
)

data class MaxXmlPrivilegeFinding(
    val partition: String,
    val filePath: String,
    val category: String, // "PERMISSIONS" | "DEFAULT_PERMS" | "SYSCONFIG" | "SELINUX"
    val matchedTargets: List<String>,
    val signatureOrPrivilegedFlags: List<String>,
    val sampleLines: List<String>
)

data class MaxNativeDriverFinding(
    val kind: String, // "SO" | "KO" | "HAL_BIN"
    val partition: String,
    val fullPath: String,
    val fileName: String,
    val sizeBytes: Long,
    val matchedKeywords: List<String>,
    val subsystem: String // "CAN/MCU" | "Camera/Video" | "UART/SPI/I2C/USB" | "Audio" | "VHAL/HIDL" | "VAG/HMI"
)

data class MaxInitDaemonFinding(
    val serviceName: String,
    val binaryPath: String,
    val partition: String,
    val sourceFile: String,
    val userGroup: String,
    val seclabel: String?,
    val argsLine: String
)

data class MaxDevNodeFinding(
    val deviceNode: String,
    val partition: String,
    val sourceFile: String,
    val subsystem: String,
    val contextLine: String
)

data class MaxPropFinding(
    val key: String,
    val value: String,
    val partition: String,
    val sourceFile: String
)

data class MaxRelationChain(
    val packageName: String,
    val appPath: String,
    val partition: String,
    val certSha256: String?,
    val certRole: String?,
    val sharedUserId: String?,
    val permissionsAndSelinux: List<String>,
    val nativeLibs: List<String>,
    val daemons: List<String>,
    val deviceNodes: List<String>,
    val canMcuAndIpc: List<String>
)

data class MaxCopiedArtifactRecord(
    val category: String, // "APK" | "JAR" | "CONFIG" | "NATIVE_LIB" | "KERNEL_MODULE"
    val partition: String,
    val originalPath: String,
    val copiedRelativePath: String,
    val sizeBytes: Long,
    val reason: String
)

data class MaxVagAnalysisReport(
    val generatedAtIso: String,
    val durationMs: Long,
    val outputDirPath: String,
    val indexTxtFilePath: String,
    val indexJsonFilePath: String,
    val collectedFilesDirPath: String,
    val partitionStatuses: List<MaxPartitionStatus>,
    val appFindings: List<MaxAppFinding>,
    val certGroups: List<MaxCertGroup>,
    val xmlPrivilegeFindings: List<MaxXmlPrivilegeFinding>,
    val nativeDrivers: List<MaxNativeDriverFinding>,
    val initDaemons: List<MaxInitDaemonFinding>,
    val devNodes: List<MaxDevNodeFinding>,
    val properties: List<MaxPropFinding>,
    val relationChains: List<MaxRelationChain>,
    val copiedArtifacts: List<MaxCopiedArtifactRecord> = emptyList()
)

object MaxVagAnalysisEngine {

    const val MAX_DIR_NAME = "max_analysis"
    const val INDEX_TXT_NAME = "max_vag_analysis_INDEX.txt"
    const val INDEX_JSON_NAME = "max_vag_analysis_INDEX.json"
    const val COLLECTED_DIR_NAME = "collected_files"
    const val APK_CACHE_DIR_NAME = "apk_cache"

    private const val MAX_FILE_READ_BYTES = 192L * 1024L * 1024L
    private const val MAX_TEXT_CONFIG_BYTES = 1024L * 1024L
    private const val MAX_LINES_PER_FILE = 24

    val VAG_AUTO_KEYWORDS: List<String> = listOf(
        "vw", "vag", "vwm", "audi", "skoda", "seat", "jetta",
        "desaysv", "ebo", "svadapter", "dsvengmode", "generalcarservice",
        "driverassistance", "adas", "mycar", "car", "can", "canbus",
        "mcu", "cluster", "camera", "park", "tpms", "hvac",
        "carlife", "baiducarlife", "vehicle"
    )

    private val LONG_AUTO_KEYWORDS = listOf(
        "vwm", "audi", "skoda", "seat", "jetta", "desaysv", "svadapter",
        "dsvengmode", "generalcarservice", "driverassistance", "adas",
        "mycar", "canbus", "cluster", "camera", "tpms", "hvac",
        "carlife", "baiducarlife", "vehicle", "carservice", "carinfo",
        "carset", "carplay", "ebocar", "ebonavi", "ebosetting", "kanzi"
    )

    private val SHORT_WORD_KEYWORDS = setOf("vw", "vag", "ebo", "car", "can", "mcu", "park")

    private val NATIVE_DRIVER_KEYWORDS = listOf(
        "can", "canbus", "mcu", "uart", "tty", "serial", "spi", "i2c",
        "usb", "hidraw", "hid", "video", "camera", "cam", "avm", "rvc", "360", "a5",
        "audio", "alsa", "tinyalsa", "tuner", "radio", "dab", "fm", "am",
        "vhal", "vehicle", "automotive", "car", "desay", "svadapter", "ebo",
        "vag", "vw", "jetta", "kanzi", "cluster", "adas", "hvac", "tpms", "gpio"
    )

    private val DEV_NODE_REGEX = Regex(
        """(/dev/(?:tty[a-zA-Z0-9_.-]*|can[0-9a-zA-Z_.-]*|vcan[0-9]*|mcu[a-zA-Z0-9_.-]*|video[0-9]*|v4l[a-zA-Z0-9_./-]*|i2c-[0-9]+|spi[a-zA-Z0-9_.-]*|hidraw[0-9]*|bus/usb[a-zA-Z0-9_./-]*|usb[a-zA-Z0-9_.-]*|snd/[a-zA-Z0-9_.-]*|gpio[a-zA-Z0-9_.-]*|desay[a-zA-Z0-9_.-]*|block/[a-zA-Z0-9_.-]*))"""
    )

    private val PROP_KEY_PREFIXES = listOf(
        "ro.desaysv.", "ro.vw.", "ro.vag.", "ro.ebo.", "ro.car.",
        "persist.sys.", "persist.vendor.", "persist.desaysv.", "persist.car.",
        "sys.car.", "vendor.desaysv.", "vendor.car.", "vendor.vw.", "vendor.ebo."
    )

    fun maxAnalysisDir(context: Context): File =
        File(FirmwareEngine.workDir(context), MAX_DIR_NAME)

    fun indexTxtFile(context: Context): File =
        File(maxAnalysisDir(context), INDEX_TXT_NAME)

    fun indexJsonFile(context: Context): File =
        File(maxAnalysisDir(context), INDEX_JSON_NAME)

    fun collectedFilesDir(context: Context): File =
        File(maxAnalysisDir(context), COLLECTED_DIR_NAME)

    // ==================== Unified Virtual Source Representation ====================

    private sealed interface VirtualItemRef {
        val partition: String
        val path: String
        val sizeBytes: Long

        data class DiskFile(
            override val partition: String,
            override val path: String,
            val file: File
        ) : VirtualItemRef {
            override val sizeBytes: Long get() = file.length()
        }

        data class Ext4File(
            override val partition: String,
            override val path: String,
            val imgFile: File,
            val sb: Ext4Superblock,
            val entry: Ext4Entry
        ) : VirtualItemRef {
            override val sizeBytes: Long get() = entry.size
        }

        data class ErofsFile(
            override val partition: String,
            override val path: String,
            val imgFile: File,
            val sb: ErofsSuperblock,
            val entry: ErofsEntry
        ) : VirtualItemRef {
            override val sizeBytes: Long get() = entry.size
        }
    }

    private data class CopyCandidate(
        val ref: VirtualItemRef,
        val category: String,
        val reason: String
    )

    private data class FsTarget(
        val partitionLabel: String,
        val file: File,
        val baseOffset: Long = 0L
    )

    // ==================== Main Analysis Entrypoint ====================

    suspend fun runFullAnalysisFromContext(
        context: Context,
        additionalImages: List<File> = emptyList(),
        copyCollectedArtifacts: Boolean = true,
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): MaxVagAnalysisReport {
        return runFullAnalysisInWorkspace(
            workDir = FirmwareEngine.workDir(context),
            additionalImages = additionalImages,
            copyCollectedArtifacts = copyCollectedArtifacts,
            onProgress = onProgress
        )
    }

    suspend fun runFullAnalysisInWorkspace(
        workDir: File,
        additionalImages: List<File> = emptyList(),
        copyCollectedArtifacts: Boolean = true,
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): MaxVagAnalysisReport {
        val startedMs = System.currentTimeMillis()
        workDir.mkdirs()
        val outDir = File(workDir, MAX_DIR_NAME).apply { mkdirs() }
        val collectedRoot = File(outDir, COLLECTED_DIR_NAME)
        val apkCacheRoot = File(outDir, APK_CACHE_DIR_NAME)
        val probeDir = File(workDir, ".max_vag_probe_tmp")
        cleanDir(probeDir)
        cleanDir(apkCacheRoot)
        if (copyCollectedArtifacts) {
            cleanDir(collectedRoot)
        }

        try {
            onProgress(0.03f, "Поиск всех разделов, образов и распакованных каталогов…")
            currentCoroutineContext().ensureActive()

            val partitionStatuses = mutableListOf<MaxPartitionStatus>()
            val allApkJarRefs = mutableListOf<VirtualItemRef>()
            val allXmlPermRefs = mutableListOf<VirtualItemRef>()
            val allNativeLibRefs = mutableListOf<VirtualItemRef>()
            val allInitPropRefs = mutableListOf<VirtualItemRef>()

            val copyCandidates = linkedMapOf<String, CopyCandidate>() // partition:path -> CopyCandidate
            fun addCopyCandidate(ref: VirtualItemRef, category: String, reason: String) {
                val key = "${ref.partition}:${ref.path}"
                copyCandidates.putIfAbsent(key, CopyCandidate(ref, category, reason))
            }

            // Локальные текстовые фрагменты из Boot/DTB для init/prop/selinux/dev
            val initDaemonList = mutableListOf<MaxInitDaemonFinding>()
            val devNodeList = mutableListOf<MaxDevNodeFinding>()
            val propList = mutableListOf<MaxPropFinding>()
            val selinuxBootLines = mutableListOf<MaxXmlPrivilegeFinding>()

            // 1. Собираем все потенциальные файлы образов и распакованные директории в workDir
            val candidateImages = linkedMapOf<String, File>()
            val searchDirs = listOf(
                File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME),
                File(workDir, "parts"),
                File(workDir, "img_viewer"),
                File(workDir, "payload_extract"),
                File(workDir, "firmware_map_inputs")
            )

            val unpackedDir = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
            if (unpackedDir.exists() && unpackedDir.isDirectory) {
                val diskFiles = unpackedDir.walkTopDown()
                    .filter { it.isFile && it.length() > 0L }
                    .sortedBy { it.absolutePath.lowercase(Locale.US) }
                    .toList()
                var diskScannedCount = 0
                for (f in diskFiles) {
                    currentCoroutineContext().ensureActive()
                    val rel = f.relativeTo(unpackedDir).invariantSeparatorsPath
                    val low = f.name.lowercase(Locale.US)
                    if (low.endsWith(".img") || low.endsWith(".bin")) {
                        candidateImages.putIfAbsent(f.absolutePath, f)
                        continue
                    }
                    if (low.endsWith(".zip")) {
                        val encCount = countEncryptedZipEntries(f)
                        if (encCount > 0) {
                            partitionStatuses.add(
                                MaxPartitionStatus(
                                    partitionName = f.name,
                                    sourcePath = "unpacked_all/$rel",
                                    fsType = "ZIP",
                                    status = "ENCRYPTED",
                                    sizeBytes = f.length(),
                                    note = "Зашифрованный ZIP-архив (зашифрованных записей: $encCount)"
                                )
                            )
                        }
                        continue
                    }
                    val partName = inferPartitionFromRelativePath(rel)
                    val diskRef = VirtualItemRef.DiskFile(partName, "/$rel", f)
                    classifyVirtualFile(
                        ref = diskRef,
                        apkJarRefs = allApkJarRefs,
                        xmlPermRefs = allXmlPermRefs,
                        nativeLibRefs = allNativeLibRefs,
                        initPropRefs = allInitPropRefs
                    )
                    diskScannedCount++
                }
                if (diskScannedCount > 0) {
                    partitionStatuses.add(
                        MaxPartitionStatus(
                            partitionName = "unpacked_all",
                            sourcePath = unpackedDir.name,
                            fsType = "DISK_DIR",
                            status = "SCANNED",
                            sizeBytes = diskFiles.sumOf { it.length() },
                            note = "Файлы на диске просканированы: $diskScannedCount"
                        )
                    )
                }
            }

            // Добавляем образы из остальных подкаталогов workspace и явно переданные
            searchDirs.drop(1).forEach { dir ->
                if (dir.exists() && dir.isDirectory) {
                    dir.walkTopDown()
                        .filter { it.isFile && it.length() > 0L }
                        .forEach { f ->
                            val low = f.name.lowercase(Locale.US)
                            if (low.endsWith(".img") || low.endsWith(".bin") || low.endsWith(".zip")) {
                                candidateImages.putIfAbsent(f.absolutePath, f)
                            }
                        }
                }
            }
            additionalImages
                .filter { it.exists() && it.isFile && it.length() > 0L }
                .forEach { candidateImages.putIfAbsent(it.absolutePath, it) }

            val origBin = File(workDir, "original.bin")
            if (origBin.exists() && origBin.isFile && origBin.length() > 0L) {
                candidateImages.putIfAbsent(origBin.absolutePath, origBin)
            }

            // 2. Раскрываем Sparse / Super / EXT4 / EROFS / Boot / DTB / GZIP / TAR / CPIO / ZIP / GPT / DESA / CrAU
            // + глубокое карвинговое сканирование неразрезанных композитных .bin (например, VW_REGIO original.bin)
            val resolvedFsTargets = mutableListOf<FsTarget>()
            val imageCandidates = candidateImages.values.toList()
            val existingGzipOffsetsFromParts = extractOffsetsFromSplitNames(imageCandidates)
            val hasAlreadySplitDesaParts = imageCandidates.any {
                it.name.lowercase(Locale.US).startsWith("desa_part_")
            }
            val hasAlreadyExtractedPayload = File(workDir, "payload_extract").let { d ->
                d.exists() && d.listFiles()?.any { it.isFile && it.name.endsWith(".img", true) } == true
            } || (unpackedDir.exists() && unpackedDir.walkTopDown().any {
                it.isFile && it.name.endsWith(".img", true) && it.parentFile?.name?.contains("payload") == true
            })
            val seenFsKeys = HashSet<String>()
            val corCtx = currentCoroutineContext()

            for ((idx, imgFile) in imageCandidates.withIndex()) {
                corCtx.ensureActive()
                val baseStageFrac = 0.08f + 0.14f * ((idx + 1).toFloat() / imageCandidates.size.coerceAtLeast(1).toFloat())
                onProgress(baseStageFrac, "Проверка контейнера ${imgFile.name}…")
                inspectCandidateContainer(
                    file = imgFile,
                    displayPartName = normalizePartitionName(imgFile.name),
                    probeDir = probeDir,
                    resolvedFsTargets = resolvedFsTargets,
                    seenFsKeys = seenFsKeys,
                    partitionStatuses = partitionStatuses,
                    initDaemonList = initDaemonList,
                    devNodeList = devNodeList,
                    propList = propList,
                    selinuxList = selinuxBootLines,
                    apkJarRefs = allApkJarRefs,
                    xmlPermRefs = allXmlPermRefs,
                    nativeLibRefs = allNativeLibRefs,
                    initPropRefs = allInitPropRefs,
                    existingGzipOffsets = if (imgFile.absolutePath == origBin.absolutePath) existingGzipOffsetsFromParts else emptySet(),
                    skipTopLevelDesaIfSplit = hasAlreadySplitDesaParts && imgFile.absolutePath == origBin.absolutePath,
                    skipTopLevelPayloadIfExtracted = hasAlreadyExtractedPayload && imgFile.absolutePath == origBin.absolutePath,
                    checkCancel = { corCtx.ensureActive() },
                    onDeepScanProgress = { subFrac, msg ->
                        onProgress((0.08f + 0.14f * subFrac).coerceIn(0.08f, 0.22f), msg)
                    }
                )
            }

            // 3. Сканируем все файловые системы EXT4 / EROFS (system, vendor, product, odm, system_ext, oem и др.)
            resolvedFsTargets.forEachIndexed { idx, fsTarget ->
                corCtx.ensureActive()
                val partLabel = fsTarget.partitionLabel
                val fsFile = fsTarget.file
                val baseOff = fsTarget.baseOffset
                val frac = 0.22f + 0.23f * (idx.toFloat() / resolvedFsTargets.size.coerceAtLeast(1).toFloat())
                val offTag = if (baseOff > 0L) " @ 0x${baseOff.toString(16)}" else ""
                onProgress(frac, "Индексация ФС $partLabel (${fsFile.name}$offTag)…")

                when {
                    runCatching { Ext4Engine.isExt4Image(fsFile, baseOff) }.getOrDefault(false) -> {
                        val sb = runCatching { Ext4Engine.parseSuperblock(fsFile, baseOff) }.getOrNull()
                        if (sb == null) {
                            partitionStatuses.add(
                                MaxPartitionStatus(
                                    partitionName = partLabel,
                                    sourcePath = "${fsFile.name}$offTag",
                                    fsType = "EXT4",
                                    status = "UNREADABLE",
                                    sizeBytes = fsFile.length(),
                                    note = "Не удалось разобрать суперблок EXT4"
                                )
                            )
                        } else {
                            val entries = runCatching { Ext4Engine.walkAllFiles(fsFile, sb) }.getOrNull().orEmpty()
                            val partFsBytes = minOf(sb.totalBlocks * sb.blockSize, (fsFile.length() - baseOff).coerceAtLeast(0L))
                            partitionStatuses.add(
                                MaxPartitionStatus(
                                    partitionName = partLabel,
                                    sourcePath = "${fsFile.name}$offTag",
                                    fsType = "EXT4",
                                    status = "SCANNED",
                                    sizeBytes = if (partFsBytes > 0L) partFsBytes else fsFile.length(),
                                    note = "Файлов и каталогов проиндексировано: ${entries.size}$offTag"
                                )
                            )
                            for (e in entries) {
                                if (e.isDir || e.isSymlink || e.size <= 0L) continue
                                classifyVirtualFile(
                                    ref = VirtualItemRef.Ext4File(partLabel, e.fullPath, fsFile, sb, e),
                                    apkJarRefs = allApkJarRefs,
                                    xmlPermRefs = allXmlPermRefs,
                                    nativeLibRefs = allNativeLibRefs,
                                    initPropRefs = allInitPropRefs
                                )
                            }
                        }
                    }
                    MaxPartitionScanner.isErofsImage(fsFile, baseOff) -> {
                        val sb = MaxPartitionScanner.parseErofsSuperblock(fsFile, baseOff)
                        if (sb == null) {
                            partitionStatuses.add(
                                MaxPartitionStatus(
                                    partitionName = partLabel,
                                    sourcePath = "${fsFile.name}$offTag",
                                    fsType = "EROFS",
                                    status = "UNREADABLE",
                                    sizeBytes = fsFile.length(),
                                    note = "Не удалось разобрать суперблок EROFS"
                                )
                            )
                        } else {
                            val entries = runCatching { MaxPartitionScanner.walkErofsAllFiles(fsFile, sb) }
                                .getOrNull().orEmpty()
                            val compressedCount = entries.count { it.isCompressed }
                            val statusTag = if (compressedCount > 0 && compressedCount == entries.count { !it.isDir }) {
                                "PARTIAL"
                            } else {
                                "SCANNED"
                            }
                            val compNote = if (compressedCount > 0) {
                                " (сжатых EROFS-записей: $compressedCount — дерево путей учтено)"
                            } else {
                                ""
                            }
                            val erofsBytes = minOf(sb.blocksCount * sb.blockSize.toLong(), (fsFile.length() - baseOff).coerceAtLeast(0L))
                            partitionStatuses.add(
                                MaxPartitionStatus(
                                    partitionName = partLabel,
                                    sourcePath = "${fsFile.name}$offTag",
                                    fsType = "EROFS",
                                    status = statusTag,
                                    sizeBytes = if (erofsBytes > 0L) erofsBytes else fsFile.length(),
                                    note = "Записей EROFS: ${entries.size}$compNote$offTag"
                                )
                            )
                            for (e in entries) {
                                if (e.isDir || e.isSymlink || e.size <= 0L) continue
                                classifyVirtualFile(
                                    ref = VirtualItemRef.ErofsFile(partLabel, e.fullPath, fsFile, sb, e),
                                    apkJarRefs = allApkJarRefs,
                                    xmlPermRefs = allXmlPermRefs,
                                    nativeLibRefs = allNativeLibRefs,
                                    initPropRefs = allInitPropRefs
                                )
                            }
                        }
                    }
                    else -> {
                        val reason = FirmwareEngine.classifyUnopenableAsExt4OrBootReason(fsFile)
                            ?: "Неподдерживаемая ФС"
                        val st = if (reason.contains("зашифров", ignoreCase = true)) "ENCRYPTED" else "UNREADABLE"
                        partitionStatuses.add(
                            MaxPartitionStatus(
                                partitionName = partLabel,
                                sourcePath = "${fsFile.name}$offTag",
                                fsType = "UNKNOWN",
                                status = st,
                                sizeBytes = fsFile.length(),
                                note = reason
                            )
                        )
                    }
                }
            }

            // 4. Блок А + Б (APK/JAR манифесты + сертификаты + DEX)
            val appFindings = mutableListOf<MaxAppFinding>()
            val seenAppKeys = HashSet<String>()
            val apkTotal = allApkJarRefs.size.coerceAtLeast(1)
            allApkJarRefs.forEachIndexed { idx, ref ->
                currentCoroutineContext().ensureActive()
                if (idx % 3 == 0) {
                    onProgress(
                        0.45f + 0.25f * (idx.toFloat() / apkTotal.toFloat()),
                        "Блок А/В: разбор ${ref.partition}:${ref.path.substringAfterLast('/')}"
                    )
                }
                if (ref.sizeBytes <= 0L || ref.sizeBytes > MAX_FILE_READ_BYTES) return@forEachIndexed
                val uniqueKey = "${ref.partition}:${ref.path}"
                if (!seenAppKeys.add(uniqueKey)) return@forEachIndexed

                val localArchive = File(probeDir, "arch_${idx}_${System.nanoTime()}.zip")
                try {
                    if (!materializeVirtualFile(ref, localArchive)) return@forEachIndexed
                    val isJar = ref.path.lowercase(Locale.US).endsWith(".jar")
                    val manifestBytes = readZipEntrySmallBytes(localArchive, "AndroidManifest.xml", 2 * 1024 * 1024)
                    val manifest = manifestBytes?.let { MaxApkDeepParser.parseFullManifest(it) }
                    val fileName = ref.path.substringAfterLast('/')

                    // Сначала быстрая проверка совпадений по пути / имени / packageName / sharedUserId / манифесту
                    val pathPkgKeywords = LinkedHashSet<String>()
                    pathPkgKeywords.addAll(matchVagAutoKeywords(ref.path))
                    manifest?.packageName?.let { pathPkgKeywords.addAll(matchVagAutoKeywords(it)) }
                    manifest?.sharedUserId?.let { pathPkgKeywords.addAll(matchVagAutoKeywords(it)) }
                    manifest?.appLabel?.let { pathPkgKeywords.addAll(matchVagAutoKeywords(it)) }
                    manifest?.activities?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it.name)) }
                    manifest?.services?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it.name)) }
                    manifest?.receivers?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it.name)) }
                    manifest?.providers?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it.name)) }
                    manifest?.intentActions?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it)) }
                    manifest?.usesLibraries?.forEach { pathPkgKeywords.addAll(matchVagAutoKeywords(it.name)) }
                    manifest?.usesPermissions?.forEach {
                        if (it.startsWith("android.car.permission.")) pathPkgKeywords.add("car")
                    }

                    val hasCarOrSettingsHint = hasCarSettingsManifestOrPathHint(ref.path, manifest)
                    val uiResources = if (!isJar && (pathPkgKeywords.isNotEmpty() || hasCarOrSettingsHint || isLikelyAutoPartitionOrPath(ref.path))) {
                        MaxApkDeepParser.extractUiResourceSummary(localArchive)
                    } else {
                        ApkUiResourceSummary()
                    }
                    val hasUiCarHint = uiResources.carSettingsUiStrings.isNotEmpty() ||
                        uiResources.dialogAndOverlayLayouts.any { l ->
                            val low = l.lowercase(Locale.US)
                            low.contains("hvac") || low.contains("car") || low.contains("adas") ||
                                low.contains("clima") || low.contains("rvc") || low.contains("park")
                        }

                    val needDexBeforeDecision = pathPkgKeywords.isEmpty() &&
                        (isJar || hasUiCarHint || hasCarOrSettingsHint || isLikelyAutoPartitionOrPath(ref.path))
                    val dexSignals = if (pathPkgKeywords.isNotEmpty() || needDexBeforeDecision) {
                        MaxApkDeepParser.analyzeDexArchive(
                            archiveFile = localArchive,
                            scratchDir = probeDir,
                            targetPkgKeywords = VAG_AUTO_KEYWORDS
                        )
                    } else {
                        DexDeepSignals()
                    }

                    dexSignals.matchedPackageDescriptors.forEach { d ->
                        pathPkgKeywords.addAll(matchVagAutoKeywords(d))
                    }
                    if (dexSignals.vhalReferences.isNotEmpty()) pathPkgKeywords.add("vehicle")
                    if (dexSignals.cameraAndMcuSignals.any { it.contains("can", ignoreCase = true) }) {
                        pathPkgKeywords.add("can")
                    }
                    if (dexSignals.cameraAndMcuSignals.any { it.contains("mcu", ignoreCase = true) }) {
                        pathPkgKeywords.add("mcu")
                    }
                    if (dexSignals.carSettingAndCanSignals.isNotEmpty()) {
                        pathPkgKeywords.add("carsetting")
                    }

                    val prelimPkgName = manifest?.packageName?.takeIf { it.isNotBlank() }
                        ?: dexSignals.matchedPackageDescriptors.firstOrNull()
                        ?: fileName.removeSuffix(".apk").removeSuffix(".jar").removeSuffix(".bak")

                    val carSettingsClass = if (!isJar) {
                        CarAppLaunchEngine.classifyCarSettings(
                            packageName = prelimPkgName,
                            fullPath = ref.path,
                            manifest = manifest,
                            dexSignals = dexSignals,
                            uiResources = uiResources
                        )
                    } else {
                        CarSettingsClassification(false, 0, emptyList(), emptyList())
                    }

                    if (carSettingsClass.isCarSettingsApp) {
                        pathPkgKeywords.add("carsetting")
                    }

                    val pkgLow = prelimPkgName.lowercase(Locale.US)
                    val pathLow = ref.path.lowercase(Locale.US)
                    val isAutoAndroidPkg = pkgLow.startsWith("com.android.car") ||
                        pkgLow.startsWith("com.android.hvac") ||
                        pkgLow.contains("carsettings") ||
                        pkgLow.contains("automotive")
                    val hasStrongAutoKeyword = pathPkgKeywords.any { it != "car" && it != "firmware_app" }
                    val isNonAutoGoogleOrAosp = !isAutoAndroidPkg &&
                        !carSettingsClass.isCarSettingsApp &&
                        dexSignals.vhalReferences.isEmpty() &&
                        dexSignals.carSettingAndCanSignals.isEmpty() &&
                        !hasStrongAutoKeyword &&
                        (pkgLow.startsWith("com.android.") || pkgLow.startsWith("com.google.") || pathLow.contains("google/"))
                    if (isNonAutoGoogleOrAosp) {
                        return@forEachIndexed
                    }
                    val isPrivOrVendor = pathLow.contains("priv-app") || pathLow.contains("vendor/") || pathLow.contains("product/") || pathLow.contains("odm/")
                    if (pathPkgKeywords.isEmpty() && !carSettingsClass.isCarSettingsApp && !isPrivOrVendor && !isAutoAndroidPkg) {
                        return@forEachIndexed
                    }
                    if (pathPkgKeywords.isEmpty()) {
                        pathPkgKeywords.add(if (isAutoAndroidPkg) "car" else "firmware_app")
                    }

                    val certs = MaxApkDeepParser.extractCertificates(localArchive)
                    val pkgName = prelimPkgName

                    val finding = MaxAppFinding(
                        artifactKind = if (isJar) "JAR" else "APK",
                        partition = ref.partition,
                        fullPath = ref.path,
                        sizeBytes = ref.sizeBytes,
                        packageName = pkgName,
                        versionName = manifest?.versionName ?: "—",
                        versionCode = manifest?.versionCode,
                        sharedUserId = manifest?.sharedUserId,
                        appLabel = manifest?.appLabel,
                        matchedKeywords = pathPkgKeywords.toList().sorted(),
                        activities = manifest?.activities.orEmpty(),
                        services = manifest?.services.orEmpty(),
                        receivers = manifest?.receivers.orEmpty(),
                        providers = manifest?.providers.orEmpty(),
                        metaData = manifest?.metaData.orEmpty(),
                        usesPermissions = manifest?.usesPermissions.orEmpty(),
                        declaredPermissions = manifest?.declaredPermissions.orEmpty(),
                        manifestIntentActions = manifest?.intentActions.orEmpty(),
                        certificates = certs,
                        dexSignals = dexSignals,
                        minSdk = manifest?.minSdk,
                        targetSdk = manifest?.targetSdk,
                        usesLibraries = manifest?.usesLibraries.orEmpty(),
                        isCarSettingsApp = carSettingsClass.isCarSettingsApp,
                        carSettingsScore = carSettingsClass.score,
                        carSettingsCategories = carSettingsClass.categories,
                        carSettingsReasons = carSettingsClass.reasons,
                        uiLayouts = uiResources.layoutFiles,
                        uiDialogsAndOverlays = uiResources.dialogAndOverlayLayouts,
                        uiCarStrings = uiResources.carSettingsUiStrings
                    )
                    appFindings.add(finding)
                    if (!isJar && localArchive.exists() && localArchive.length() > 22L) {
                        runCatching {
                            val cachedApk = apkCacheTargetFile(outDir, ref.partition, ref.path)
                            cachedApk.parentFile?.mkdirs()
                            localArchive.copyTo(cachedApk, overwrite = true)
                        }
                    }
                    val copyReason = if (finding.isCarSettingsApp) {
                        "Настройки авто [${finding.carSettingsCategories.joinToString(", ")}] (${finding.matchedKeywords.joinToString(", ")})"
                    } else {
                        "Совпадение VAG/авто (${finding.matchedKeywords.joinToString(", ")})"
                    }
                    addCopyCandidate(
                        ref = ref,
                        category = finding.artifactKind,
                        reason = copyReason
                    )
                } finally {
                    if (localArchive.exists()) runCatching { localArchive.delete() }
                }
            }

            // Группировка APK по одинаковому SHA-256 сертификату (Блок Б)
            val certGroups = buildCertificateGroups(appFindings)
            val discoveredPkgNames = appFindings.map { it.packageName }.filter { it.isNotBlank() }.toSet()
            val discoveredSharedUids = appFindings.mapNotNull { it.sharedUserId?.takeIf { s -> s.isNotBlank() } }.toSet()

            // 5. Блок Б (XML-конфиги разрешений + SELinux)
            onProgress(0.73f, "Блок Б: сканирование XML-разрешений и SELinux…")
            val xmlPrivileges = mutableListOf<MaxXmlPrivilegeFinding>()
            xmlPrivileges.addAll(selinuxBootLines)
            val seenXmlKeys = HashSet<String>()
            for (ref in allXmlPermRefs) {
                currentCoroutineContext().ensureActive()
                val k = "${ref.partition}:${ref.path}"
                if (!seenXmlKeys.add(k)) continue
                if (ref.sizeBytes > MAX_TEXT_CONFIG_BYTES) continue
                val text = readVirtualTextSnippet(ref)
                if (text.isBlank()) continue
                val finding = analyzePermissionOrSelinuxConfig(
                    partition = ref.partition,
                    path = ref.path,
                    content = text,
                    targetPackages = discoveredPkgNames,
                    targetSharedUids = discoveredSharedUids
                )
                if (finding != null) {
                    xmlPrivileges.add(finding)
                    addCopyCandidate(
                        ref = ref,
                        category = "CONFIG",
                        reason = "XML/SELinux для ${finding.matchedTargets.joinToString(", ")}"
                    )
                }
            }

            // 6. Блок В: нативные библиотеки .so / .ko / HAL бинарники + init.rc / ueventd / fstab / .prop
            onProgress(0.83f, "Блок В: поиск .so/.ko драйверов, init*.rc и .prop…")
            val nativeDrivers = mutableListOf<MaxNativeDriverFinding>()
            val seenNativeKeys = HashSet<String>()
            val dexMentionedLibsLower = appFindings
                .flatMap { it.dexSignals.loadedNativeLibs }
                .map { it.substringAfterLast('/').lowercase(Locale.US) }
                .toSet()

            for (ref in allNativeLibRefs) {
                currentCoroutineContext().ensureActive()
                val k = "${ref.partition}:${ref.path}"
                if (!seenNativeKeys.add(k)) continue
                val fileName = ref.path.substringAfterLast('/')
                val lowName = fileName.lowercase(Locale.US)
                val lowPath = ref.path.lowercase(Locale.US)
                val isKo = lowName.endsWith(".ko")
                val isSo = lowName.endsWith(".so")
                val isHalBin = !isKo && !isSo
                val isHalPath = lowPath.contains("/hw/")

                val kwMatches = matchNativeDriverKeywords("$lowPath $lowName")
                val linkedFromDex = lowName in dexMentionedLibsLower
                if (isKo || isHalPath || linkedFromDex || kwMatches.isNotEmpty()) {
                    val reasons = LinkedHashSet<String>()
                    reasons.addAll(kwMatches)
                    if (linkedFromDex) reasons.add("DEX:loadLibrary")
                    if (isKo) reasons.add("kernel_module")
                    if (isHalPath) reasons.add("HAL")
                    val kind = when {
                        isKo -> "KO"
                        isSo -> "SO"
                        else -> "HAL_BIN"
                    }
                    val subsystem = classifyDriverSubsystem("$lowPath $lowName ${reasons.joinToString(" ")}")
                    nativeDrivers.add(
                        MaxNativeDriverFinding(
                            kind = kind,
                            partition = ref.partition,
                            fullPath = ref.path,
                            fileName = fileName,
                            sizeBytes = ref.sizeBytes,
                            matchedKeywords = reasons.toList(),
                            subsystem = subsystem
                        )
                    )
                    addCopyCandidate(
                        ref = ref,
                        category = if (isKo) "KERNEL_MODULE" else "NATIVE_LIB",
                        reason = "Драйвер/HAL [$subsystem]: ${reasons.joinToString(", ")}"
                    )
                }
            }

            val seenInitKeys = HashSet<String>()
            for (ref in allInitPropRefs) {
                currentCoroutineContext().ensureActive()
                val k = "${ref.partition}:${ref.path}"
                if (!seenInitKeys.add(k)) continue
                if (ref.sizeBytes > MAX_TEXT_CONFIG_BYTES) continue
                val text = readVirtualTextSnippet(ref)
                if (text.isBlank()) continue
                val matchedAny = parseInitPropUeventText(
                    partition = ref.partition,
                    filePath = ref.path,
                    content = text,
                    initDaemonsOut = initDaemonList,
                    devNodesOut = devNodeList,
                    propsOut = propList
                )
                if (matchedAny) {
                    addCopyCandidate(
                        ref = ref,
                        category = "CONFIG",
                        reason = "Конфиг устройств/демонов/свойств (init/ueventd/prop)"
                    )
                }
            }

            // 7. Сводная карта связей: APK -> SHA-256 -> XML/SELinux -> .so / Демон -> /dev / CAN/MCU
            onProgress(0.90f, "Построение сводной карты связей и сохранение отчётов…")
            val relationChains = buildRelationChains(
                apps = appFindings,
                certGroups = certGroups,
                xmlPrivileges = xmlPrivileges,
                nativeDrivers = nativeDrivers,
                initDaemons = initDaemonList,
                devNodes = devNodeList
            )

            // 8. Копирование найденных файлов с сохранением структуры путей
            val copiedRecords = mutableListOf<MaxCopiedArtifactRecord>()
            if (copyCollectedArtifacts) {
                copyMatchedArtifactsPreservingPaths(
                    collectedRoot = collectedRoot,
                    candidates = copyCandidates.values.toList(),
                    outRecords = copiedRecords
                )
            }

            val indexTxt = File(outDir, INDEX_TXT_NAME)
            val indexJson = File(outDir, INDEX_JSON_NAME)
            val report = MaxVagAnalysisReport(
                generatedAtIso = nowIsoUtc(),
                durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L),
                outputDirPath = outDir.absolutePath,
                indexTxtFilePath = indexTxt.absolutePath,
                indexJsonFilePath = indexJson.absolutePath,
                collectedFilesDirPath = collectedRoot.absolutePath,
                partitionStatuses = partitionStatuses,
                appFindings = appFindings.sortedBy { it.packageName.lowercase(Locale.US) },
                certGroups = certGroups,
                xmlPrivilegeFindings = xmlPrivileges,
                nativeDrivers = nativeDrivers.sortedBy { it.fullPath.lowercase(Locale.US) },
                initDaemons = initDaemonList.distinctBy { "${it.partition}:${it.serviceName}:${it.binaryPath}" },
                devNodes = devNodeList.distinctBy { "${it.partition}:${it.deviceNode}:${it.sourceFile}" },
                properties = propList.distinctBy { "${it.partition}:${it.key}" },
                relationChains = relationChains,
                copiedArtifacts = copiedRecords
            )

            indexTxt.writeText(serializeIndexTxt(report), StandardCharsets.UTF_8)
            indexJson.writeText(serializeIndexJson(report), StandardCharsets.UTF_8)
            onProgress(1f, "Готово: приложений ${appFindings.size}, драйверов ${nativeDrivers.size}, связей ${relationChains.size}")
            return report
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }
    }

    // ==================== Container Classification ====================

    private fun inspectCandidateContainer(
        file: File,
        displayPartName: String,
        probeDir: File,
        resolvedFsTargets: MutableList<FsTarget>,
        seenFsKeys: MutableSet<String>,
        partitionStatuses: MutableList<MaxPartitionStatus>,
        initDaemonList: MutableList<MaxInitDaemonFinding>,
        devNodeList: MutableList<MaxDevNodeFinding>,
        propList: MutableList<MaxPropFinding>,
        selinuxList: MutableList<MaxXmlPrivilegeFinding>,
        apkJarRefs: MutableList<VirtualItemRef>,
        xmlPermRefs: MutableList<VirtualItemRef>,
        nativeLibRefs: MutableList<VirtualItemRef>,
        initPropRefs: MutableList<VirtualItemRef>,
        baseOffset: Long = 0L,
        regionSize: Long = (file.length() - baseOffset).coerceAtLeast(0L),
        depth: Int = 0,
        existingGzipOffsets: Set<Long> = emptySet(),
        skipTopLevelDesaIfSplit: Boolean = false,
        skipTopLevelPayloadIfExtracted: Boolean = false,
        checkCancel: () -> Unit = {},
        onDeepScanProgress: (Float, String) -> Unit = { _, _ -> }
    ) {
        checkCancel()
        if (depth > 4 || !file.exists() || !file.isFile || baseOffset < 0L || baseOffset >= file.length()) return
        val clampedSize = minOf(regionSize, file.length() - baseOffset)
        if (clampedSize <= 0L) return

        fun addFsTarget(label: String, targetFile: File, targetOff: Long = 0L) {
            val k = "${targetFile.absolutePath}@$targetOff"
            if (seenFsKeys.add(k)) {
                resolvedFsTargets.add(FsTarget(label, targetFile, targetOff))
            }
        }

        val low = file.name.lowercase(Locale.US)
        val isZipHeader = !low.endsWith(".apk") && !low.endsWith(".jar") &&
            (low.endsWith(".zip") || MaxPartitionScanner.isZipAt(file, baseOffset))

        // 0. ZIP-контейнеры: распаковываем все незашифрованные записи и фиксируем зашифрованные
        if (isZipHeader && (baseOffset == 0L || depth > 0 || low.endsWith(".zip"))) {
            val zipEntries = runCatching {
                RandomAccessFile(file, "r").use { raf ->
                    ZipSectionReader.listEntries(raf, baseOffset, clampedSize)
                }
            }.getOrDefault(emptyList())
            val encCount = zipEntries.count { it.isEncrypted }
            val readableEntries = zipEntries.filter { !it.isEncrypted && it.uncompressedSize in 1L..512L * 1024L * 1024L }

            if (zipEntries.isEmpty() || (encCount > 0 && readableEntries.isEmpty())) {
                val isEnc = encCount > 0 || FirmwareEngine.looksEncryptedByName(file.name)
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "ZIP",
                        status = if (isEnc) "ENCRYPTED" else "UNREADABLE",
                        sizeBytes = clampedSize,
                        note = if (isEnc) {
                            "Зашифрованный ZIP-раздел (шифрованных записей: ${encCount.coerceAtLeast(1)})"
                        } else {
                            "ZIP-оглавление недоступно или пусто"
                        }
                    )
                )
                return
            }

            val unzipDir = File(probeDir, "unzip_${sanitizeSeg(displayPartName)}_${System.nanoTime()}").apply { mkdirs() }
            val buf = ByteArray(64 * 1024)
            var extractedCount = 0
            RandomAccessFile(file, "r").use { raf ->
                for (ze in readableEntries) {
                    checkCancel()
                    val safeRel = ze.fileName.replace('\\', '/').trimStart('/')
                        .split('/').filter { it.isNotBlank() && it != "." && it != ".." }.joinToString("/")
                    if (safeRel.isBlank()) continue
                    val outF = File(unzipDir, safeRel)
                    outF.parentFile?.mkdirs()
                    val ok = runCatching {
                        ZipSectionReader.openEntryInputStreamFromRaf(raf, baseOffset, clampedSize, ze) { inp ->
                            outF.outputStream().use { out ->
                                while (true) {
                                    val r = inp.read(buf)
                                    if (r <= 0) break
                                    out.write(buf, 0, r)
                                }
                            }
                        }
                        outF.exists() && outF.length() > 0L
                    }.getOrDefault(false)
                    if (!ok) continue
                    extractedCount++
                    val eLow = outF.name.lowercase(Locale.US)
                    if (eLow.endsWith(".apk") || eLow.endsWith(".jar")) {
                        classifyVirtualFile(
                            ref = VirtualItemRef.DiskFile(displayPartName, "/$safeRel", outF),
                            apkJarRefs = apkJarRefs,
                            xmlPermRefs = xmlPermRefs,
                            nativeLibRefs = nativeLibRefs,
                            initPropRefs = initPropRefs
                        )
                    } else if (eLow == "payload.bin" || eLow.endsWith(".img") || eLow.endsWith(".bin") ||
                        eLow.endsWith(".zip") || eLow.endsWith(".gz") || eLow.endsWith(".tgz") ||
                        eLow.endsWith(".tar") || eLow.endsWith(".cpio")
                    ) {
                        inspectCandidateContainer(
                            file = outF,
                            displayPartName = normalizePartitionName(outF.name),
                            probeDir = probeDir,
                            resolvedFsTargets = resolvedFsTargets,
                            seenFsKeys = seenFsKeys,
                            partitionStatuses = partitionStatuses,
                            initDaemonList = initDaemonList,
                            devNodeList = devNodeList,
                            propList = propList,
                            selinuxList = selinuxList,
                            apkJarRefs = apkJarRefs,
                            xmlPermRefs = xmlPermRefs,
                            nativeLibRefs = nativeLibRefs,
                            initPropRefs = initPropRefs,
                            depth = depth + 1,
                            checkCancel = checkCancel,
                            onDeepScanProgress = onDeepScanProgress
                        )
                    } else {
                        classifyVirtualFile(
                            ref = VirtualItemRef.DiskFile(displayPartName, "/$safeRel", outF),
                            apkJarRefs = apkJarRefs,
                            xmlPermRefs = xmlPermRefs,
                            nativeLibRefs = nativeLibRefs,
                            initPropRefs = initPropRefs
                        )
                    }
                }
            }
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "ZIP",
                    status = if (encCount > 0) "PARTIAL" else "SCANNED",
                    sizeBytes = clampedSize,
                    note = "Распаковано записей ZIP: $extractedCount" +
                        if (encCount > 0) " (зашифрованных пропущено: $encCount)" else ""
                )
            )
            return
        }

        // 1. GZIP (1F 8B 08) — устойчивая распаковка даже при нарезке с хвостом нулей/мусора
        if (MaxPartitionScanner.isGzipStreamAt(file, baseOffset)) {
            val gunzipOut = File(probeDir, "gunzip_${sanitizeSeg(displayPartName)}_${System.nanoTime()}.bin")
            val decompBytes = MaxPartitionScanner.decompressGzipResilient(
                gzipFile = file,
                outFile = gunzipOut,
                baseOffset = baseOffset,
                maxSourceBytes = clampedSize
            )
            if (decompBytes > 0L && gunzipOut.exists()) {
                val innerTag = detectShortContainerTag(gunzipOut)
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = if (baseOffset > 0L) "${file.name}@0x${baseOffset.toString(16)}" else file.name,
                        fsType = "GZIP->$innerTag",
                        status = "SCANNED",
                        sizeBytes = clampedSize,
                        note = "GZIP распакован ($decompBytes Б) → $innerTag"
                    )
                )
                inspectCandidateContainer(
                    file = gunzipOut,
                    displayPartName = "${displayPartName}_ungz",
                    probeDir = probeDir,
                    resolvedFsTargets = resolvedFsTargets,
                    seenFsKeys = seenFsKeys,
                    partitionStatuses = partitionStatuses,
                    initDaemonList = initDaemonList,
                    devNodeList = devNodeList,
                    propList = propList,
                    selinuxList = selinuxList,
                    apkJarRefs = apkJarRefs,
                    xmlPermRefs = xmlPermRefs,
                    nativeLibRefs = nativeLibRefs,
                    initPropRefs = initPropRefs,
                    depth = depth + 1,
                    checkCancel = checkCancel,
                    onDeepScanProgress = onDeepScanProgress
                )
            } else {
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "GZIP",
                        status = "UNREADABLE",
                        sizeBytes = clampedSize,
                        note = "Поток GZIP (0x1F8B08) повреждён или зашифрован — распаковка дала 0 Б"
                    )
                )
            }
            return
        }

        // 2. TAR ("ustar")
        if (MaxPartitionScanner.isTarFile(file, baseOffset)) {
            val tarDir = File(probeDir, "tar_${sanitizeSeg(displayPartName)}_${System.nanoTime()}").apply { mkdirs() }
            val entries = MaxPartitionScanner.extractTarArchiveToDir(
                tarFile = file,
                outDir = tarDir,
                baseOffset = baseOffset,
                maxSourceBytes = clampedSize
            )
            var extractedFiles = 0
            for ((rel, f) in entries) {
                checkCancel()
                if (f == null || !f.exists() || f.length() <= 0L) continue
                extractedFiles++
                val fLow = f.name.lowercase(Locale.US)
                if (fLow.endsWith(".img") || fLow.endsWith(".bin") || fLow.endsWith(".zip") ||
                    fLow.endsWith(".gz") || fLow.endsWith(".tar") || fLow == "payload.bin"
                ) {
                    inspectCandidateContainer(
                        file = f,
                        displayPartName = normalizePartitionName(f.name),
                        probeDir = probeDir,
                        resolvedFsTargets = resolvedFsTargets,
                        seenFsKeys = seenFsKeys,
                        partitionStatuses = partitionStatuses,
                        initDaemonList = initDaemonList,
                        devNodeList = devNodeList,
                        propList = propList,
                        selinuxList = selinuxList,
                        apkJarRefs = apkJarRefs,
                        xmlPermRefs = xmlPermRefs,
                        nativeLibRefs = nativeLibRefs,
                        initPropRefs = initPropRefs,
                        depth = depth + 1,
                        checkCancel = checkCancel,
                        onDeepScanProgress = onDeepScanProgress
                    )
                } else {
                    classifyVirtualFile(
                        ref = VirtualItemRef.DiskFile(displayPartName, rel, f),
                        apkJarRefs = apkJarRefs,
                        xmlPermRefs = xmlPermRefs,
                        nativeLibRefs = nativeLibRefs,
                        initPropRefs = initPropRefs
                    )
                }
            }
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "TAR",
                    status = if (extractedFiles > 0) "SCANNED" else "UNREADABLE",
                    sizeBytes = clampedSize,
                    note = "TAR-архив: извлечено файлов $extractedFiles из ${entries.size}"
                )
            )
            return
        }

        // 3. CPIO newc ("070701" / "070702")
        if (BootImgEngine.isCpioStreamFile(file, baseOffset)) {
            val cpioDir = File(probeDir, "cpio_${sanitizeSeg(displayPartName)}_${System.nanoTime()}").apply { mkdirs() }
            val entries = BootImgEngine.extractCpioArchiveToDir(file, cpioDir, baseOffset)
            var txtCount = 0
            for ((entry, f) in entries) {
                checkCancel()
                if (f == null || !f.exists() || f.length() <= 0L) continue
                val normRel = "/${entry.path.trimStart('/')}"
                if ((entry.isTextCandidate || entry.path.contains("contexts", ignoreCase = true)) && f.length() <= MAX_TEXT_CONFIG_BYTES) {
                    val txt = runCatching { f.readText(StandardCharsets.UTF_8) }.getOrDefault("")
                    if (txt.isNotBlank()) {
                        txtCount++
                        if (entry.path.contains("contexts", ignoreCase = true)) {
                            analyzePermissionOrSelinuxConfig(displayPartName, normRel, txt, emptySet(), emptySet())
                                ?.let { selinuxList.add(it) }
                        } else {
                            parseInitPropUeventText(displayPartName, normRel, txt, initDaemonList, devNodeList, propList)
                        }
                    }
                }
                classifyVirtualFile(
                    ref = VirtualItemRef.DiskFile(displayPartName, normRel, f),
                    apkJarRefs = apkJarRefs,
                    xmlPermRefs = xmlPermRefs,
                    nativeLibRefs = nativeLibRefs,
                    initPropRefs = initPropRefs
                )
            }
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "CPIO",
                    status = "SCANNED",
                    sizeBytes = clampedSize,
                    note = "CPIO ramdisk/архив: записей ${entries.size}, текстовых конфигов $txtCount"
                )
            )
            return
        }

        // 4. DESA контейнер (на offset 0 или вырезанном блоке)
        if (baseOffset == 0L && !skipTopLevelDesaIfSplit) {
            val desa = runCatching { FirmwareEngine.parseDesaInfoIfPresent(file) }.getOrNull()
            if (desa != null) {
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "DESA",
                        status = "SCANNED",
                        sizeBytes = clampedSize,
                        note = "Контейнер DESA v${desa.version}: секций ${desa.partCount}"
                    )
                )
                desa.entries.forEach { entry ->
                    checkCancel()
                    if (entry.offset < 0L || entry.size <= 0L || entry.offset >= file.length()) return@forEach
                    inspectCandidateContainer(
                        file = file,
                        displayPartName = entry.fileName.substringBeforeLast('.'),
                        probeDir = probeDir,
                        resolvedFsTargets = resolvedFsTargets,
                        seenFsKeys = seenFsKeys,
                        partitionStatuses = partitionStatuses,
                        initDaemonList = initDaemonList,
                        devNodeList = devNodeList,
                        propList = propList,
                        selinuxList = selinuxList,
                        apkJarRefs = apkJarRefs,
                        xmlPermRefs = xmlPermRefs,
                        nativeLibRefs = nativeLibRefs,
                        initPropRefs = initPropRefs,
                        baseOffset = entry.offset,
                        regionSize = minOf(entry.size, file.length() - entry.offset),
                        depth = depth + 1,
                        checkCancel = checkCancel,
                        onDeepScanProgress = onDeepScanProgress
                    )
                }
                return
            }
        }

        // 5. Android OTA CrAU payload.bin
        if (baseOffset == 0L && !skipTopLevelPayloadIfExtracted && PayloadEngine.isCrAuFile(file)) {
            val info = runCatching { PayloadEngine.parseManifestIfPresent(file) }.getOrNull()
            if (info != null && info.partitions.isNotEmpty()) {
                val pDir = File(probeDir, "payload_${System.nanoTime()}").apply { mkdirs() }
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "CRAU",
                        status = "SCANNED",
                        sizeBytes = clampedSize,
                        note = "Android OTA CrAU v${info.fileFormatVersion}: разделов ${info.partitions.size}"
                    )
                )
                info.partitions.forEach { p ->
                    checkCancel()
                    val outImg = File(pDir, p.imgFileName)
                    val ok = runCatching {
                        PayloadEngine.extractPartitionToFile(file, info.dataOffset, p, info.blockSize, outImg)
                        outImg.exists() && outImg.length() > 0L
                    }.getOrDefault(false)
                    if (ok) {
                        inspectCandidateContainer(
                            file = outImg,
                            displayPartName = p.name,
                            probeDir = probeDir,
                            resolvedFsTargets = resolvedFsTargets,
                            seenFsKeys = seenFsKeys,
                            partitionStatuses = partitionStatuses,
                            initDaemonList = initDaemonList,
                            devNodeList = devNodeList,
                            propList = propList,
                            selinuxList = selinuxList,
                            apkJarRefs = apkJarRefs,
                            xmlPermRefs = xmlPermRefs,
                            nativeLibRefs = nativeLibRefs,
                            initPropRefs = initPropRefs,
                            depth = depth + 1,
                            checkCancel = checkCancel,
                            onDeepScanProgress = onDeepScanProgress
                        )
                    }
                }
                return
            }
        }

        // 6. Android Sparse -> raw
        val isSparseAtOffset = if (baseOffset == 0L) {
            Ext4Engine.isSparseImage(file)
        } else {
            clampedSize >= 28L && hasSparseMagicAt(file, baseOffset)
        }
        if (isSparseAtOffset) {
            val sparseSource = if (baseOffset == 0L) {
                file
            } else {
                File(probeDir, "sparse_slice_${sanitizeSeg(displayPartName)}_${System.nanoTime()}.img").also { sl ->
                    copyFileSlice(file, baseOffset, minOf(clampedSize, 1024L * 1024L * 1024L), sl)
                }
            }
            val rawOut = File(probeDir, "unsparse_${sanitizeSeg(displayPartName)}_${System.nanoTime()}.img")
            val written = MaxPartitionScanner.unsparseToTempFile(sparseSource, rawOut)
            if (sparseSource != file && sparseSource.exists()) runCatching { sparseSource.delete() }
            if (written == null || written <= 0L || !rawOut.exists()) {
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "SPARSE",
                        status = "UNEXTRACTED",
                        sizeBytes = clampedSize,
                        note = "Не удалось преобразовать Android Sparse-образ в raw"
                    )
                )
                return
            }
            if (MaxPartitionScanner.isSuperImage(rawOut)) {
                inspectSuperContainer(rawOut, displayPartName, 0L, probeDir, ::addFsTarget, partitionStatuses)
            } else {
                addFsTarget(displayPartName, rawOut, 0L)
            }
            return
        }

        // 7. Android Dynamic Partitions super.img
        if (MaxPartitionScanner.isSuperImage(file, baseOffset)) {
            inspectSuperContainer(file, displayPartName, baseOffset, probeDir, ::addFsTarget, partitionStatuses)
            return
        }

        // 8. Raw EXT4 or EROFS (без копирования на диск — напрямую через baseOffset!)
        if (runCatching { Ext4Engine.isExt4Image(file, baseOffset) }.getOrDefault(false) ||
            MaxPartitionScanner.isErofsImage(file, baseOffset)
        ) {
            addFsTarget(displayPartName, file, baseOffset)
            return
        }

        // 9. Android Boot Image (ANDROID!)
        if (runCatching { BootImgEngine.isBootImage(file, baseOffset) }.getOrDefault(false)) {
            val hdr = runCatching { BootImgEngine.parseHeader(file, baseOffset) }.getOrNull()
            if (hdr == null) {
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "BOOT",
                        status = "UNREADABLE",
                        sizeBytes = clampedSize,
                        note = "Повреждённый заголовок ANDROID! boot.img"
                    )
                )
                return
            }
            val entries = runCatching { BootImgEngine.listRamdiskCpioEntries(file, hdr) }.getOrNull()
            if (entries == null) {
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "BOOT",
                        status = "PARTIAL",
                        sizeBytes = clampedSize,
                        note = "Boot v${hdr.headerVersion} (cmdline: ${hdr.cmdline}); ramdisk отсутствует или не GZIP/CPIO"
                    )
                )
                return
            }
            var inspectedCount = 0
            for (e in entries) {
                if (!e.isTextCandidate && !e.path.contains("contexts", ignoreCase = true)) continue
                val text = runCatching { BootImgEngine.readRamdiskTextEntry(file, hdr, e.path).first }
                    .getOrNull().orEmpty()
                if (text.isBlank()) continue
                inspectedCount++
                if (e.path.contains("contexts", ignoreCase = true)) {
                    analyzePermissionOrSelinuxConfig(
                        partition = displayPartName,
                        path = "/ramdisk/${e.path}",
                        content = text,
                        targetPackages = emptySet(),
                        targetSharedUids = emptySet()
                    )?.let { selinuxList.add(it) }
                } else {
                    parseInitPropUeventText(
                        partition = displayPartName,
                        filePath = "/ramdisk/${e.path}",
                        content = text,
                        initDaemonsOut = initDaemonList,
                        devNodesOut = devNodeList,
                        propsOut = propList
                    )
                }
            }
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "BOOT",
                    status = "SCANNED",
                    sizeBytes = clampedSize,
                    note = "Ramdisk CPIO записей: ${entries.size}, текстовых конфигов init/sepolicy: $inspectedCount"
                )
            )
            return
        }

        // 10. DTB / DTBO
        if (MaxPartitionScanner.isDtbOrDtboAt(file, baseOffset)) {
            val dtbSource = if (baseOffset == 0L) {
                file
            } else {
                File(probeDir, "dtb_slice_${sanitizeSeg(displayPartName)}_${System.nanoTime()}.dtb").also { sl ->
                    copyFileSlice(file, baseOffset, minOf(clampedSize, 16L * 1024L * 1024L), sl)
                }
            }
            val dtbStrings = MaxPartitionScanner.scanDtbAutomotiveStrings(dtbSource, NATIVE_DRIVER_KEYWORDS)
            dtbStrings.forEach { s ->
                DEV_NODE_REGEX.findAll(s).forEach { m ->
                    val node = m.groupValues[1]
                    devNodeList.add(
                        MaxDevNodeFinding(
                            deviceNode = node,
                            partition = displayPartName,
                            sourceFile = file.name,
                            subsystem = classifyDriverSubsystem(node),
                            contextLine = s
                        )
                    )
                }
            }
            if (dtbSource != file && dtbSource.exists()) runCatching { dtbSource.delete() }
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "DTB/DTBO",
                    status = "SCANNED",
                    sizeBytes = clampedSize,
                    note = "Извлечено аппаратных/DeviceTree-строк: ${dtbStrings.size}"
                )
            )
            return
        }

        // 11. GPT-таблица разделов (EFI PART) внутри неразрезанного образа
        val gptParts = if (clampedSize >= 4096L) MaxPartitionScanner.parseGptPartitions(file, baseOffset) else emptyList()
        if (gptParts.isNotEmpty()) {
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = "GPT",
                    status = "SCANNED",
                    sizeBytes = clampedSize,
                    note = "Таблица GPT: ${gptParts.size} разделов (${gptParts.take(10).joinToString(", ") { it.name }})"
                )
            )
            gptParts.forEach { gp ->
                checkCancel()
                inspectCandidateContainer(
                    file = file,
                    displayPartName = gp.name,
                    probeDir = probeDir,
                    resolvedFsTargets = resolvedFsTargets,
                    seenFsKeys = seenFsKeys,
                    partitionStatuses = partitionStatuses,
                    initDaemonList = initDaemonList,
                    devNodeList = devNodeList,
                    propList = propList,
                    selinuxList = selinuxList,
                    apkJarRefs = apkJarRefs,
                    xmlPermRefs = xmlPermRefs,
                    nativeLibRefs = nativeLibRefs,
                    initPropRefs = initPropRefs,
                    baseOffset = gp.offsetBytes,
                    regionSize = gp.sizeBytes,
                    depth = depth + 1,
                    checkCancel = checkCancel,
                    onDeepScanProgress = onDeepScanProgress
                )
            }
            return
        }

        // 12. Прямое сканирование ELF / QNX / SquashFS / VNDRBOOT (например, после распаковки GZIP)
        val shortTag = detectShortContainerTagAt(file, baseOffset)
        var binaryScannedAtStep12 = false
        if (shortTag in setOf("ELF", "QNX", "SQUASHFS", "VNDRBOOT")) {
            val sigSummary = MaxPartitionScanner.scanBinaryAutomotiveSignals(
                file = file,
                baseOffset = baseOffset,
                maxScanBytes = minOf(clampedSize, 48L * 1024L * 1024L),
                keywords = LONG_AUTO_KEYWORDS + NATIVE_DRIVER_KEYWORDS
            )
            appendBinaryAutoSignals(
                partName = displayPartName,
                sourceName = file.name,
                summary = sigSummary,
                initDaemonList = initDaemonList,
                devNodeList = devNodeList,
                propList = propList
            )
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = file.name,
                    fsType = shortTag,
                    status = "SCANNED",
                    sizeBytes = clampedSize,
                    note = "Бинарный блок $shortTag: /dev=${sigSummary.devNodes.size}, свойств=${sigSummary.props.size}, авто-строк=${sigSummary.matchedKeywords.size}"
                )
            )
            binaryScannedAtStep12 = true
            if (clampedSize < 65536L || baseOffset != 0L || depth > 1) return
        }

        // 13. Глубокий карвинг по всему композитному файлу (> 64 КБ) для original.bin, header.bin и распакованных _ungz
        if (depth <= 1 && clampedSize >= 65536L && baseOffset == 0L) {
            val carvedRegions = MaxPartitionScanner.carveCompositeContainerRegions(
                file = file,
                existingGzipOffsets = existingGzipOffsets,
                onProgress = onDeepScanProgress
            ).let { list ->
                if (binaryScannedAtStep12) {
                    // Сам внешний ELF/QNX/SquashFS уже учтён в шаге 12 — не дублируем offset 0
                    list.filter { it.offsetBytes > 0L }
                } else {
                    list
                }
            }
            if (carvedRegions.isNotEmpty()) {
                var fsCount = 0
                var subContainerCount = 0
                var rawBinCount = 0
                carvedRegions.forEach { reg ->
                    checkCancel()
                    when (reg.kind) {
                        MaxPartitionScanner.CarvedKind.EXT4,
                        MaxPartitionScanner.CarvedKind.EROFS -> {
                            addFsTarget(reg.label, file, reg.offsetBytes)
                            fsCount++
                        }
                        MaxPartitionScanner.CarvedKind.SPARSE,
                        MaxPartitionScanner.CarvedKind.SUPER,
                        MaxPartitionScanner.CarvedKind.ANDROID_BOOT,
                        MaxPartitionScanner.CarvedKind.DTB,
                        MaxPartitionScanner.CarvedKind.DTBO,
                        MaxPartitionScanner.CarvedKind.GZIP,
                        MaxPartitionScanner.CarvedKind.TAR,
                        MaxPartitionScanner.CarvedKind.CPIO -> {
                            subContainerCount++
                            inspectCandidateContainer(
                                file = file,
                                displayPartName = reg.label,
                                probeDir = probeDir,
                                resolvedFsTargets = resolvedFsTargets,
                                seenFsKeys = seenFsKeys,
                                partitionStatuses = partitionStatuses,
                                initDaemonList = initDaemonList,
                                devNodeList = devNodeList,
                                propList = propList,
                                selinuxList = selinuxList,
                                apkJarRefs = apkJarRefs,
                                xmlPermRefs = xmlPermRefs,
                                nativeLibRefs = nativeLibRefs,
                                initPropRefs = initPropRefs,
                                baseOffset = reg.offsetBytes,
                                regionSize = minOf(reg.estimatedSizeBytes, file.length() - reg.offsetBytes),
                                depth = depth + 1,
                                checkCancel = checkCancel,
                                onDeepScanProgress = onDeepScanProgress
                            )
                        }
                        MaxPartitionScanner.CarvedKind.ZIP_APK -> {
                            val carvedZip = File(probeDir, "carved_${sanitizeSeg(reg.label)}_${System.nanoTime()}.zip")
                            val carvedOk = if (reg.hasExactBounds && reg.estimatedSizeBytes in 22L..MAX_FILE_READ_BYTES) {
                                copyFileSlice(file, reg.offsetBytes, reg.estimatedSizeBytes, carvedZip)
                                carvedZip.exists() && carvedZip.length() > 22L
                            } else {
                                extractEmbeddedZipStream(file, reg.offsetBytes, carvedZip)
                            }
                            if (carvedOk) {
                                subContainerCount++
                                if (readZipEntrySmallBytes(carvedZip, "AndroidManifest.xml", 128 * 1024) != null) {
                                    apkJarRefs.add(VirtualItemRef.DiskFile(displayPartName, "/${reg.label}.apk", carvedZip))
                                } else {
                                    inspectCandidateContainer(
                                        file = carvedZip,
                                        displayPartName = reg.label,
                                        probeDir = probeDir,
                                        resolvedFsTargets = resolvedFsTargets,
                                        seenFsKeys = seenFsKeys,
                                        partitionStatuses = partitionStatuses,
                                        initDaemonList = initDaemonList,
                                        devNodeList = devNodeList,
                                        propList = propList,
                                        selinuxList = selinuxList,
                                        apkJarRefs = apkJarRefs,
                                        xmlPermRefs = xmlPermRefs,
                                        nativeLibRefs = nativeLibRefs,
                                        initPropRefs = initPropRefs,
                                        depth = depth + 1,
                                        checkCancel = checkCancel,
                                        onDeepScanProgress = onDeepScanProgress
                                    )
                                }
                            } else if (carvedZip.exists()) {
                                runCatching { carvedZip.delete() }
                            }
                        }
                        MaxPartitionScanner.CarvedKind.DESA -> {
                            // Если внутри композитного файла DESA со сдвигом (например за OEM-заголовком)
                            val desaSlice = File(probeDir, "desa_${reg.offsetBytes.toString(16)}.bin")
                            if (reg.offsetBytes > 0L && reg.estimatedSizeBytes <= 768L * 1024L * 1024L) {
                                copyFileSlice(file, reg.offsetBytes, minOf(reg.estimatedSizeBytes, file.length() - reg.offsetBytes), desaSlice)
                                if (desaSlice.exists() && FirmwareEngine.parseDesaInfoIfPresent(desaSlice) != null) {
                                    subContainerCount++
                                    inspectCandidateContainer(
                                        file = desaSlice,
                                        displayPartName = reg.label,
                                        probeDir = probeDir,
                                        resolvedFsTargets = resolvedFsTargets,
                                        seenFsKeys = seenFsKeys,
                                        partitionStatuses = partitionStatuses,
                                        initDaemonList = initDaemonList,
                                        devNodeList = devNodeList,
                                        propList = propList,
                                        selinuxList = selinuxList,
                                        apkJarRefs = apkJarRefs,
                                        xmlPermRefs = xmlPermRefs,
                                        nativeLibRefs = nativeLibRefs,
                                        initPropRefs = initPropRefs,
                                        depth = depth + 1,
                                        checkCancel = checkCancel,
                                        onDeepScanProgress = onDeepScanProgress
                                    )
                                }
                            }
                        }
                        MaxPartitionScanner.CarvedKind.CRAU -> {
                            val paySlice = File(probeDir, "payload_${reg.offsetBytes.toString(16)}.bin")
                            if (reg.offsetBytes > 0L) {
                                copyFileSlice(file, reg.offsetBytes, minOf(reg.estimatedSizeBytes, file.length() - reg.offsetBytes), paySlice)
                                if (paySlice.exists() && PayloadEngine.isCrAuFile(paySlice)) {
                                    subContainerCount++
                                    inspectCandidateContainer(
                                        file = paySlice,
                                        displayPartName = reg.label,
                                        probeDir = probeDir,
                                        resolvedFsTargets = resolvedFsTargets,
                                        seenFsKeys = seenFsKeys,
                                        partitionStatuses = partitionStatuses,
                                        initDaemonList = initDaemonList,
                                        devNodeList = devNodeList,
                                        propList = propList,
                                        selinuxList = selinuxList,
                                        apkJarRefs = apkJarRefs,
                                        xmlPermRefs = xmlPermRefs,
                                        nativeLibRefs = nativeLibRefs,
                                        initPropRefs = initPropRefs,
                                        depth = depth + 1,
                                        checkCancel = checkCancel,
                                        onDeepScanProgress = onDeepScanProgress
                                    )
                                }
                            }
                        }
                        MaxPartitionScanner.CarvedKind.ELF,
                        MaxPartitionScanner.CarvedKind.QNX_IFS,
                        MaxPartitionScanner.CarvedKind.SQUASHFS,
                        MaxPartitionScanner.CarvedKind.VNDRBOOT -> {
                            rawBinCount++
                            val sigSummary = MaxPartitionScanner.scanBinaryAutomotiveSignals(
                                file = file,
                                baseOffset = reg.offsetBytes,
                                maxScanBytes = minOf(reg.estimatedSizeBytes, 24L * 1024L * 1024L),
                                keywords = LONG_AUTO_KEYWORDS + NATIVE_DRIVER_KEYWORDS
                            )
                            appendBinaryAutoSignals(
                                partName = reg.label,
                                sourceName = "${file.name}@0x${reg.offsetBytes.toString(16)}",
                                summary = sigSummary,
                                initDaemonList = initDaemonList,
                                devNodeList = devNodeList,
                                propList = propList
                            )
                        }
                    }
                }
                val previewTags = carvedRegions.take(6).joinToString(", ") {
                    "${it.kind.name}@0x${it.offsetBytes.toString(16)}"
                }
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "COMPOSITE",
                        status = if (fsCount > 0 || subContainerCount > 0) "SCANNED" else "PARTIAL",
                        sizeBytes = clampedSize,
                        note = "Найдено встроенных объектов: ${carvedRegions.size} (ФС=$fsCount, контейнеров=$subContainerCount, ELF/QNX/SquashFS=$rawBinCount): $previewTags"
                    )
                )
                return
            }
            if (binaryScannedAtStep12) return
        }

        // 14. Если даже после полного сканирования ничего не найдено — проверяем текстовые авто-строки (не зашифрован ли только заголовок)
        if (clampedSize >= 65536L) {
            val sigSummary = MaxPartitionScanner.scanBinaryAutomotiveSignals(
                file = file,
                baseOffset = baseOffset,
                maxScanBytes = minOf(clampedSize, 16L * 1024L * 1024L),
                keywords = LONG_AUTO_KEYWORDS + NATIVE_DRIVER_KEYWORDS
            )
            if (sigSummary.devNodes.isNotEmpty() || sigSummary.props.isNotEmpty() ||
                sigSummary.initCommands.isNotEmpty() || sigSummary.matchedKeywords.size >= 3
            ) {
                appendBinaryAutoSignals(
                    partName = displayPartName,
                    sourceName = file.name,
                    summary = sigSummary,
                    initDaemonList = initDaemonList,
                    devNodeList = devNodeList,
                    propList = propList
                )
                partitionStatuses.add(
                    MaxPartitionStatus(
                        partitionName = displayPartName,
                        sourcePath = file.name,
                        fsType = "RAW_AUTO",
                        status = "PARTIAL",
                        sizeBytes = clampedSize,
                        note = "Сырой образ (без EXT4/Boot): /dev=${sigSummary.devNodes.size}, свойств=${sigSummary.props.size}, авто-маркеров=${sigSummary.matchedKeywords.size}"
                    )
                )
                return
            }
        }

        // 15. Всё остальное — подтверждённо зашифрованный или неизвестный бинарный блок
        val reason = FirmwareEngine.classifyUnopenableAsExt4OrBootReason(file)
            ?: "Неизвестный бинарный образ (${file.name})"
        val status = when {
            reason.contains("зашифров", ignoreCase = true) -> "ENCRYPTED"
            reason.contains("нераспаков", ignoreCase = true) ||
                reason.contains("контейнер", ignoreCase = true) -> "UNEXTRACTED"
            else -> "UNREADABLE"
        }
        val fsTag = when {
            reason.contains("DESA") -> "DESA"
            reason.contains("CrAU") -> "PAYLOAD"
            reason.contains("QNX") -> "QNX"
            reason.contains("VNDRBOOT") -> "VENDOR_BOOT"
            else -> "BIN"
        }
        val extraCheckNote = if (clampedSize >= 65536L && status == "ENCRYPTED") {
            "$reason (проверено глубоким карвингом: вложенные EXT4/EROFS/Boot/GZIP/ZIP/TAR/CPIO/GPT не обнаружены)"
        } else {
            reason
        }
        partitionStatuses.add(
            MaxPartitionStatus(
                partitionName = displayPartName,
                sourcePath = file.name,
                fsType = fsTag,
                status = status,
                sizeBytes = clampedSize,
                note = extraCheckNote
            )
        )
    }

    private fun inspectSuperContainer(
        superFile: File,
        displayPartName: String,
        baseOffset: Long = 0L,
        probeDir: File,
        addFsTarget: (String, File, Long) -> Unit,
        partitionStatuses: MutableList<MaxPartitionStatus>
    ) {
        val extents = MaxPartitionScanner.parseSuperPartitions(superFile, baseOffset)
        if (extents.isEmpty()) {
            partitionStatuses.add(
                MaxPartitionStatus(
                    partitionName = displayPartName,
                    sourcePath = superFile.name,
                    fsType = "SUPER",
                    status = "UNEXTRACTED",
                    sizeBytes = superFile.length(),
                    note = "Android super.img обнаружен, но LP-экстенты не извлечены"
                )
            )
            return
        }
        partitionStatuses.add(
            MaxPartitionStatus(
                partitionName = displayPartName,
                sourcePath = superFile.name,
                fsType = "SUPER",
                status = "SCANNED",
                sizeBytes = superFile.length(),
                note = "Динамических разделов в LP-таблице: ${extents.size} (${extents.joinToString(", ") { it.name }})"
            )
        )
        extents.forEach { ext ->
            if (Ext4Engine.isExt4Image(superFile, ext.offsetBytes) ||
                MaxPartitionScanner.isErofsImage(superFile, ext.offsetBytes)
            ) {
                addFsTarget(ext.name, superFile, ext.offsetBytes)
            } else {
                val sliceFile = File(probeDir, "super_${ext.name}_${System.nanoTime()}.img")
                if (MaxPartitionScanner.sliceSuperPartitionToTempFile(superFile, ext, sliceFile)) {
                    addFsTarget(ext.name, sliceFile, 0L)
                } else {
                    partitionStatuses.add(
                        MaxPartitionStatus(
                            partitionName = ext.name,
                            sourcePath = "${superFile.name}:${ext.name}",
                            fsType = "SUPER_SLICE",
                            status = "UNEXTRACTED",
                            sizeBytes = ext.sizeBytes,
                            note = "Не удалось вырезать динамический раздел ${ext.name} (размер ${ext.sizeBytes} Б)"
                        )
                    )
                }
            }
        }
    }

    private fun appendBinaryAutoSignals(
        partName: String,
        sourceName: String,
        summary: MaxPartitionScanner.BinaryAutoSignalSummary,
        initDaemonList: MutableList<MaxInitDaemonFinding>,
        devNodeList: MutableList<MaxDevNodeFinding>,
        propList: MutableList<MaxPropFinding>
    ) {
        summary.devNodes.forEach { node ->
            devNodeList.add(
                MaxDevNodeFinding(
                    deviceNode = node,
                    partition = partName,
                    sourceFile = sourceName,
                    subsystem = classifyDriverSubsystem(node),
                    contextLine = "Найден узел в $sourceName"
                )
            )
        }
        summary.props.forEach { (k, v) ->
            propList.add(MaxPropFinding(key = k, value = v, partition = partName, sourceFile = sourceName))
        }
        summary.initCommands.forEach { cmd ->
            val parts = cmd.split(Regex("\\s+"))
            if (parts.size >= 3) {
                initDaemonList.add(
                    MaxInitDaemonFinding(
                        serviceName = parts[1],
                        binaryPath = parts[2],
                        partition = partName,
                        sourceFile = sourceName,
                        userGroup = "raw",
                        seclabel = null,
                        argsLine = parts.drop(3).joinToString(" ")
                    )
                )
            }
        }
    }

    private fun extractOffsetsFromSplitNames(files: List<File>): Set<Long> {
        val hexRegex = Regex("_0x([0-9a-fA-F]+)(?:\\.[a-zA-Z0-9]+)?$")
        val out = HashSet<Long>()
        files.forEach { f ->
            if (f.name.lowercase(Locale.US).contains("gzip")) {
                val m = hexRegex.find(f.name)
                m?.groupValues?.getOrNull(1)?.toLongOrNull(16)?.let { out.add(it) }
            }
        }
        return out
    }

    private fun hasSparseMagicAt(file: File, baseOffset: Long): Boolean {
        if (baseOffset < 0L || file.length() < baseOffset + 28L) return false
        return runCatching {
            val h = ByteArray(4)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(h)
            }
            (h[0].toInt() and 0xFF) == 0x3A &&
                (h[1].toInt() and 0xFF) == 0xFF &&
                (h[2].toInt() and 0xFF) == 0x26 &&
                (h[3].toInt() and 0xFF) == 0xED
        }.getOrDefault(false)
    }

    private fun copyFileSlice(src: File, offset: Long, length: Long, dest: File) {
        if (offset < 0L || length <= 0L || offset >= src.length()) return
        val clamped = minOf(length, src.length() - offset)
        dest.parentFile?.mkdirs()
        val buf = ByteArray(64 * 1024)
        RandomAccessFile(src, "r").use { raf ->
            raf.seek(offset)
            dest.outputStream().use { out ->
                var rem = clamped
                while (rem > 0L) {
                    val r = raf.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                    if (r <= 0) break
                    out.write(buf, 0, r)
                    rem -= r.toLong()
                }
            }
        }
    }

    private fun extractEmbeddedZipStream(src: File, offset: Long, destZip: File): Boolean {
        if (offset < 0L || offset >= src.length()) return false
        destZip.parentFile?.mkdirs()
        if (destZip.exists()) destZip.delete()
        val maxScan = minOf(src.length() - offset, 256L * 1024L * 1024L)
        var entriesWritten = 0
        val buf = ByteArray(64 * 1024)
        return runCatching {
            RandomAccessFile(src, "r").use { raf ->
                raf.seek(offset)
                val bounded = object : java.io.InputStream() {
                    var rem = maxScan
                    override fun read(): Int {
                        if (rem <= 0L) return -1
                        val b = raf.read()
                        if (b >= 0) rem--
                        return b
                    }
                    override fun read(b: ByteArray, off: Int, len: Int): Int {
                        if (rem <= 0L) return -1
                        val r = raf.read(b, off, minOf(len.toLong(), rem).toInt())
                        if (r > 0) rem -= r.toLong()
                        return r
                    }
                }.buffered(64 * 1024)
                ZipArchiveInputStream(bounded, StandardCharsets.UTF_8.name(), true, true).use { zis ->
                    ZipOutputStream(destZip.outputStream().buffered()).use { zos ->
                        while (entriesWritten < 8000) {
                            val ze = try {
                                zis.nextEntry
                            } catch (e: Exception) {
                                if (entriesWritten > 0) null else throw e
                            } ?: break
                            if (ze.isDirectory || ze.name.isNullOrBlank()) {
                                continue
                            }
                            zos.putNextEntry(ZipEntry(ze.name))
                            while (true) {
                                val r = try {
                                    zis.read(buf)
                                } catch (_: Exception) {
                                    -1
                                }
                                if (r <= 0) break
                                zos.write(buf, 0, r)
                            }
                            zos.closeEntry()
                            entriesWritten++
                        }
                    }
                }
            }
            entriesWritten > 0 && destZip.exists() && destZip.length() > 22L
        }.getOrDefault(false)
    }

    private fun detectShortContainerTag(file: File): String = detectShortContainerTagAt(file, 0L)

    private fun detectShortContainerTagAt(file: File, baseOffset: Long): String {
        if (!file.exists() || baseOffset < 0L || file.length() <= baseOffset + 4L) return "BIN"
        return when {
            MaxPartitionScanner.isTarFile(file, baseOffset) -> "TAR"
            BootImgEngine.isCpioStreamFile(file, baseOffset) -> "CPIO"
            Ext4Engine.isExt4Image(file, baseOffset) -> "EXT4"
            MaxPartitionScanner.isErofsImage(file, baseOffset) -> "EROFS"
            BootImgEngine.isBootImage(file, baseOffset) -> "BOOT"
            hasSparseMagicAt(file, baseOffset) -> "SPARSE"
            MaxPartitionScanner.isSuperImage(file, baseOffset) -> "SUPER"
            MaxPartitionScanner.isDtbOrDtboAt(file, baseOffset) -> "DTB"
            MaxPartitionScanner.isZipAt(file, baseOffset) -> "ZIP"
            else -> runCatching {
                val h = ByteArray(8)
                RandomAccessFile(file, "r").use { raf ->
                    raf.seek(baseOffset)
                    raf.read(h)
                }
                val b0 = h[0].toInt() and 0xFF
                val b1 = h[1].toInt() and 0xFF
                val b2 = h[2].toInt() and 0xFF
                val b3 = h[3].toInt() and 0xFF
                when {
                    b0 == 0x7F && b1 == 'E'.code && b2 == 'L'.code && b3 == 'F'.code -> "ELF"
                    (b0 == 'h'.code && b1 == 's'.code && b2 == 'q'.code && b3 == 's'.code) ||
                        (b0 == 's'.code && b1 == 'q'.code && b2 == 's'.code && b3 == 'h'.code) -> "SQUASHFS"
                    (b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00) ||
                        (b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB) -> "QNX"
                    String(h, StandardCharsets.US_ASCII) == "VNDRBOOT" -> "VNDRBOOT"
                    else -> "BIN"
                }
            }.getOrDefault("BIN")
        }
    }

    // ==================== File Classification ====================

    private fun classifyVirtualFile(
        ref: VirtualItemRef,
        apkJarRefs: MutableList<VirtualItemRef>,
        xmlPermRefs: MutableList<VirtualItemRef>,
        nativeLibRefs: MutableList<VirtualItemRef>,
        initPropRefs: MutableList<VirtualItemRef>
    ) {
        val normPath = ref.path.lowercase(Locale.US)
        val fileName = normPath.substringAfterLast('/')

        if (fileName.endsWith(".apk") || fileName.endsWith(".apk.bak") || fileName.endsWith(".jar")) {
            apkJarRefs.add(ref)
            return
        }

        if (normPath.contains("etc/permissions/") ||
            normPath.contains("etc/default-permissions/") ||
            normPath.contains("etc/sysconfig/") ||
            normPath.contains("etc/selinux/") ||
            fileName == "seapp_contexts" ||
            fileName == "file_contexts" ||
            fileName == "service_contexts" ||
            fileName == "hwservice_contexts" ||
            fileName == "property_contexts"
        ) {
            if (!isStockLocalizationPath(normPath)) {
                xmlPermRefs.add(ref)
            }
            return
        }

        if (fileName.endsWith(".ko") ||
            (fileName.endsWith(".so") &&
                (normPath.contains("/lib/") || normPath.contains("/lib64/") || normPath.contains("lib/"))) ||
            (normPath.contains("/bin/hw/") && !fileName.endsWith(".sh"))
        ) {
            nativeLibRefs.add(ref)
            return
        }

        if ((fileName.startsWith("init") && fileName.endsWith(".rc")) ||
            (fileName.startsWith("ueventd") && fileName.endsWith(".rc")) ||
            fileName.startsWith("fstab") ||
            fileName.endsWith(".prop") ||
            fileName.endsWith(".rc")
        ) {
            initPropRefs.add(ref)
        }
    }

    // ==================== Matchers (Blocks A, B, C) ====================

    fun matchVagAutoKeywords(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val low = text.lowercase(Locale.US)
        if (low.contains("theme_park") || low.contains("national_park") ||
            low.contains("cannot") || low.contains("sdcard")
        ) {
            // Быстрый пропуск заведомо шумовых строк, если нет явных длинных авто-маркеров
            if (LONG_AUTO_KEYWORDS.none { low.contains(it) }) return emptyList()
        }
        val hits = LinkedHashSet<String>()
        for (kw in LONG_AUTO_KEYWORDS) {
            if (low.contains(kw)) hits.add(kw)
        }

        // Разбиваем по разделителям и CamelCase границам (чтобы поймать EBOGeneralcarservice, CarService, VwApp, CanBus)
        val rawTokens = text.split('.', '/', '_', '-', ' ', ':', ';', '(', ')', '$')
            .filter { it.isNotEmpty() }
        val splitTokens = LinkedHashSet<String>()
        rawTokens.forEach { tok ->
            splitTokens.add(tok.lowercase(Locale.US))
            // CamelCase разбиение
            var start = 0
            for (i in 1 until tok.length) {
                if (tok[i].isUpperCase() && tok[i - 1].isLowerCase()) {
                    splitTokens.add(tok.substring(start, i).lowercase(Locale.US))
                    start = i
                }
            }
            if (start < tok.length) {
                splitTokens.add(tok.substring(start).lowercase(Locale.US))
            }
        }
        for (sk in SHORT_WORD_KEYWORDS) {
            if (sk in splitTokens) hits.add(sk)
        }
        return hits.toList()
    }

    private fun matchNativeDriverKeywords(textLower: String): List<String> {
        val tokens = textLower.split('/', '.', '_', '-', ' ')
            .filter { it.isNotEmpty() }
            .toSet()
        val hits = LinkedHashSet<String>()
        for (kw in NATIVE_DRIVER_KEYWORDS) {
            when {
                kw.length <= 3 -> if (kw in tokens || textLower.contains("lib$kw")) hits.add(kw)
                else -> if (textLower.contains(kw)) hits.add(kw)
            }
        }
        return hits.toList()
    }

    private fun classifyDriverSubsystem(text: String): String {
        val low = text.lowercase(Locale.US)
        return when {
            low.contains("can") || low.contains("mcu") || low.contains("vehicle") || low.contains("vhal") -> "CAN/MCU/VHAL"
            low.contains("cam") || low.contains("rvc") || low.contains("avm") || low.contains("video") || low.contains("360") -> "Camera/Video"
            low.contains("uart") || low.contains("tty") || low.contains("spi") || low.contains("i2c") || low.contains("serial") || low.contains("usb") || low.contains("hid") -> "UART/SPI/I2C/USB"
            low.contains("audio") || low.contains("alsa") || low.contains("tuner") || low.contains("radio") -> "Audio/Tuner"
            low.contains("/hw/") || low.contains("hidl") -> "HAL"
            else -> "VAG/OEM"
        }
    }

    private fun buildCertificateGroups(apps: List<MaxAppFinding>): List<MaxCertGroup> {
        data class Acc(
            val cert: ApkCertificateInfo,
            val pkgs: LinkedHashSet<String> = LinkedHashSet()
        )
        val bySha = LinkedHashMap<String, Acc>()
        apps.forEach { app ->
            app.certificates.forEach { cert ->
                val acc = bySha.getOrPut(cert.sha256) { Acc(cert) }
                acc.pkgs.add(app.packageName)
            }
        }
        return bySha.values
            .map { acc ->
                val hint = inferKeyRoleHint(acc.cert.subject, acc.cert.issuer, acc.pkgs)
                MaxCertGroup(
                    sha256 = acc.cert.sha256,
                    sha1 = acc.cert.sha1,
                    subject = acc.cert.subject,
                    issuer = acc.cert.issuer,
                    serialNumberHex = acc.cert.serialNumberHex,
                    notBeforeIso = acc.cert.notBeforeIso,
                    notAfterIso = acc.cert.notAfterIso,
                    scheme = acc.cert.scheme,
                    keyRoleHint = hint,
                    packages = acc.pkgs.toList().sorted()
                )
            }
            .sortedByDescending { it.packages.size }
    }

    private fun inferKeyRoleHint(subject: String, issuer: String, pkgs: Set<String>): String {
        val low = "$subject $issuer ${pkgs.joinToString(" ")}".lowercase(Locale.US)
        return when {
            low.contains("desaysv") || low.contains("desay") -> "Ключ OEM DesaySV"
            low.contains("ebo") -> "Ключ EBO / Авто-HMI"
            low.contains("volkswagen") || low.contains("vag") -> "Ключ VAG / VW"
            low.contains("aosp") || low.contains("android") -> "AOSP / Platform ключ"
            else -> "Подпись OEM/партнёра (${pkgs.size} прил.)"
        }
    }

    internal fun analyzePermissionOrSelinuxConfig(
        partition: String,
        path: String,
        content: String,
        targetPackages: Set<String>,
        targetSharedUids: Set<String>
    ): MaxXmlPrivilegeFinding? {
        val lowPath = path.lowercase(Locale.US)
        val category = when {
            lowPath.contains("selinux") || lowPath.endsWith("_contexts") -> "SELINUX"
            lowPath.contains("default-permissions") -> "DEFAULT_PERMS"
            lowPath.contains("sysconfig") -> "SYSCONFIG"
            else -> "PERMISSIONS"
        }

        val matchedTargets = LinkedHashSet<String>()
        val sigFlags = LinkedHashSet<String>()
        val sampleLines = mutableListOf<String>()

        val lines = content.lineSequence().take(4000)
        for (rawLine in lines) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("<!--")) continue
            val lineLow = line.lowercase(Locale.US)

            val hitPkg = targetPackages.firstOrNull { lineLow.contains(it.lowercase(Locale.US)) }
            val hitUid = targetSharedUids.firstOrNull { lineLow.contains(it.lowercase(Locale.US)) }
            val hitAuto = LONG_AUTO_KEYWORDS.firstOrNull { lineLow.contains(it) }
            val hitCanMcuDev = (category == "SELINUX") &&
                (lineLow.contains("/dev/tty") || lineLow.contains("/dev/can") ||
                    lineLow.contains("/dev/mcu") || lineLow.contains("svadapter") ||
                    lineLow.contains("generalcarservice") || lineLow.contains("android.car"))

            if (hitPkg != null || hitUid != null || hitAuto != null || hitCanMcuDev) {
                hitPkg?.let { matchedTargets.add(it) }
                hitUid?.let { matchedTargets.add("sharedUserId:$it") }
                hitAuto?.let { matchedTargets.add(it) }
                if (hitCanMcuDev && matchedTargets.isEmpty()) matchedTargets.add("device_selinux")

                if (lineLow.contains("signature")) sigFlags.add("signature")
                if (lineLow.contains("privapp-permissions") || lineLow.contains("privileged")) sigFlags.add("privileged")
                if (lineLow.contains("allow-in-power-save")) sigFlags.add("power-save-whitelist")
                if (lineLow.contains("u:object_r:") || lineLow.contains("u:r:")) sigFlags.add("selinux-context")

                if (sampleLines.size < MAX_LINES_PER_FILE) {
                    sampleLines.add(line.take(220))
                }
            }
        }

        if (sampleLines.isEmpty()) return null
        return MaxXmlPrivilegeFinding(
            partition = partition,
            filePath = path,
            category = category,
            matchedTargets = matchedTargets.toList(),
            signatureOrPrivilegedFlags = sigFlags.toList(),
            sampleLines = sampleLines
        )
    }

    internal fun parseInitPropUeventText(
        partition: String,
        filePath: String,
        content: String,
        initDaemonsOut: MutableList<MaxInitDaemonFinding>,
        devNodesOut: MutableList<MaxDevNodeFinding>,
        propsOut: MutableList<MaxPropFinding>
    ): Boolean {
        var matchedAny = false
        val lines = content.lines()
        var currentServiceName: String? = null
        var currentServiceBin: String? = null
        var currentServiceUser = ""
        var currentServiceSec: String? = null
        var currentServiceArgs = ""

        fun flushService() {
            val sName = currentServiceName
            val sBin = currentServiceBin
            if (sName != null && sBin != null) {
                val combined = "$sName $sBin $currentServiceArgs ${currentServiceSec.orEmpty()}".lowercase(Locale.US)
                if (matchNativeDriverKeywords(combined).isNotEmpty() ||
                    LONG_AUTO_KEYWORDS.any { combined.contains(it) } ||
                    sBin.startsWith("/vendor/bin/") ||
                    sBin.startsWith("/system/bin/") ||
                    sBin.startsWith("/odm/bin/")
                ) {
                    // Отбираем релевантные авто/HW/OEM/vendor-службы (или сервисы с упоминанием dev/can/mcu/hal)
                    val isAutoOrHal = matchNativeDriverKeywords(combined).isNotEmpty() ||
                        LONG_AUTO_KEYWORDS.any { combined.contains(it) } ||
                        combined.contains("hw") ||
                        combined.contains("hal")
                    if (isAutoOrHal) {
                        initDaemonsOut.add(
                            MaxInitDaemonFinding(
                                serviceName = sName,
                                binaryPath = sBin,
                                partition = partition,
                                sourceFile = filePath,
                                userGroup = currentServiceUser.ifBlank { "default" },
                                seclabel = currentServiceSec,
                                argsLine = currentServiceArgs
                            )
                        )
                        matchedAny = true
                    }
                }
            }
            currentServiceName = null
            currentServiceBin = null
            currentServiceUser = ""
            currentServiceSec = null
            currentServiceArgs = ""
        }

        for (raw in lines) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) continue
            val low = trimmed.lowercase(Locale.US)

            // 1. Демон init service <name> <binary>
            if (trimmed.startsWith("service ") && !trimmed.startsWith("#")) {
                flushService()
                val parts = trimmed.split(Regex("\\s+"))
                if (parts.size >= 3) {
                    currentServiceName = parts[1]
                    currentServiceBin = parts[2]
                    currentServiceArgs = parts.drop(3).joinToString(" ")
                }
            } else if (currentServiceName != null && (raw.startsWith(" ") || raw.startsWith("\t"))) {
                when {
                    low.startsWith("user ") -> currentServiceUser = trimmed
                    low.startsWith("group ") -> currentServiceUser = if (currentServiceUser.isEmpty()) trimmed else "$currentServiceUser $trimmed"
                    low.startsWith("seclabel ") -> currentServiceSec = trimmed.substringAfter(' ').trim()
                }
            } else if (currentServiceName != null && !trimmed.startsWith("#")) {
                flushService()
            }

            // 2. Устройства /dev/*
            if (trimmed.contains("/dev/")) {
                DEV_NODE_REGEX.findAll(trimmed).forEach { m ->
                    val node = m.groupValues[1]
                    devNodesOut.add(
                        MaxDevNodeFinding(
                            deviceNode = node,
                            partition = partition,
                            sourceFile = filePath,
                            subsystem = classifyDriverSubsystem("$node $trimmed"),
                            contextLine = trimmed.take(200)
                        )
                    )
                    matchedAny = true
                }
            }

            // 3. Системные/OEM свойства (*.prop или setprop)
            if (!trimmed.startsWith("#")) {
                val eqIdx = trimmed.indexOf('=')
                if (eqIdx > 0) {
                    val key = trimmed.substring(0, eqIdx).trim()
                    val value = trimmed.substring(eqIdx + 1).trim()
                    val keyLow = key.lowercase(Locale.US)
                    if (PROP_KEY_PREFIXES.any { keyLow.startsWith(it) } ||
                        matchVagAutoKeywords(keyLow).isNotEmpty()
                    ) {
                        propsOut.add(
                            MaxPropFinding(
                                key = key,
                                value = value,
                                partition = partition,
                                sourceFile = filePath
                            )
                        )
                        matchedAny = true
                    }
                } else if (low.contains("setprop ")) {
                    val after = trimmed.substringAfter("setprop ").trim()
                    val pParts = after.split(Regex("\\s+"), limit = 2)
                    if (pParts.isNotEmpty()) {
                        val key = pParts[0]
                        val keyLow = key.lowercase(Locale.US)
                        if (PROP_KEY_PREFIXES.any { keyLow.startsWith(it) } ||
                            matchVagAutoKeywords(keyLow).isNotEmpty()
                        ) {
                            propsOut.add(
                                MaxPropFinding(
                                    key = key,
                                    value = pParts.getOrElse(1) { "" },
                                    partition = partition,
                                    sourceFile = filePath
                                )
                            )
                            matchedAny = true
                        }
                    }
                }
            }
        }
        flushService()
        return matchedAny
    }

    // ==================== Correlation Builder ====================

    private fun buildRelationChains(
        apps: List<MaxAppFinding>,
        certGroups: List<MaxCertGroup>,
        xmlPrivileges: List<MaxXmlPrivilegeFinding>,
        nativeDrivers: List<MaxNativeDriverFinding>,
        initDaemons: List<MaxInitDaemonFinding>,
        devNodes: List<MaxDevNodeFinding>
    ): List<MaxRelationChain> {
        val certBySha = certGroups.associateBy { it.sha256 }

        return apps.map { app ->
            val primaryCert = app.certificates.firstOrNull()
            val certRole = primaryCert?.let { certBySha[it.sha256]?.keyRoleHint }

            val relatedXml = xmlPrivileges.filter { xml ->
                xml.matchedTargets.any { t ->
                    t.equals(app.packageName, ignoreCase = true) ||
                        (app.sharedUserId != null && t.equals("sharedUserId:${app.sharedUserId}", ignoreCase = true))
                }
            }.map { "${it.filePath} [${it.signatureOrPrivilegedFlags.joinToString("+").ifBlank { it.category }}]" }

            val appTokens = (app.matchedKeywords + matchVagAutoKeywords(app.packageName))
                .map { it.lowercase(Locale.US) }
                .filter { it.length >= 3 }
                .toSet()

            // .so библиотеки: сначала точные из System.loadLibrary, затем совпадающие по имени токенов
            val exactSo = app.dexSignals.loadedNativeLibs.map { libName ->
                val short = libName.substringAfterLast('/')
                val matchedFile = nativeDrivers.firstOrNull { d ->
                    d.fileName.equals(short, ignoreCase = true) ||
                        d.fileName.equals("lib${short.removeSuffix(".so")}.so", ignoreCase = true)
                }
                if (matchedFile != null) "${matchedFile.fullPath} (DEX)" else libName
            }
            val tokenMatchedSo = nativeDrivers.filter { d ->
                val lowName = d.fileName.lowercase(Locale.US)
                appTokens.any { tok -> tok.length >= 4 && lowName.contains(tok) }
            }.map { it.fullPath }
            val allSo = (exactSo + tokenMatchedSo).distinct().take(16)

            val matchedDaemons = initDaemons.filter { d ->
                val combined = "${d.serviceName} ${d.binaryPath} ${d.argsLine}".lowercase(Locale.US)
                appTokens.any { tok -> combined.contains(tok) } ||
                    allSo.any { so -> combined.contains(so.substringAfterLast('/').removeSuffix(".so").lowercase(Locale.US)) }
            }.map { "${it.serviceName} -> ${it.binaryPath}" }.distinct().take(12)

            val relatedDevNodes = LinkedHashSet<String>()
            relatedDevNodes.addAll(app.dexSignals.deviceNodeRefs)
            devNodes.forEach { dn ->
                val dnLow = "${dn.deviceNode} ${dn.contextLine}".lowercase(Locale.US)
                if (appTokens.any { tok -> dnLow.contains(tok) } ||
                    app.dexSignals.socketsAndSerial.isNotEmpty() &&
                    (dn.deviceNode.contains("tty") || dn.deviceNode.contains("can") || dn.deviceNode.contains("mcu"))
                ) {
                    relatedDevNodes.add("${dn.deviceNode} (${dn.subsystem})")
                }
            }

            val ipcSignals = (
                app.dexSignals.aidlInterfaces.map { "AIDL:$it" } +
                    app.dexSignals.vhalReferences.map { "VHAL:$it" } +
                    app.dexSignals.socketsAndSerial.map { "IPC:$it" } +
                    app.dexSignals.cameraAndMcuSignals.map { "SIG:$it" }
                ).distinct().take(16)

            MaxRelationChain(
                packageName = app.packageName,
                appPath = "${app.partition}:${app.fullPath}",
                partition = app.partition,
                certSha256 = primaryCert?.sha256,
                certRole = certRole,
                sharedUserId = app.sharedUserId,
                permissionsAndSelinux = relatedXml.take(12),
                nativeLibs = allSo,
                daemons = matchedDaemons,
                deviceNodes = relatedDevNodes.take(12),
                canMcuAndIpc = ipcSignals
            )
        }
    }

    // ==================== Copy Preserving Directory Structure & ZIP ====================

    private fun copyMatchedArtifactsPreservingPaths(
        collectedRoot: File,
        candidates: List<CopyCandidate>,
        outRecords: MutableList<MaxCopiedArtifactRecord>
    ) {
        val usedRelPaths = HashSet<String>()
        candidates.forEach { cand ->
            val rawRel = "${sanitizeSeg(cand.ref.partition)}/${cand.ref.path.trimStart('/')}"
            val relDest = allocatePreservedPath(rawRel, usedRelPaths)
            val destFile = File(collectedRoot, relDest)
            if (materializeVirtualFile(cand.ref, destFile)) {
                outRecords.add(
                    MaxCopiedArtifactRecord(
                        category = cand.category,
                        partition = cand.ref.partition,
                        originalPath = "${cand.ref.partition}:${cand.ref.path}",
                        copiedRelativePath = relDest,
                        sizeBytes = destFile.length(),
                        reason = cand.reason
                    )
                )
            }
        }
    }

    fun exportCollectedFilesToZip(sourceDir: File, outputStream: OutputStream): Int {
        require(sourceDir.exists() && sourceDir.isDirectory) {
            "Папка ${sourceDir.name} ещё не создана"
        }
        val files = sourceDir.walkTopDown()
            .filter { it.isFile }
            .sortedBy { it.relativeTo(sourceDir).invariantSeparatorsPath.lowercase(Locale.US) }
            .toList()
        require(files.isNotEmpty()) { "Нет скопированных файлов для экспорта в ZIP" }

        val buf = ByteArray(64 * 1024)
        ZipOutputStream(outputStream.buffered()).use { zos ->
            for (f in files) {
                val rel = f.relativeTo(sourceDir).invariantSeparatorsPath.trimStart('/')
                if (rel.isBlank()) continue
                zos.putNextEntry(ZipEntry(rel))
                FileInputStream(f).use { inp ->
                    while (true) {
                        val r = inp.read(buf)
                        if (r <= 0) break
                        zos.write(buf, 0, r)
                    }
                }
                zos.closeEntry()
            }
        }
        return files.size
    }

    // ==================== Serialization: INDEX.txt & INDEX.json ====================

    fun serializeIndexTxt(report: MaxVagAnalysisReport): String = buildString {
        appendLine("ПОЛНЫЙ ОТЧЁТ ВКЛАДКИ «МАКС» (VAG / ДРАЙВЕРЫ / ПОДПИСИ / СВЯЗИ)")
        appendLine("======================================================================")
        appendLine("Дата (UTC): ${report.generatedAtIso} | Длительность: ${report.durationMs} мс")
        appendLine("Папка отчёта: ${report.outputDirPath}")
        appendLine("Сводка: приложений/JAR=${report.appFindings.size}, групп ключей=${report.certGroups.size}, XML/SELinux=${report.xmlPrivilegeFindings.size}, драйверов(.so/.ko/HAL)=${report.nativeDrivers.size}, init-демонов=${report.initDaemons.size}, /dev=${report.devNodes.size}, prop=${report.properties.size}")
        appendLine()

        appendLine("0. СТАТУС РАЗДЕЛОВ И КОНТЕЙНЕРОВ:")
        appendLine("----------------------------------")
        report.partitionStatuses.forEach { st ->
            appendLine("• [${st.status}] ${st.partitionName} (${st.fsType}, ${st.sizeBytes} Б): ${st.note}")
        }
        appendLine()

        appendLine("1. СВОДНАЯ КАРТА СВЯЗЕЙ (APK -> SHA-256 -> XML/SELinux -> .so/Демон -> /dev / CAN/MCU):")
        appendLine("----------------------------------------------------------------------------------------")
        if (report.relationChains.isEmpty()) {
            appendLine("(Цепочки связей не обнаружены)")
        } else {
            report.relationChains.forEach { ch ->
                appendLine("▶ ${ch.packageName} (${ch.appPath})")
                appendLine("   Подпись: ${ch.certSha256 ?: "нет"} [${ch.certRole ?: "—"}] | sharedUserId=${ch.sharedUserId ?: "—"}")
                if (ch.permissionsAndSelinux.isNotEmpty()) {
                    appendLine("   XML/SELinux: ${ch.permissionsAndSelinux.joinToString("; ")}")
                }
                if (ch.nativeLibs.isNotEmpty()) {
                    appendLine("   .so / JNI: ${ch.nativeLibs.joinToString(", ")}")
                }
                if (ch.daemons.isNotEmpty()) {
                    appendLine("   Демоны: ${ch.daemons.joinToString(", ")}")
                }
                if (ch.deviceNodes.isNotEmpty()) {
                    appendLine("   Устройства /dev: ${ch.deviceNodes.joinToString(", ")}")
                }
                if (ch.canMcuAndIpc.isNotEmpty()) {
                    appendLine("   CAN/MCU/AIDL/IPC: ${ch.canMcuAndIpc.joinToString(", ")}")
                }
            }
        }
        appendLine()

        appendLine("2. БЛОК А — VAG И АВТО-ПРИЛОЖЕНИЯ (APK / JAR):")
        appendLine("------------------------------------------------")
        report.appFindings.forEach { app ->
            val carBadge = if (app.isCarSettingsApp) " [НАСТРОЙКИ АВТО: ${app.carSettingsScore} — ${app.carSettingsCategories.joinToString(", ")}]" else ""
            appendLine("• [${app.artifactKind}] ${app.packageName} (${app.partition}:${app.fullPath})$carBadge")
            appendLine("   ver=${app.versionName} (${app.versionCode ?: "-"}) | minSdk=${app.minSdk ?: "-"} | targetSdk=${app.targetSdk ?: "-"} | sharedUserId=${app.sharedUserId ?: "—"} | keyWords=${app.matchedKeywords.joinToString(",")}")
            appendLine("   Компоненты: Activity=${app.activities.size}, Service=${app.services.size}, Receiver=${app.receivers.size}, Provider=${app.providers.size}, meta-data=${app.metaData.size}")
            if (app.services.isNotEmpty()) appendLine("   Services: ${app.services.joinToString(", ") { it.name }}")
            if (app.receivers.isNotEmpty()) appendLine("   Receivers: ${app.receivers.joinToString(", ") { it.name }}")
            if (app.providers.isNotEmpty()) appendLine("   Providers: ${app.providers.joinToString(", ") { "${it.name}${it.authorities?.let { a -> "[$a]" }.orEmpty()}" }}")
            if (app.metaData.isNotEmpty()) appendLine("   Meta-data: ${app.metaData.joinToString(", ") { "${it.name}=${it.value}" }}")
            if (app.uiDialogsAndOverlays.isNotEmpty()) appendLine("   UI Layouts/Dialogs: ${app.uiDialogsAndOverlays.joinToString(", ")}")
            if (app.dexSignals.dexFilesCount > 0) {
                appendLine("   DEX(${app.dexSignals.dexFilesCount}): libs=${app.dexSignals.loadedNativeLibs}, jni=${app.dexSignals.jniNativeMethods.size}, aidl=${app.dexSignals.aidlInterfaces}, vhal=${app.dexSignals.vhalReferences}, ipc=${app.dexSignals.socketsAndSerial}, uris=${app.dexSignals.contentUris}, intents=${app.dexSignals.intentActions}")
            }
        }
        appendLine()

        appendLine("3. БЛОК Б — СЕРТИФИКАТЫ (ГРУППИРОВКА ПО SHA-256) И XML/SELINUX:")
        appendLine("-----------------------------------------------------------------")
        report.certGroups.forEach { cg ->
            appendLine("• [${cg.scheme}] SHA-256: ${cg.sha256} (${cg.keyRoleHint})")
            appendLine("   SHA-1: ${cg.sha1} | Serial: ${cg.serialNumberHex} | Срок: ${cg.notBeforeIso}..${cg.notAfterIso}")
            appendLine("   Subject: ${cg.subject}")
            appendLine("   Issuer: ${cg.issuer}")
            appendLine("   Приложения (${cg.packages.size}): ${cg.packages.joinToString(", ")}")
        }
        report.xmlPrivilegeFindings.forEach { xml ->
            appendLine("• [${xml.category}] ${xml.partition}:${xml.filePath} -> ${xml.matchedTargets.joinToString(", ")} [${xml.signatureOrPrivilegedFlags.joinToString("+")}]")
            xml.sampleLines.take(6).forEach { ln -> appendLine("     $ln") }
        }
        appendLine()

        appendLine("4. БЛОК В — ДРАЙВЕРЫ (.so/.ko/HAL), /dev/*, INIT-ДЕМОНЫ И СВОЙСТВА:")
        appendLine("----------------------------------------------------------------------")
        report.nativeDrivers.forEach { d ->
            appendLine("• [${d.kind}/${d.subsystem}] ${d.partition}:${d.fullPath} (${d.sizeBytes} Б) — ${d.matchedKeywords.joinToString(", ")}")
        }
        report.initDaemons.forEach { dm ->
            appendLine("• [DAEMON] ${dm.serviceName} -> ${dm.binaryPath} (${dm.partition}:${dm.sourceFile}, ${dm.userGroup}, seclabel=${dm.seclabel ?: "—"})")
        }
        report.devNodes.forEach { dn ->
            appendLine("• [DEV:${dn.subsystem}] ${dn.deviceNode} (${dn.partition}:${dn.sourceFile}) :: ${dn.contextLine}")
        }
        report.properties.forEach { pr ->
            appendLine("• [PROP] ${pr.key}=${pr.value} (${pr.partition}:${pr.sourceFile})")
        }
        appendLine()

        if (report.copiedArtifacts.isNotEmpty()) {
            appendLine("5. СКОПИРОВАННЫЕ ФАЙЛЫ С СОХРАНЕНИЕМ ПУТЕЙ (${report.copiedArtifacts.size}):")
            appendLine("---------------------------------------------------------------------------")
            report.copiedArtifacts.forEach { rec ->
                appendLine("• [${rec.category}] ${rec.copiedRelativePath} <- ${rec.originalPath} (${rec.reason})")
            }
        }
    }

    fun serializeIndexJson(report: MaxVagAnalysisReport): String {
        val sb = StringBuilder(16_384)
        sb.append("{\n")
        sb.append("  \"generatedAtIso\": ").append(jsonStr(report.generatedAtIso)).append(",\n")
        sb.append("  \"durationMs\": ").append(report.durationMs).append(",\n")
        sb.append("  \"outputDirPath\": ").append(jsonStr(report.outputDirPath)).append(",\n")
        sb.append("  \"collectedFilesDirPath\": ").append(jsonStr(report.collectedFilesDirPath)).append(",\n")

        // 0. partitionStatuses
        sb.append("  \"partitionStatuses\": [")
        if (report.partitionStatuses.isNotEmpty()) sb.append('\n')
        report.partitionStatuses.forEachIndexed { idx, st ->
            sb.append("    {")
            sb.append("\"partition\": ").append(jsonStr(st.partitionName)).append(", ")
            sb.append("\"source\": ").append(jsonStr(st.sourcePath)).append(", ")
            sb.append("\"fsType\": ").append(jsonStr(st.fsType)).append(", ")
            sb.append("\"status\": ").append(jsonStr(st.status)).append(", ")
            sb.append("\"sizeBytes\": ").append(st.sizeBytes).append(", ")
            sb.append("\"note\": ").append(jsonStr(st.note))
            sb.append("}")
            if (idx + 1 < report.partitionStatuses.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 1. relationChains
        sb.append("  \"relationChains\": [")
        if (report.relationChains.isNotEmpty()) sb.append('\n')
        report.relationChains.forEachIndexed { idx, ch ->
            sb.append("    {\n")
            sb.append("      \"packageName\": ").append(jsonStr(ch.packageName)).append(",\n")
            sb.append("      \"appPath\": ").append(jsonStr(ch.appPath)).append(",\n")
            sb.append("      \"partition\": ").append(jsonStr(ch.partition)).append(",\n")
            sb.append("      \"certSha256\": ").append(ch.certSha256?.let { jsonStr(it) } ?: "null").append(",\n")
            sb.append("      \"certRole\": ").append(ch.certRole?.let { jsonStr(it) } ?: "null").append(",\n")
            sb.append("      \"sharedUserId\": ").append(ch.sharedUserId?.let { jsonStr(it) } ?: "null").append(",\n")
            sb.append("      \"permissionsAndSelinux\": ").append(jsonStrArray(ch.permissionsAndSelinux)).append(",\n")
            sb.append("      \"nativeLibs\": ").append(jsonStrArray(ch.nativeLibs)).append(",\n")
            sb.append("      \"daemons\": ").append(jsonStrArray(ch.daemons)).append(",\n")
            sb.append("      \"deviceNodes\": ").append(jsonStrArray(ch.deviceNodes)).append(",\n")
            sb.append("      \"canMcuAndIpc\": ").append(jsonStrArray(ch.canMcuAndIpc)).append("\n")
            sb.append("    }")
            if (idx + 1 < report.relationChains.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 2. appFindings
        sb.append("  \"appFindings\": [")
        if (report.appFindings.isNotEmpty()) sb.append('\n')
        report.appFindings.forEachIndexed { idx, app ->
            sb.append("    {\n")
            sb.append("      \"kind\": ").append(jsonStr(app.artifactKind)).append(",\n")
            sb.append("      \"partition\": ").append(jsonStr(app.partition)).append(",\n")
            sb.append("      \"fullPath\": ").append(jsonStr(app.fullPath)).append(",\n")
            sb.append("      \"packageName\": ").append(jsonStr(app.packageName)).append(",\n")
            sb.append("      \"versionName\": ").append(jsonStr(app.versionName)).append(",\n")
            sb.append("      \"versionCode\": ").append(app.versionCode?.toString() ?: "null").append(",\n")
            sb.append("      \"sharedUserId\": ").append(app.sharedUserId?.let { jsonStr(it) } ?: "null").append(",\n")
            sb.append("      \"minSdk\": ").append(app.minSdk?.toString() ?: "null").append(",\n")
            sb.append("      \"targetSdk\": ").append(app.targetSdk?.toString() ?: "null").append(",\n")
            sb.append("      \"isCarSettingsApp\": ").append(app.isCarSettingsApp).append(",\n")
            sb.append("      \"carSettingsScore\": ").append(app.carSettingsScore).append(",\n")
            sb.append("      \"carSettingsCategories\": ").append(jsonStrArray(app.carSettingsCategories)).append(",\n")
            sb.append("      \"matchedKeywords\": ").append(jsonStrArray(app.matchedKeywords)).append(",\n")
            sb.append("      \"services\": ").append(jsonStrArray(app.services.map { it.name })).append(",\n")
            sb.append("      \"receivers\": ").append(jsonStrArray(app.receivers.map { it.name })).append(",\n")
            sb.append("      \"providers\": ").append(jsonStrArray(app.providers.map { it.name })).append(",\n")
            sb.append("      \"activities\": ").append(jsonStrArray(app.activities.map { it.name })).append(",\n")
            sb.append("      \"metaData\": ").append(jsonStrArray(app.metaData.map { "${it.name}=${it.value}" })).append(",\n")
            sb.append("      \"dexLoadedNativeLibs\": ").append(jsonStrArray(app.dexSignals.loadedNativeLibs)).append(",\n")
            sb.append("      \"dexJniClasses\": ").append(jsonStrArray(app.dexSignals.jniNativeMethods)).append(",\n")
            sb.append("      \"dexAidlInterfaces\": ").append(jsonStrArray(app.dexSignals.aidlInterfaces)).append(",\n")
            sb.append("      \"dexVhal\": ").append(jsonStrArray(app.dexSignals.vhalReferences)).append(",\n")
            sb.append("      \"dexSocketsSerial\": ").append(jsonStrArray(app.dexSignals.socketsAndSerial)).append(",\n")
            sb.append("      \"dexContentUris\": ").append(jsonStrArray(app.dexSignals.contentUris)).append(",\n")
            sb.append("      \"dexIntentActions\": ").append(jsonStrArray(app.dexSignals.intentActions)).append(",\n")
            sb.append("      \"certSha256List\": ").append(jsonStrArray(app.certificates.map { it.sha256 })).append("\n")
            sb.append("    }")
            if (idx + 1 < report.appFindings.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 3. certGroups
        sb.append("  \"certGroups\": [")
        if (report.certGroups.isNotEmpty()) sb.append('\n')
        report.certGroups.forEachIndexed { idx, cg ->
            sb.append("    {\n")
            sb.append("      \"sha256\": ").append(jsonStr(cg.sha256)).append(",\n")
            sb.append("      \"sha1\": ").append(jsonStr(cg.sha1)).append(",\n")
            sb.append("      \"subject\": ").append(jsonStr(cg.subject)).append(",\n")
            sb.append("      \"issuer\": ").append(jsonStr(cg.issuer)).append(",\n")
            sb.append("      \"serialNumberHex\": ").append(jsonStr(cg.serialNumberHex)).append(",\n")
            sb.append("      \"notBefore\": ").append(jsonStr(cg.notBeforeIso)).append(",\n")
            sb.append("      \"notAfter\": ").append(jsonStr(cg.notAfterIso)).append(",\n")
            sb.append("      \"scheme\": ").append(jsonStr(cg.scheme)).append(",\n")
            sb.append("      \"keyRoleHint\": ").append(jsonStr(cg.keyRoleHint)).append(",\n")
            sb.append("      \"packages\": ").append(jsonStrArray(cg.packages)).append("\n")
            sb.append("    }")
            if (idx + 1 < report.certGroups.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 4. xmlPrivileges
        sb.append("  \"xmlPrivilegeFindings\": [")
        if (report.xmlPrivilegeFindings.isNotEmpty()) sb.append('\n')
        report.xmlPrivilegeFindings.forEachIndexed { idx, xf ->
            sb.append("    {")
            sb.append("\"partition\": ").append(jsonStr(xf.partition)).append(", ")
            sb.append("\"filePath\": ").append(jsonStr(xf.filePath)).append(", ")
            sb.append("\"category\": ").append(jsonStr(xf.category)).append(", ")
            sb.append("\"matchedTargets\": ").append(jsonStrArray(xf.matchedTargets)).append(", ")
            sb.append("\"flags\": ").append(jsonStrArray(xf.signatureOrPrivilegedFlags)).append(", ")
            sb.append("\"sampleLines\": ").append(jsonStrArray(xf.sampleLines))
            sb.append("}")
            if (idx + 1 < report.xmlPrivilegeFindings.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 5. nativeDrivers
        sb.append("  \"nativeDrivers\": [")
        if (report.nativeDrivers.isNotEmpty()) sb.append('\n')
        report.nativeDrivers.forEachIndexed { idx, d ->
            sb.append("    {")
            sb.append("\"kind\": ").append(jsonStr(d.kind)).append(", ")
            sb.append("\"partition\": ").append(jsonStr(d.partition)).append(", ")
            sb.append("\"fullPath\": ").append(jsonStr(d.fullPath)).append(", ")
            sb.append("\"subsystem\": ").append(jsonStr(d.subsystem)).append(", ")
            sb.append("\"sizeBytes\": ").append(d.sizeBytes).append(", ")
            sb.append("\"keywords\": ").append(jsonStrArray(d.matchedKeywords))
            sb.append("}")
            if (idx + 1 < report.nativeDrivers.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // 6. initDaemons, devNodes, properties, copiedArtifacts
        sb.append("  \"initDaemons\": [")
        if (report.initDaemons.isNotEmpty()) sb.append('\n')
        report.initDaemons.forEachIndexed { idx, dm ->
            sb.append("    {\"service\": ").append(jsonStr(dm.serviceName))
            sb.append(", \"binary\": ").append(jsonStr(dm.binaryPath))
            sb.append(", \"partition\": ").append(jsonStr(dm.partition))
            sb.append(", \"source\": ").append(jsonStr(dm.sourceFile))
            sb.append(", \"userGroup\": ").append(jsonStr(dm.userGroup))
            sb.append(", \"seclabel\": ").append(dm.seclabel?.let { jsonStr(it) } ?: "null").append("}")
            if (idx + 1 < report.initDaemons.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"devNodes\": [")
        if (report.devNodes.isNotEmpty()) sb.append('\n')
        report.devNodes.forEachIndexed { idx, dn ->
            sb.append("    {\"node\": ").append(jsonStr(dn.deviceNode))
            sb.append(", \"partition\": ").append(jsonStr(dn.partition))
            sb.append(", \"source\": ").append(jsonStr(dn.sourceFile))
            sb.append(", \"subsystem\": ").append(jsonStr(dn.subsystem)).append("}")
            if (idx + 1 < report.devNodes.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"properties\": [")
        if (report.properties.isNotEmpty()) sb.append('\n')
        report.properties.forEachIndexed { idx, pr ->
            sb.append("    {\"key\": ").append(jsonStr(pr.key))
            sb.append(", \"value\": ").append(jsonStr(pr.value))
            sb.append(", \"partition\": ").append(jsonStr(pr.partition))
            sb.append(", \"source\": ").append(jsonStr(pr.sourceFile)).append("}")
            if (idx + 1 < report.properties.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"copiedArtifacts\": [")
        if (report.copiedArtifacts.isNotEmpty()) sb.append('\n')
        report.copiedArtifacts.forEachIndexed { idx, rec ->
            sb.append("    {\"category\": ").append(jsonStr(rec.category))
            sb.append(", \"partition\": ").append(jsonStr(rec.partition))
            sb.append(", \"copiedRelativePath\": ").append(jsonStr(rec.copiedRelativePath))
            sb.append(", \"originalPath\": ").append(jsonStr(rec.originalPath))
            sb.append(", \"sizeBytes\": ").append(rec.sizeBytes)
            sb.append(", \"reason\": ").append(jsonStr(rec.reason)).append("}")
            if (idx + 1 < report.copiedArtifacts.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")
        return sb.toString()
    }

    // ==================== IO & String Helpers ====================

    private fun materializeVirtualFile(ref: VirtualItemRef, destFile: File): Boolean {
        destFile.parentFile?.mkdirs()
        if (destFile.exists()) destFile.delete()
        return when (ref) {
            is VirtualItemRef.DiskFile -> runCatching {
                ref.file.inputStream().use { inp -> destFile.outputStream().use { out -> inp.copyTo(out) } }
                true
            }.getOrDefault(false)
            is VirtualItemRef.Ext4File -> runCatching {
                Ext4Engine.extractEntryToTempFile(ref.imgFile, ref.sb, ref.entry, destFile)
                destFile.exists() && destFile.length() > 0L
            }.getOrDefault(false)
            is VirtualItemRef.ErofsFile -> MaxPartitionScanner.extractErofsEntryToFile(
                imgFile = ref.imgFile,
                sb = ref.sb,
                entry = ref.entry,
                destFile = destFile
            )
        }
    }

    private fun readVirtualTextSnippet(ref: VirtualItemRef): String {
        return when (ref) {
            is VirtualItemRef.DiskFile -> runCatching {
                ref.file.readText(StandardCharsets.UTF_8)
            }.getOrDefault("")
            is VirtualItemRef.Ext4File -> runCatching {
                val out = java.io.ByteArrayOutputStream(minOf(ref.sizeBytes, MAX_TEXT_CONFIG_BYTES).toInt().coerceAtLeast(64))
                Ext4Engine.streamScanEntryData(ref.imgFile, ref.sb, ref.entry, maxBytes = MAX_TEXT_CONFIG_BYTES) { buf, off, len ->
                    if (len > 0) out.write(buf, off, len)
                }
                out.toString(StandardCharsets.UTF_8.name())
            }.getOrDefault("")
            is VirtualItemRef.ErofsFile -> MaxPartitionScanner.readErofsTextSnippet(
                imgFile = ref.imgFile,
                sb = ref.sb,
                entry = ref.entry,
                maxBytes = MAX_TEXT_CONFIG_BYTES
            )
        }
    }

    private fun readZipEntrySmallBytes(zipFile: File, entryName: String, maxBytes: Int): ByteArray? {
        return runCatching {
            val entries = ZipSectionReader.listEntriesFromPartFile(zipFile)
            val ze = entries.firstOrNull { it.fileName.equals(entryName, ignoreCase = true) } ?: return null
            if (ze.isEncrypted) return null
            java.io.RandomAccessFile(zipFile, "r").use { raf ->
                ZipSectionReader.readEntryBytesLimitedFromRaf(
                    raf = raf,
                    baseOffset = 0L,
                    sectionSize = zipFile.length(),
                    entry = ze,
                    maxBytes = maxBytes
                )
            }
        }.getOrNull()
    }

    private fun countEncryptedZipEntries(zipFile: File): Int {
        return runCatching {
            java.io.RandomAccessFile(zipFile, "r").use { raf ->
                ZipSectionReader.listEntries(raf, 0L, zipFile.length()).count { it.isEncrypted }
            }
        }.getOrDefault(0)
    }

    private fun normalizePartitionName(fileName: String): String {
        val base = fileName.substringBeforeLast('.').lowercase(Locale.US)
        return when {
            base == "system" || base.startsWith("system_a") || base.startsWith("system_b") -> "system"
            base == "vendor" || base.startsWith("vendor_a") || base.startsWith("vendor_b") -> "vendor"
            base == "product" || base.startsWith("product_a") -> "product"
            base == "odm" || base.startsWith("odm_a") -> "odm"
            base == "system_ext" || base.startsWith("system_ext_") -> "system_ext"
            base == "oem" -> "oem"
            base.startsWith("super") -> "super"
            base.startsWith("boot") || base.startsWith("vendor_boot") || base.startsWith("init_boot") -> base
            base.startsWith("dtbo") || base.startsWith("dtb") -> base
            else -> fileName.substringBeforeLast('.')
        }
    }

    private fun inferPartitionFromRelativePath(relPath: String): String {
        val parts = relPath.split('/').filter { it.isNotBlank() }
        val first = parts.firstOrNull()?.lowercase(Locale.US).orEmpty()
        return when {
            first in setOf("system", "vendor", "product", "odm", "system_ext", "oem", "boot", "part_0", "part_1") -> first
            parts.size >= 2 && first == "part_3_payload" -> parts[1].substringBeforeLast('.')
            else -> first.ifBlank { "disk" }
        }
    }

    private fun isLikelyAutoPartitionOrPath(path: String): Boolean {
        val low = path.lowercase(Locale.US)
        return low.contains("/vendor/") || low.contains("/oem/") || low.contains("/odm/") ||
            low.contains("/product/") || low.contains("/car") || low.contains("/hmi")
    }

    private fun isStockLocalizationPath(normPathLower: String): Boolean {
        return normPathLower.contains("/values-") && normPathLower.endsWith("strings.xml")
    }

    private fun allocatePreservedPath(desiredRelativePath: String, used: MutableSet<String>): String {
        val segs = desiredRelativePath.replace('\\', '/')
            .split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .map { sanitizeSeg(it) }
            .ifEmpty { listOf("artifact") }
        val dirPart = if (segs.size > 1) segs.dropLast(1).joinToString("/") else ""
        val filePart = segs.last()
        val dot = filePart.lastIndexOf('.')
        val stem = if (dot > 0) filePart.substring(0, dot) else filePart
        val ext = if (dot > 0) filePart.substring(dot) else ""
        fun join(n: String) = if (dirPart.isEmpty()) n else "$dirPart/$n"
        var cand = join("$stem$ext")
        var idx = 2
        while (!used.add(cand)) {
            cand = join("${stem}_$idx$ext")
            idx++
        }
        return cand
    }

    private fun sanitizeSeg(seg: String): String =
        seg.replace(Regex("[^a-zA-Z0-9._-]"), "_").trim('_').ifBlank { "item" }

    private fun jsonStrArray(list: List<String>): String {
        if (list.isEmpty()) return "[]"
        return list.joinToString(prefix = "[", postfix = "]", separator = ", ") { jsonStr(it) }
    }

    private fun jsonStr(value: String): String {
        val out = StringBuilder(value.length + 8)
        out.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (ch.code < 0x20) out.append("\\u%04x".format(Locale.US, ch.code)) else out.append(ch)
            }
        }
        out.append('"')
        return out.toString()
    }

    private fun nowIsoUtc(): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    private fun hasCarSettingsManifestOrPathHint(path: String, manifest: ApkDeepManifestInfo?): Boolean {
        val blob = buildString {
            append(path).append(' ')
            manifest?.packageName?.let { append(it).append(' ') }
            manifest?.appLabel?.let { append(it).append(' ') }
            manifest?.activities?.forEach { append(it.name).append(' ') }
            manifest?.services?.forEach { append(it.name).append(' ') }
        }.lowercase(Locale.US)
        val hints = listOf(
            "carsetting", "car_setting", "vehiclesetting", "carcontrol", "carinfo",
            "hvac", "clima", "climate", "defrost", "adas", "rvc", "avm", "tpms",
            "engmode", "ambient", "drivemode", "comfort", "cluster", "svadapter"
        )
        if (hints.any { blob.contains(it) }) return true
        // Также проверяем Activity с "setting" внутри OEM-пакетов или если есть car/hvac/can признаки
        if (manifest?.activities.orEmpty().any {
                val n = it.name.lowercase(Locale.US)
                n.contains("setting") || n.contains("car") || n.contains("vehicle")
            } && !blob.contains("com.android.settings")
        ) {
            return true
        }
        return false
    }

    private fun apkCacheTargetFile(maxDir: File, partition: String, fullPath: String): File {
        val relSegs = fullPath.replace('\\', '/').trimStart('/')
            .split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
            .ifBlank { "app.apk" }
        return File(File(File(maxDir, APK_CACHE_DIR_NAME), sanitizeSeg(partition)), relSegs)
    }

    /**
     * Извлекает один конкретный APK/JAR из кэша max_analysis/apk_cache, скопированных артефактов
     * max_analysis/collected_files, распакованных каталогов или напрямую из образов EXT4 / EROFS / Sparse / Super.
     */
    fun extractAppArchiveToFile(
        workDir: File,
        additionalImages: List<File>,
        app: MaxAppFinding,
        destFile: File
    ): Boolean {
        destFile.parentFile?.mkdirs()
        if (destFile.exists()) destFile.delete()

        val maxDir = File(workDir, MAX_DIR_NAME)
        val relNormalized = app.fullPath.trimStart('/')

        // 0. Быстрый кэш APK, сохранённый при анализе «Макс» (включая карвированные APK и EROFS)
        val cachedApk = apkCacheTargetFile(maxDir, app.partition, app.fullPath)
        if (cachedApk.exists() && cachedApk.isFile && cachedApk.length() > 22L) {
            cachedApk.copyTo(destFile, overwrite = true)
            if (destFile.exists() && destFile.length() > 22L) return true
        }

        // 1. Уже скопированный файл в collected_files
        val collectedCandidate = File(
            File(maxDir, COLLECTED_DIR_NAME),
            "${sanitizeSeg(app.partition)}/$relNormalized"
        )
        if (collectedCandidate.exists() && collectedCandidate.isFile && collectedCandidate.length() > 0L) {
            collectedCandidate.copyTo(destFile, overwrite = true)
            return destFile.exists() && destFile.length() > 0L
        }

        // 1b. Fallback-поиск в apk_cache и collected_files по относительному пути / имени файла
        val fileNameOnly = relNormalized.substringAfterLast('/')
        listOf(File(maxDir, APK_CACHE_DIR_NAME), File(maxDir, COLLECTED_DIR_NAME)).forEach { dir ->
            if (dir.exists() && dir.isDirectory) {
                val match = dir.walkTopDown().firstOrNull { f ->
                    f.isFile && f.length() > 22L && (
                        f.invariantSeparatorsPath.endsWith("/$relNormalized", ignoreCase = true) ||
                            (fileNameOnly.isNotBlank() && f.name.equals(fileNameOnly, ignoreCase = true) && f.length() == app.sizeBytes)
                        )
                }
                if (match != null) {
                    match.copyTo(destFile, overwrite = true)
                    if (destFile.exists() && destFile.length() > 22L) return true
                }
            }
        }

        // 2. Прямой файл в unpacked_all
        val unpackedDir = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
        val diskCandidates = listOf(
            File(unpackedDir, relNormalized),
            File(File(unpackedDir, app.partition), relNormalized)
        )
        diskCandidates.firstOrNull { it.exists() && it.isFile && it.length() > 0L }?.let { f ->
            f.copyTo(destFile, overwrite = true)
            return destFile.exists() && destFile.length() > 0L
        }

        // 3. Поиск внутри EXT4 / EROFS / Sparse / Super образов
        val probeDir = File(workDir, ".max_extract_single_tmp_${System.nanoTime()}").apply { mkdirs() }
        try {
            val candidateImages = linkedMapOf<String, File>()
            listOf(
                unpackedDir,
                File(workDir, "parts"),
                File(workDir, "img_viewer"),
                File(workDir, "payload_extract"),
                File(workDir, "firmware_map_inputs")
            ).forEach { dir ->
                if (dir.exists() && dir.isDirectory) {
                    dir.walkTopDown()
                        .filter { it.isFile && it.length() > 0L }
                        .forEach { f ->
                            val low = f.name.lowercase(Locale.US)
                            if (low.endsWith(".img") || low.endsWith(".bin")) {
                                candidateImages.putIfAbsent(f.absolutePath, f)
                            }
                        }
                }
            }
            additionalImages
                .filter { it.exists() && it.isFile && it.length() > 0L }
                .forEach { candidateImages.putIfAbsent(it.absolutePath, it) }

            val resolvedFsTargets = mutableListOf<FsTarget>()
            val seenFsKeys = HashSet<String>()
            val dummyStatuses = mutableListOf<MaxPartitionStatus>()
            val dummyDaemons = mutableListOf<MaxInitDaemonFinding>()
            val dummyDevs = mutableListOf<MaxDevNodeFinding>()
            val dummyProps = mutableListOf<MaxPropFinding>()
            val dummySelinux = mutableListOf<MaxXmlPrivilegeFinding>()
            val extractedApkRefs = mutableListOf<VirtualItemRef>()
            val dummyXml = mutableListOf<VirtualItemRef>()
            val dummyNative = mutableListOf<VirtualItemRef>()
            val dummyInit = mutableListOf<VirtualItemRef>()

            candidateImages.values.forEach { imgFile ->
                inspectCandidateContainer(
                    file = imgFile,
                    displayPartName = normalizePartitionName(imgFile.name),
                    probeDir = probeDir,
                    resolvedFsTargets = resolvedFsTargets,
                    seenFsKeys = seenFsKeys,
                    partitionStatuses = dummyStatuses,
                    initDaemonList = dummyDaemons,
                    devNodeList = dummyDevs,
                    propList = dummyProps,
                    selinuxList = dummySelinux,
                    apkJarRefs = extractedApkRefs,
                    xmlPermRefs = dummyXml,
                    nativeLibRefs = dummyNative,
                    initPropRefs = dummyInit
                )
            }
            val origFile = File(workDir, "original.bin")
            if (origFile.exists() && origFile.isFile && origFile.length() > 0L &&
                !candidateImages.containsKey(origFile.absolutePath)
            ) {
                inspectCandidateContainer(
                    file = origFile,
                    displayPartName = "original",
                    probeDir = probeDir,
                    resolvedFsTargets = resolvedFsTargets,
                    seenFsKeys = seenFsKeys,
                    partitionStatuses = dummyStatuses,
                    initDaemonList = dummyDaemons,
                    devNodeList = dummyDevs,
                    propList = dummyProps,
                    selinuxList = dummySelinux,
                    apkJarRefs = extractedApkRefs,
                    xmlPermRefs = dummyXml,
                    nativeLibRefs = dummyNative,
                    initPropRefs = dummyInit
                )
            }

            // Проверяем прямые файлы из TAR/CPIO/ZIP
            val matchedDiskApk = extractedApkRefs.filterIsInstance<VirtualItemRef.DiskFile>()
                .firstOrNull { ref ->
                    ref.path.equals(app.fullPath, ignoreCase = true) ||
                        ref.path.trimStart('/').equals(relNormalized, ignoreCase = true)
                }
            if (matchedDiskApk != null && matchedDiskApk.file.exists()) {
                matchedDiskApk.file.copyTo(destFile, overwrite = true)
                if (destFile.exists() && destFile.length() > 0L) return true
            }

            // Приоритет — целевой раздел app.partition
            val orderedTargets = resolvedFsTargets.sortedByDescending { fs ->
                if (fs.partitionLabel.equals(app.partition, ignoreCase = true)) 1 else 0
            }

            for (fsTarget in orderedTargets) {
                val fsFile = fsTarget.file
                val baseOff = fsTarget.baseOffset
                when {
                    runCatching { Ext4Engine.isExt4Image(fsFile, baseOff) }.getOrDefault(false) -> {
                        val sb = runCatching { Ext4Engine.parseSuperblock(fsFile, baseOff) }.getOrNull() ?: continue
                        val entries = runCatching { Ext4Engine.walkAllFiles(fsFile, sb) }.getOrNull().orEmpty()
                        val match = entries.firstOrNull { e ->
                            !e.isDir && (e.fullPath.equals(app.fullPath, ignoreCase = true) ||
                                e.fullPath.trimStart('/').equals(relNormalized, ignoreCase = true))
                        }
                        if (match != null) {
                            Ext4Engine.extractEntryToTempFile(fsFile, sb, match, destFile)
                            if (destFile.exists() && destFile.length() > 0L) return true
                        }
                    }
                    MaxPartitionScanner.isErofsImage(fsFile, baseOff) -> {
                        val sb = MaxPartitionScanner.parseErofsSuperblock(fsFile, baseOff) ?: continue
                        val entries = runCatching { MaxPartitionScanner.walkErofsAllFiles(fsFile, sb) }
                            .getOrNull().orEmpty()
                        val match = entries.firstOrNull { e ->
                            !e.isDir && (e.fullPath.equals(app.fullPath, ignoreCase = true) ||
                                e.fullPath.trimStart('/').equals(relNormalized, ignoreCase = true))
                        }
                        if (match != null) {
                            if (MaxPartitionScanner.extractErofsEntryToFile(fsFile, sb, match, destFile)) {
                                return true
                            }
                        }
                    }
                }
            }
            return false
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }
    }

    private fun cleanDir(dir: File) {
        if (dir.exists()) runCatching { dir.deleteRecursively() }
        dir.mkdirs()
    }
}
