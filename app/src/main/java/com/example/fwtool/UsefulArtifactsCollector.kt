package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipInputStream
import kotlin.math.ln

data class CollectedArtifactRecord(
    val index: Int,
    val copiedRelativePath: String,
    val originalSourcePath: String,
    val category: String,
    val sizeBytes: Long,
    val matchedMarkers: List<String>,
    val selectionReason: String
)

data class UsefulArtifactsCollectionSummary(
    val targetDirPath: String,
    val indexJsonFilePath: String,
    val indexTxtFilePath: String,
    val generatedAtIso: String,
    val totalCopiedCount: Int,
    val apksCount: Int,
    val xmlConfigsCount: Int,
    val permissionsCount: Int,
    val reportsCount: Int,
    val miscFirmwareCount: Int,
    val skippedStockNoiseCount: Int,
    val skippedEncryptedOrUnextractedCount: Int,
    val items: List<CollectedArtifactRecord>,
    val durationMs: Long
)

object UsefulArtifactsCollector {

    const val USEFUL_ARTIFACTS_DIR_NAME = "useful_artifacts"
    const val INDEX_JSON_NAME = "INDEX.json"
    const val INDEX_TXT_NAME = "INDEX.txt"

    private const val MAX_SINGLE_FILE_COPY_BYTES = 128L * 1024L * 1024L
    private const val XML_PEEK_BYTES = 24 * 1024

    val REAL_AUTO_MARKERS: List<String> = listOf(
        "hvac", "clima", "climatronic", "defrost", "windshield", "rvc", "adas", "lane",
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice", "driverassistance",
        "adasmaster", "mycar", "android.car", "carplayapp", "carlifeapp",
        "carplay", "carlife", "desay", "vag", "jetta", "kanzi", "qnx", "autosar", "mcu", "avm",
        "ebd", "ebocar", "ebosetting", "vehicle"
    )

    private val STRICT_OEM_PERMISSION_AND_CONFIG_MARKERS: List<String> = listOf(
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice",
        "driverassistance", "adasmaster", "mycar", "android.car",
        "carplayapp", "carlifeapp", "carplay", "carlife",
        "desay", "vag", "jetta", "hvac", "clima", "climatronic",
        "defrost", "windshield", "adas", "kanzi", "qnx", "autosar", "ebo"
    )

    private val OEM_CUSTOM_PATH_PREFIXES = listOf(
        "/oem/", "/preload/", "/car/", "/hmi/", "/custom/", "/desay/"
    )

    private val STOCK_ANDROID_NOISE_PATHS = listOf(
        "/etc/sysconfig/", "/etc/vintf/", "/etc/selinux/", "/etc/security/",
        "/etc/seccomp_policy/", "/etc/init/", "/etc/wifi/", "/etc/bluetooth/",
        "/etc/sensors/", "/etc/thermal", "/etc/media_", "/etc/acdbdata/",
        "/apex/", "/usr/icu/", "/usr/keylayout/", "/usr/keychars/",
        "/usr/hyphen-data/", "/framework/", "/fonts/", "/overlay/",
        "/linkerconfig/", "/vndk"
    )

    private val STOCK_LOCALIZATION_DIR_REGEX = Regex(
        """/(values-[a-z]{2,3}(-r[A-Z]{2})?|res/values-[a-z0-9-]+|locale[s]?)/""",
        RegexOption.IGNORE_CASE
    )

    private val STOCK_AOSP_APK_NAMES = setOf(
        "systemui", "settings", "documentsui", "permissioncontroller",
        "packageinstaller", "latinime", "inputdevices", "easteregg",
        "wallpaperpicker", "wallpapercropper", "livewallpaperspicker",
        "printspooler", "proxyhandler", "vpndialogs", "keychain",
        "certinstaller", "managedprovisioning", "companiondevicemanager",
        "extshared", "extservices", "calllogbackup", "sharedstoragebackup",
        "localtransport", "backuprestoreconfirmation", "dynamicsysteminstallationservice",
        "fusedlocation", "statementservice", "pacprocessor", "htmlviewer",
        "downloadprovider", "downloadproviderui", "mediaprovider",
        "calendarprovider", "contactsprovider", "userdictionaryprovider",
        "blockednumberprovider", "externalstorageprovider", "shell",
        "framework-res", "webview", "android.ext.shared", "android.ext.services",
        "bluetooth", "nfc", "telecom", "telephony", "stk", "captiveportallogin",
        "modulemetadata", "networkstack", "tethering", "wificonfigstore"
    )

    private val NOISY_SHORT_WORDS = setOf("can", "acc", "mod", "ops", "park")
    private val NOISY_IDENTIFIERS = listOf(
        "appops", "app_ops", "bitops", "chmod", "fchmod", "module", "modify",
        "modifier", "modal", "mode", "access", "account", "accessibility",
        "accelerometer", "accuracy", "accelerate", "accepted", "cannot",
        "can_not", "cancel", "canonical", "canvas", "capability", "theme_park",
        "national_park"
    )

    fun targetDir(context: Context): File =
        File(FirmwareEngine.workDir(context), USEFUL_ARTIFACTS_DIR_NAME)

    fun indexTxtFile(context: Context): File =
        File(targetDir(context), INDEX_TXT_NAME)

    fun indexJsonFile(context: Context): File =
        File(targetDir(context), INDEX_JSON_NAME)

    suspend fun collectFromContext(
        context: Context,
        additionalExt4Images: List<File> = emptyList(),
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): UsefulArtifactsCollectionSummary {
        return collectFromWorkspace(
            workDir = FirmwareEngine.workDir(context),
            additionalExt4Images = additionalExt4Images,
            onProgress = onProgress
        )
    }

    suspend fun collectFromWorkspace(
        workDir: File,
        additionalExt4Images: List<File> = emptyList(),
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): UsefulArtifactsCollectionSummary {
        val startedMs = System.currentTimeMillis()
        workDir.mkdirs()

        val outRoot = File(workDir, USEFUL_ARTIFACTS_DIR_NAME)
        cleanDir(outRoot)
        val apksDir = File(outRoot, "apks").apply { mkdirs() }
        val xmlDir = File(outRoot, "xml_configs").apply { mkdirs() }
        val permsDir = File(outRoot, "permissions").apply { mkdirs() }
        val reportsDir = File(outRoot, "reports").apply { mkdirs() }
        val miscDir = File(outRoot, "firmware_misc").apply { mkdirs() }

        val records = mutableListOf<CollectedArtifactRecord>()
        val usedRelPaths = HashSet<String>()
        val seenSourceKeys = HashSet<String>()
        var skippedNoise = 0
        var skippedEncryptedOrUnextracted = 0

        onProgress(0.05f, "Сбор отчётов и скриптов рабочей области…")
        currentCoroutineContext().ensureActive()

        // 1. Отчёты JSON/TXT/SH из корня рабочей области
        val workspaceFiles = workDir.listFiles()
            ?.filter { it.isFile && it.length() > 0L }
            ?.sortedBy { it.name.lowercase(Locale.US) }
            .orEmpty()

        for (wf in workspaceFiles) {
            currentCoroutineContext().ensureActive()
            val lower = wf.name.lowercase(Locale.US)
            if (lower == "original.bin" || lower == "manifest.json") continue
            val isReport = lower.endsWith(".json") || lower.endsWith(".txt") || lower.endsWith(".sh")
            if (!isReport) continue
            if (!seenSourceKeys.add("ws:${wf.name}")) continue

            val relPath = allocateUniqueRelPath("reports", wf.name, usedRelPaths)
            val dest = File(outRoot, relPath)
            wf.inputStream().use { inp -> dest.outputStream().use { out -> inp.copyTo(out) } }
            val markers = matchAutomotiveMarkers(wf.name, allowGenericShort = false)
            records.add(
                CollectedArtifactRecord(
                    index = records.size + 1,
                    copiedRelativePath = relPath,
                    originalSourcePath = "workspace/${wf.name}",
                    category = "REPORT",
                    sizeBytes = dest.length(),
                    matchedMarkers = markers,
                    selectionReason = "Отчёт или скрипт анализа из рабочей области"
                )
            )
        }

        // 2. Артефакты в unpacked_all/ и parts/
        onProgress(0.20f, "Проверка распакованных секций и артефактов…")
        val ext4CandidateImages = linkedMapOf<String, File>()

        val unpackedDir = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
        val partsDir = File(workDir, "parts")
        val imgViewerDir = File(workDir, "img_viewer")

        val diskDirsToScan = listOf(unpackedDir, partsDir)
        for (scanRoot in diskDirsToScan) {
            if (!scanRoot.exists() || !scanRoot.isDirectory) continue
            val allFiles = scanRoot.walkTopDown()
                .filter { it.isFile && it.length() > 0L }
                .sortedBy { it.absolutePath.lowercase(Locale.US) }
                .toList()

            for (f in allFiles) {
                currentCoroutineContext().ensureActive()
                val relFromWork = f.relativeTo(workDir).invariantSeparatorsPath
                val lowerName = f.name.lowercase(Locale.US)

                if (lowerName.endsWith(".img") || lowerName.endsWith(".bin")) {
                    if (!Ext4Engine.isSparseImage(f) && Ext4Engine.isExt4Image(f) &&
                        !isEncryptedOrContainerBlob(f)
                    ) {
                        ext4CandidateImages.putIfAbsent(f.absolutePath, f)
                        continue
                    } else if (lowerName.endsWith(".img") && isEncryptedOrContainerBlob(f)) {
                        skippedEncryptedOrUnextracted++
                        continue
                    }
                }

                // Проверка зашифрованных ZIP-секций/архивов
                if (lowerName.endsWith(".zip")) {
                    val zipStats = inspectZipEncryption(f)
                    if (zipStats > 0) {
                        skippedEncryptedOrUnextracted += zipStats
                    }
                    continue
                }

                val decision = evaluateDiskFile(f, relFromWork)
                when (decision) {
                    is ArtifactDecision.Collect -> {
                        if (seenSourceKeys.add("disk:$relFromWork") && f.length() <= MAX_SINGLE_FILE_COPY_BYTES) {
                            val subDir = subDirForCategory(decision.category)
                            val relPath = allocateUniqueRelPath(subDir, buildUniqueHintName(relFromWork), usedRelPaths)
                            val dest = File(outRoot, relPath)
                            f.inputStream().use { inp -> dest.outputStream().use { out -> inp.copyTo(out) } }
                            records.add(
                                CollectedArtifactRecord(
                                    index = records.size + 1,
                                    copiedRelativePath = relPath,
                                    originalSourcePath = relFromWork,
                                    category = decision.category,
                                    sizeBytes = dest.length(),
                                    matchedMarkers = decision.markers,
                                    selectionReason = decision.reason
                                )
                            )
                        }
                    }
                    ArtifactDecision.SkipNoise -> skippedNoise++
                    ArtifactDecision.SkipEncryptedOrUnextracted -> skippedEncryptedOrUnextracted++
                    ArtifactDecision.Ignore -> Unit
                }
            }
        }

        // Добавляем открытые ранее .img из img_viewer и переданные аргументом
        imgViewerDir.listFiles()
            ?.filter { it.isFile && it.length() > 0L }
            ?.forEach { ext4CandidateImages.putIfAbsent(it.absolutePath, it) }
        additionalExt4Images
            .filter { it.exists() && it.isFile && it.length() > 0L }
            .forEach { ext4CandidateImages.putIfAbsent(it.absolutePath, it) }

        // 3. Сканирование валидных EXT4-образов (строго со страховкой от зашифрованных/нераспакованных/Boot/Sparse)
        val validExt4Images = mutableListOf<File>()
        for (candidate in ext4CandidateImages.values) {
            currentCoroutineContext().ensureActive()
            if (Ext4Engine.isSparseImage(candidate) ||
                BootImgEngine.isBootImage(candidate) ||
                !Ext4Engine.isExt4Image(candidate) ||
                isEncryptedOrContainerBlob(candidate)
            ) {
                skippedEncryptedOrUnextracted++
            } else {
                validExt4Images.add(candidate)
            }
        }

        if (validExt4Images.isNotEmpty()) {
            validExt4Images.forEachIndexed { imgIdx, imgFile ->
                currentCoroutineContext().ensureActive()
                val frac = 0.30f + (0.60f * (imgIdx.toFloat() / validExt4Images.size.toFloat()))
                onProgress(frac, "Извлечение APK/XML из ${imgFile.name}…")

                val sb = runCatching { Ext4Engine.parseSuperblock(imgFile) }.getOrNull()
                if (sb == null) {
                    skippedEncryptedOrUnextracted++
                    return@forEachIndexed
                }

                val entries = runCatching { Ext4Engine.walkAllFiles(imgFile, sb) }.getOrNull().orEmpty()
                val sourceTag = imgFile.name.replace(Regex("[^a-zA-Z0-9._-]"), "_")

                for (entry in entries) {
                    currentCoroutineContext().ensureActive()
                    if (entry.isDir || entry.isSymlink || entry.size <= 0L) continue
                    val ext4FullKey = "${imgFile.name}:${entry.fullPath}"
                    if (seenSourceKeys.contains(ext4FullKey)) continue

                    val decision = evaluateExt4Entry(imgFile, sb, entry)
                    when (decision) {
                        is ArtifactDecision.Collect -> {
                            if (entry.size <= MAX_SINGLE_FILE_COPY_BYTES) {
                                seenSourceKeys.add(ext4FullKey)
                                val subDir = subDirForCategory(decision.category)
                                val hintName = "${sourceTag}__${entry.fullPath.trimStart('/')}"
                                val relPath = allocateUniqueRelPath(subDir, hintName, usedRelPaths)
                                val dest = File(outRoot, relPath)
                                val ok = runCatching {
                                    Ext4Engine.extractEntryToTempFile(imgFile, sb, entry, dest)
                                }.isSuccess
                                if (ok && dest.exists() && dest.length() > 0L) {
                                    records.add(
                                        CollectedArtifactRecord(
                                            index = records.size + 1,
                                            copiedRelativePath = relPath,
                                            originalSourcePath = ext4FullKey,
                                            category = decision.category,
                                            sizeBytes = dest.length(),
                                            matchedMarkers = decision.markers,
                                            selectionReason = decision.reason
                                        )
                                    )
                                } else {
                                    runCatching { dest.delete() }
                                }
                            }
                        }
                        ArtifactDecision.SkipNoise -> skippedNoise++
                        ArtifactDecision.SkipEncryptedOrUnextracted -> skippedEncryptedOrUnextracted++
                        ArtifactDecision.Ignore -> Unit
                    }
                }
            }
        }

        onProgress(0.95f, "Запись INDEX.json и INDEX.txt…")
        val apksCount = records.count { it.category == "APK" }
        val xmlConfigsCount = records.count { it.category == "XML_CONFIG" }
        val permissionsCount = records.count { it.category == "PERMISSION" }
        val reportsCount = records.count { it.category == "REPORT" }
        val miscCount = records.count { it.category == "FIRMWARE_ASSET" }

        val indexJsonFile = File(outRoot, INDEX_JSON_NAME)
        val indexTxtFile = File(outRoot, INDEX_TXT_NAME)
        val summary = UsefulArtifactsCollectionSummary(
            targetDirPath = outRoot.absolutePath,
            indexJsonFilePath = indexJsonFile.absolutePath,
            indexTxtFilePath = indexTxtFile.absolutePath,
            generatedAtIso = nowIsoUtc(),
            totalCopiedCount = records.size,
            apksCount = apksCount,
            xmlConfigsCount = xmlConfigsCount,
            permissionsCount = permissionsCount,
            reportsCount = reportsCount,
            miscFirmwareCount = miscCount,
            skippedStockNoiseCount = skippedNoise,
            skippedEncryptedOrUnextractedCount = skippedEncryptedOrUnextracted,
            items = records,
            durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)
        )

        indexJsonFile.writeText(serializeIndexJson(summary), StandardCharsets.UTF_8)
        indexTxtFile.writeText(serializeIndexTxt(summary), StandardCharsets.UTF_8)
        onProgress(1f, "Готово: собрано файлов ${records.size}")
        return summary
    }

    private sealed interface ArtifactDecision {
        data class Collect(
            val category: String,
            val markers: List<String>,
            val reason: String
        ) : ArtifactDecision

        data object SkipNoise : ArtifactDecision
        data object SkipEncryptedOrUnextracted : ArtifactDecision
        data object Ignore : ArtifactDecision
    }

    private fun evaluateDiskFile(file: File, relFromWork: String): ArtifactDecision {
        val normPath = "/" + relFromWork.replace('\\', '/').lowercase(Locale.US)
        val nameLower = file.name.lowercase(Locale.US)

        if (nameLower.endsWith(".json") || nameLower.endsWith(".txt") || nameLower.endsWith(".sh")) {
            val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
            return ArtifactDecision.Collect(
                category = "REPORT",
                markers = markers,
                reason = "Отчёт или текстовый артефакт из распакованного контейнера"
            )
        }

        if (nameLower.endsWith(".kzb") || nameLower.startsWith("autosar") || nameLower.contains("2q0980653")) {
            val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
            return ArtifactDecision.Collect(
                category = "FIRMWARE_ASSET",
                markers = if (markers.isNotEmpty()) markers else listOfNotNull(
                    when {
                        nameLower.endsWith(".kzb") -> "kanzi"
                        nameLower.startsWith("autosar") -> "autosar"
                        else -> null
                    }
                ),
                reason = "Бинарный модуль/ресурс прошивки (AUTOSAR / Kanzi / ECU)"
            )
        }

        if (nameLower.endsWith(".apk") || nameLower.endsWith(".bak")) {
            return classifyApkFile(normPath, nameLower)
        }

        if (nameLower.endsWith(".xml")) {
            val snippet = runCatching {
                file.inputStream().use { inp ->
                    val buf = ByteArray(XML_PEEK_BYTES)
                    val read = inp.read(buf)
                    if (read > 0) String(buf, 0, read, StandardCharsets.UTF_8) else ""
                }
            }.getOrDefault("")
            return classifyXmlFile(normPath, nameLower, snippet)
        }

        if (nameLower.endsWith(".cfg") || nameLower.endsWith(".ini") || nameLower.endsWith(".prop") ||
            nameLower.endsWith(".rc")
        ) {
            val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
            if (markers.isNotEmpty() || OEM_CUSTOM_PATH_PREFIXES.any { normPath.contains(it) }) {
                return ArtifactDecision.Collect(
                    category = "XML_CONFIG",
                    markers = markers,
                    reason = "Автомобильный/OEM конфиг (${markers.joinToString(", ").ifBlank { "нестандартный путь OEM" }})"
                )
            }
            if (STOCK_ANDROID_NOISE_PATHS.any { normPath.contains(it) }) {
                return ArtifactDecision.SkipNoise
            }
        }

        if (isEncryptedOrContainerBlob(file)) {
            return ArtifactDecision.SkipEncryptedOrUnextracted
        }
        return ArtifactDecision.Ignore
    }

    private fun evaluateExt4Entry(
        imgFile: File,
        sb: Ext4Superblock,
        entry: Ext4Entry
    ): ArtifactDecision {
        val normPath = entry.fullPath.lowercase(Locale.US)
        val nameLower = entry.name.lowercase(Locale.US)

        if (nameLower.endsWith(".apk") || nameLower.endsWith(".bak")) {
            return classifyApkFile(normPath, nameLower)
        }

        if (nameLower.endsWith(".kzb") || nameLower.contains("2q0980653")) {
            val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
            return ArtifactDecision.Collect(
                category = "FIRMWARE_ASSET",
                markers = markers.ifEmpty { listOf("kanzi") },
                reason = "Специфичный ассет/калибровка внутри EXT4 (${entry.fullPath})"
            )
        }

        if (nameLower.endsWith(".xml")) {
            if (STOCK_LOCALIZATION_DIR_REGEX.containsMatchIn(normPath) ||
                nameLower == "strings.xml" ||
                nameLower == "arrays.xml" ||
                nameLower == "plurals.xml"
            ) {
                return ArtifactDecision.SkipNoise
            }
            val needsSnippet = isPermissionXmlPath(normPath, nameLower) ||
                normPath.startsWith("/oem/") ||
                normPath.startsWith("/preload/") ||
                normPath.startsWith("/car/") ||
                normPath.startsWith("/vendor/etc/") ||
                normPath.startsWith("/system/etc/") ||
                normPath.startsWith("/etc/")
            val snippet = if (needsSnippet && entry.size <= 512L * 1024L) {
                readExt4Snippet(imgFile, sb, entry)
            } else ""
            return classifyXmlFile(normPath, nameLower, snippet)
        }

        if (nameLower.endsWith(".json") || nameLower.endsWith(".cfg") || nameLower.endsWith(".ini")) {
            if (STOCK_ANDROID_NOISE_PATHS.any { normPath.contains(it) }) {
                return ArtifactDecision.SkipNoise
            }
            val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
            if (markers.isNotEmpty() || OEM_CUSTOM_PATH_PREFIXES.any { normPath.startsWith(it) }) {
                return ArtifactDecision.Collect(
                    category = "XML_CONFIG",
                    markers = markers,
                    reason = "Конфигурация OEM/авто в ${entry.fullPath}"
                )
            }
        }

        return ArtifactDecision.Ignore
    }

    private fun classifyApkFile(normPath: String, nameLower: String): ArtifactDecision {
        val baseName = nameLower.removeSuffix(".apk").removeSuffix(".bak")
        val markers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
        val inOemDir = OEM_CUSTOM_PATH_PREFIXES.any { normPath.contains(it) } ||
            normPath.contains("/vendor/app/") ||
            normPath.contains("/vendor/priv-app/")

        if (markers.isNotEmpty()) {
            return ArtifactDecision.Collect(
                category = "APK",
                markers = markers,
                reason = "Автомобильный APK (${markers.joinToString(", ")})"
            )
        }
        if (STOCK_AOSP_APK_NAMES.contains(baseName)) {
            return ArtifactDecision.SkipNoise
        }
        if (inOemDir) {
            return ArtifactDecision.Collect(
                category = "APK",
                markers = emptyList(),
                reason = "OEM/Vendor APK из каталога прошивки ($normPath)"
            )
        }
        return ArtifactDecision.SkipNoise
    }

    private fun classifyXmlFile(
        normPath: String,
        nameLower: String,
        xmlSnippet: String
    ): ArtifactDecision {
        if (STOCK_LOCALIZATION_DIR_REGEX.containsMatchIn(normPath) ||
            nameLower == "strings.xml" ||
            nameLower == "arrays.xml" ||
            nameLower == "plurals.xml"
        ) {
            return ArtifactDecision.SkipNoise
        }

        val combinedForStrictCheck = if (xmlSnippet.isNotBlank()) "$normPath\n$xmlSnippet" else normPath
        val pathMarkers = matchAutomotiveMarkers(normPath, allowGenericShort = false)
        val contentMarkers = if (xmlSnippet.isNotBlank()) {
            matchAutomotiveMarkers(xmlSnippet, allowGenericShort = false)
        } else {
            emptyList()
        }
        val allMarkers = (pathMarkers + contentMarkers).distinct()
        val hasStrictOem = STRICT_OEM_PERMISSION_AND_CONFIG_MARKERS.any {
            combinedForStrictCheck.lowercase(Locale.US).contains(it)
        }

        if (isPermissionXmlPath(normPath, nameLower)) {
            return if (hasStrictOem) {
                ArtifactDecision.Collect(
                    category = "PERMISSION",
                    markers = allMarkers,
                    reason = "OEM-дескриптор прав с авто/Desay-маркерами (${allMarkers.joinToString(", ")})"
                )
            } else {
                ArtifactDecision.SkipNoise
            }
        }

        if (STOCK_ANDROID_NOISE_PATHS.any { normPath.contains(it) } && !hasStrictOem) {
            return ArtifactDecision.SkipNoise
        }

        val inOemRoot = OEM_CUSTOM_PATH_PREFIXES.any { normPath.contains(it) }
        return if (allMarkers.isNotEmpty() || inOemRoot) {
            ArtifactDecision.Collect(
                category = "XML_CONFIG",
                markers = allMarkers,
                reason = if (allMarkers.isNotEmpty()) {
                    "XML-конфиг с маркерами: ${allMarkers.joinToString(", ")}"
                } else {
                    "XML-конфиг из нестандартного OEM-каталога"
                }
            )
        } else {
            ArtifactDecision.SkipNoise
        }
    }

    private fun isPermissionXmlPath(normPath: String, nameLower: String): Boolean {
        return normPath.contains("/permissions/") ||
            nameLower.startsWith("privapp-permissions") ||
            nameLower.startsWith("android.hardware.") ||
            nameLower.startsWith("android.software.") ||
            nameLower == "platform.xml"
    }

    fun matchAutomotiveMarkers(text: String, allowGenericShort: Boolean = false): List<String> {
        if (text.isBlank()) return emptyList()
        val lower = text.lowercase(Locale.US)
        val found = LinkedHashSet<String>()

        for (noise in NOISY_IDENTIFIERS) {
            // Мы всё равно проверяем точные маркеры, а шум проверяется отдельно
            if (lower == noise) return emptyList()
        }

        for (marker in REAL_AUTO_MARKERS) {
            if (!allowGenericShort && marker in NOISY_SHORT_WORDS) continue
            var from = 0
            while (from <= lower.length - marker.length) {
                val idx = lower.indexOf(marker, from)
                if (idx < 0) break
                val end = idx + marker.length
                val prevOk = idx == 0 || !text[idx - 1].isLetterOrDigit() ||
                    (text[idx].isUpperCase() && text[idx - 1].isLowerCase())
                val nextOk = end == text.length || !text[end].isLetterOrDigit() ||
                    (text[end].isUpperCase() && !text[end - 1].isUpperCase())
                val multiCompound = marker.length >= 5
                if (multiCompound || (prevOk && nextOk)) {
                    // Защита от случайного совпадения внутри шумных идентификаторов
                    val tokenStart = (idx downTo 0).takeWhile { text[it].isLetterOrDigit() || text[it] == '_' }.lastOrNull() ?: idx
                    val tokenEnd = (end until text.length).takeWhile { text[it].isLetterOrDigit() || text[it] == '_' }.lastOrNull()?.plus(1) ?: end
                    val token = lower.substring(tokenStart.coerceAtMost(idx), tokenEnd.coerceAtLeast(end))
                    val noisyHit = NOISY_IDENTIFIERS.any { token.contains(it) } &&
                        STRICT_OEM_PERMISSION_AND_CONFIG_MARKERS.none { token.contains(it) }
                    if (!noisyHit) {
                        found.add(marker)
                        break
                    }
                }
                from = idx + 1
            }
        }
        return found.toList()
    }

    private fun readExt4Snippet(imgFile: File, sb: Ext4Superblock, entry: Ext4Entry): String {
        return runCatching {
            val baos = ByteArrayOutputStream(minOf(entry.size, XML_PEEK_BYTES.toLong()).toInt().coerceAtLeast(64))
            Ext4Engine.streamScanEntryData(imgFile, sb, entry, maxBytes = XML_PEEK_BYTES.toLong()) { chunk, off, len ->
                if (len > 0) baos.write(chunk, off, len)
            }
            baos.toString(StandardCharsets.UTF_8.name())
        }.getOrDefault("")
    }

    private fun inspectZipEncryption(zipFile: File): Int {
        var encCount = 0
        runCatching {
            ZipInputStream(FileInputStream(zipFile).buffered()).use { zis ->
                while (true) {
                    val entry = runCatching { zis.nextEntry }.getOrNull() ?: break
                    if (entry.isDirectory) continue
                    // ZipEntry doesn't directly expose GP bit 0 after getNextEntry unless it throws ZipException on encrypted data;
                    // fallback to ZipSectionReader central directory check if needed
                }
            }
        }
        runCatching {
            RandomAccessFile(zipFile, "r").use { raf ->
                val list = ZipSectionReader.listEntries(raf, 0L, zipFile.length())
                encCount = list.count { it.isEncrypted }
            }
        }
        return encCount
    }

    private fun isEncryptedOrContainerBlob(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < 16L) return false
        return FirmwareEngine.classifyUnopenableAsExt4OrBootReason(file) != null
    }

    private fun subDirForCategory(category: String): String = when (category) {
        "APK" -> "apks"
        "XML_CONFIG" -> "xml_configs"
        "PERMISSION" -> "permissions"
        "REPORT" -> "reports"
        else -> "firmware_misc"
    }

    private fun buildUniqueHintName(relPath: String): String {
        return relPath
            .replace('\\', '/')
            .trimStart('/')
            .removePrefix("unpacked_all/")
            .replace('/', '_')
    }

    private fun allocateUniqueRelPath(
        subDir: String,
        rawFileName: String,
        usedRelPaths: MutableSet<String>
    ): String {
        val sanitized = rawFileName
            .replace('/', '_')
            .replace('\\', '_')
            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
            .trim('_')
            .ifBlank { "artifact.bin" }

        val dotIdx = sanitized.lastIndexOf('.')
        val stem = if (dotIdx > 0) sanitized.substring(0, dotIdx) else sanitized
        val ext = if (dotIdx > 0) sanitized.substring(dotIdx) else ""
        val trimmedStem = if (stem.length > 96) stem.take(96) else stem

        var candidate = "$subDir/$trimmedStem$ext"
        var counter = 2
        while (!usedRelPaths.add(candidate)) {
            candidate = "$subDir/${trimmedStem}_$counter$ext"
            counter++
        }
        return candidate
    }

    fun serializeIndexJson(summary: UsefulArtifactsCollectionSummary): String {
        val sb = StringBuilder(4096)
        sb.append("{\n")
        sb.append("  \"generatedAtIso\": ").append(jsonStr(summary.generatedAtIso)).append(",\n")
        sb.append("  \"targetDirPath\": ").append(jsonStr(summary.targetDirPath)).append(",\n")
        sb.append("  \"totalCopiedCount\": ").append(summary.totalCopiedCount).append(",\n")
        sb.append("  \"countsByCategory\": {\n")
        sb.append("    \"APK\": ").append(summary.apksCount).append(",\n")
        sb.append("    \"XML_CONFIG\": ").append(summary.xmlConfigsCount).append(",\n")
        sb.append("    \"PERMISSION\": ").append(summary.permissionsCount).append(",\n")
        sb.append("    \"REPORT\": ").append(summary.reportsCount).append(",\n")
        sb.append("    \"FIRMWARE_ASSET\": ").append(summary.miscFirmwareCount).append("\n")
        sb.append("  },\n")
        sb.append("  \"skippedStockNoiseCount\": ").append(summary.skippedStockNoiseCount).append(",\n")
        sb.append("  \"skippedEncryptedOrUnextractedCount\": ").append(summary.skippedEncryptedOrUnextractedCount).append(",\n")
        sb.append("  \"durationMs\": ").append(summary.durationMs).append(",\n")
        sb.append("  \"items\": [")
        if (summary.items.isNotEmpty()) sb.append('\n')
        summary.items.forEachIndexed { idx, item ->
            sb.append("    {\n")
            sb.append("      \"index\": ").append(item.index).append(",\n")
            sb.append("      \"copiedRelativePath\": ").append(jsonStr(item.copiedRelativePath)).append(",\n")
            sb.append("      \"originalSourcePath\": ").append(jsonStr(item.originalSourcePath)).append(",\n")
            sb.append("      \"category\": ").append(jsonStr(item.category)).append(",\n")
            sb.append("      \"sizeBytes\": ").append(item.sizeBytes).append(",\n")
            sb.append("      \"matchedMarkers\": [")
            item.matchedMarkers.forEachIndexed { mIdx, m ->
                if (mIdx > 0) sb.append(", ")
                sb.append(jsonStr(m))
            }
            sb.append("],\n")
            sb.append("      \"selectionReason\": ").append(jsonStr(item.selectionReason)).append("\n")
            sb.append("    }")
            if (idx + 1 < summary.items.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")
        return sb.toString()
    }

    fun serializeIndexTxt(summary: UsefulArtifactsCollectionSummary): String = buildString {
        appendLine("ИНДЕКС ПОЛЕЗНЫХ АРТЕФАКТОВ ПРОШИВКИ")
        appendLine("====================================")
        appendLine("Дата (UTC): ${summary.generatedAtIso}")
        appendLine("Каталог: ${summary.targetDirPath}")
        appendLine("Всего скопировано: ${summary.totalCopiedCount}")
        appendLine("  APK: ${summary.apksCount}")
        appendLine("  XML/конфиги: ${summary.xmlConfigsCount}")
        appendLine("  Дескрипторы прав (OEM): ${summary.permissionsCount}")
        appendLine("  Отчёты/скрипты: ${summary.reportsCount}")
        appendLine("  Прочие ассеты (KZB/AUTOSAR): ${summary.miscFirmwareCount}")
        appendLine("Отфильтровано стокового шума Android: ${summary.skippedStockNoiseCount}")
        appendLine("Пропущено зашифрованных/нераспакованных секций: ${summary.skippedEncryptedOrUnextractedCount}")
        appendLine()
        appendLine("СПИСОК СКОПИРОВАННЫХ ФАЙЛОВ:")
        appendLine("----------------------------")
        if (summary.items.isEmpty()) {
            appendLine("(Подходящих файлов не найдено)")
        } else {
            summary.items.forEach { item ->
                val markersStr = if (item.matchedMarkers.isEmpty()) "-" else item.matchedMarkers.joinToString(", ")
                appendLine("[#${item.index}] [${item.category}] ${item.copiedRelativePath} (${item.sizeBytes} Б)")
                appendLine("    Источник: ${item.originalSourcePath}")
                appendLine("    Маркеры: $markersStr")
                appendLine("    Причина: ${item.selectionReason}")
            }
        }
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
                else -> {
                    if (ch.code < 0x20) {
                        out.append("\\u%04x".format(Locale.US, ch.code))
                    } else {
                        out.append(ch)
                    }
                }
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

    private fun cleanDir(dir: File) {
        if (dir.exists()) {
            runCatching { dir.deleteRecursively() }
        }
        dir.mkdirs()
    }
}
