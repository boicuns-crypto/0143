package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.ByteArrayOutputStream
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
import java.util.zip.ZipOutputStream

data class TargetPackageStatus(
    val packageId: String,
    val foundApkCount: Int,
    val foundConfigCount: Int,
    val matchedPaths: List<String>
) {
    val totalCount: Int get() = foundApkCount + foundConfigCount
    val statusLabel: String
        get() = when {
            foundApkCount > 0 -> "APK + конфиги ($totalCount)"
            foundConfigCount > 0 -> "Только конфиги ($foundConfigCount)"
            else -> "Не найдено"
        }
}

data class TargetPackageArtifactRecord(
    val index: Int,
    val kind: String, // "APK" | "CONFIG"
    val matchedPackages: List<String>,
    val detectedApkPackageName: String?,
    val copiedRelativePath: String,
    val originalSourcePath: String,
    val sizeBytes: Long,
    val selectionReason: String
)

data class TargetPackagesCollectionSummary(
    val targetDirPath: String,
    val indexJsonFilePath: String,
    val indexTxtFilePath: String,
    val generatedAtIso: String,
    val totalCopiedCount: Int,
    val apksCount: Int,
    val configsCount: Int,
    val scannedExt4ImagesCount: Int,
    val skippedEncryptedOrUnextractedCount: Int,
    val packageStatuses: List<TargetPackageStatus>,
    val items: List<TargetPackageArtifactRecord>,
    val durationMs: Long
)

object TargetPackagesCollector {

    const val DEV_PACKAGES_DIR_NAME = "dev_packages"
    const val INDEX_JSON_NAME = "INDEX.json"
    const val INDEX_TXT_NAME = "INDEX.txt"

    private const val MAX_CONFIG_READ_BYTES = 512 * 1024L
    private const val MAX_COPY_FILE_BYTES = 192L * 1024L * 1024L

    val TARGET_PACKAGE_IDS: List<String> = listOf(
        "com.android.car",
        "com.desaysv.svadapter",
        "com.desaysv.dsvengmode",
        "com.ebo.driverassistance",
        "com.ebo.adasmaster",
        "com.ebo.mycar",
        "com.ebo.generalcarservice"
    )

    private data class PackageMatcherRule(
        val packageId: String,
        val pathTokens: List<String>,
        val contentTokens: List<String>
    )

    private val PACKAGE_RULES: List<PackageMatcherRule> = listOf(
        PackageMatcherRule(
            packageId = "com.android.car",
            pathTokens = listOf(
                "com.android.car",
                "android.car",
                "/carservice",
                "carservice.apk",
                "carserviceprebuilt",
                "car-service",
                "car_service",
                "carhvac",
                "carsettings"
            ),
            contentTokens = listOf("com.android.car", "android.car.")
        ),
        PackageMatcherRule(
            packageId = "com.desaysv.svadapter",
            pathTokens = listOf("com.desaysv.svadapter", "svadapter"),
            contentTokens = listOf("com.desaysv.svadapter", "svadapter")
        ),
        PackageMatcherRule(
            packageId = "com.desaysv.dsvengmode",
            pathTokens = listOf("com.desaysv.dsvengmode", "dsvengmode"),
            contentTokens = listOf("com.desaysv.dsvengmode", "dsvengmode")
        ),
        PackageMatcherRule(
            packageId = "com.ebo.driverassistance",
            pathTokens = listOf("com.ebo.driverassistance", "driverassistance", "driver_assistance"),
            contentTokens = listOf("com.ebo.driverassistance", "driverassistance")
        ),
        PackageMatcherRule(
            packageId = "com.ebo.adasmaster",
            pathTokens = listOf("com.ebo.adasmaster", "adasmaster", "adas_master"),
            contentTokens = listOf("com.ebo.adasmaster", "adasmaster")
        ),
        PackageMatcherRule(
            packageId = "com.ebo.mycar",
            pathTokens = listOf("com.ebo.mycar", "/mycar", "mycar.apk", "my_car"),
            contentTokens = listOf("com.ebo.mycar")
        ),
        PackageMatcherRule(
            packageId = "com.ebo.generalcarservice",
            pathTokens = listOf("com.ebo.generalcarservice", "generalcarservice", "general_car_service"),
            contentTokens = listOf("com.ebo.generalcarservice", "generalcarservice")
        )
    )

    private val CONFIG_EXTENSIONS = setOf(
        "xml", "json", "prop", "cfg", "ini", "conf", "rc", "sh", "te", "list", "policy", "txt"
    )

    private val LOCALIZATION_PATH_REGEX = Regex(
        """/(values-[a-z]{2,3}(-r[A-Z]{2})?|res/values-[a-z0-9-]+|locale[s]?)/""",
        RegexOption.IGNORE_CASE
    )

    fun targetDir(context: Context): File =
        File(FirmwareEngine.workDir(context), DEV_PACKAGES_DIR_NAME)

    fun indexTxtFile(context: Context): File =
        File(targetDir(context), INDEX_TXT_NAME)

    fun indexJsonFile(context: Context): File =
        File(targetDir(context), INDEX_JSON_NAME)

    suspend fun collectFromContext(
        context: Context,
        additionalExt4Images: List<File> = emptyList(),
        onProgress: (Float, String) -> Unit = { _, _ -> }
    ): TargetPackagesCollectionSummary {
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
    ): TargetPackagesCollectionSummary {
        val startedMs = System.currentTimeMillis()
        workDir.mkdirs()

        val outRoot = File(workDir, DEV_PACKAGES_DIR_NAME)
        cleanDir(outRoot)

        val records = mutableListOf<TargetPackageArtifactRecord>()
        val usedRelPaths = HashSet<String>()
        val seenSourceKeys = HashSet<String>()
        val ext4CandidateImages = linkedMapOf<String, File>()
        var skippedEncryptedOrUnextracted = 0

        val probeDir = File(workDir, ".dev_packages_probe_tmp").apply {
            cleanDir(this)
        }

        try {
            onProgress(0.05f, "Поиск EXT4-образов и распакованных файлов…")
            currentCoroutineContext().ensureActive()

            val unpackedDir = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
            val partsDir = File(workDir, "parts")
            val imgViewerDir = File(workDir, "img_viewer")

            // 1. Сканируем уже распакованные файлы в unpacked_all/ и собираем .img из unpacked_all / parts / img_viewer
            if (unpackedDir.exists() && unpackedDir.isDirectory) {
                val diskApkEntries = mutableListOf<File>()
                val diskConfigEntries = mutableListOf<File>()
                val matchedDiskDirs = linkedMapOf<String, MutableSet<String>>() // parentAbsPath -> packages

                val allFiles = unpackedDir.walkTopDown()
                    .filter { it.isFile && it.length() > 0L }
                    .sortedBy { it.absolutePath.lowercase(Locale.US) }
                    .toList()

                for (f in allFiles) {
                    currentCoroutineContext().ensureActive()
                    val lower = f.name.lowercase(Locale.US)
                    if (lower.endsWith(".img") || lower.endsWith(".bin")) {
                        if (!Ext4Engine.isSparseImage(f) &&
                            runCatching { Ext4Engine.isExt4Image(f) }.getOrDefault(false) &&
                            FirmwareEngine.classifyUnopenableAsExt4OrBootReason(f) == null
                        ) {
                            ext4CandidateImages.putIfAbsent(f.absolutePath, f)
                            continue
                        } else if (lower.endsWith(".img") && FirmwareEngine.classifyUnopenableAsExt4OrBootReason(f) != null) {
                            skippedEncryptedOrUnextracted++
                            continue
                        }
                    }
                    if (lower.endsWith(".zip")) {
                        skippedEncryptedOrUnextracted += countEncryptedZipEntries(f)
                        continue
                    }
                    if (lower.endsWith(".apk") || lower.endsWith(".bak")) {
                        diskApkEntries.add(f)
                    } else if (isConfigCandidateName(lower)) {
                        diskConfigEntries.add(f)
                    }
                }

                // 1a. APK с диска (unpacked_all/)
                for (apkFile in diskApkEntries) {
                    currentCoroutineContext().ensureActive()
                    val relFromUnpacked = apkFile.relativeTo(unpackedDir).invariantSeparatorsPath
                    val sourceKey = "disk:$relFromUnpacked"
                    if (seenSourceKeys.contains(sourceKey)) continue

                    val manifestPkg = readApkPackageNameSafely(apkFile)
                    val matched = matchPackagesForApk(relFromUnpacked, manifestPkg)
                    if (matched.isNotEmpty() && apkFile.length() <= MAX_COPY_FILE_BYTES) {
                        seenSourceKeys.add(sourceKey)
                        val relDest = allocatePreservedPath(relFromUnpacked, usedRelPaths)
                        val destFile = File(outRoot, relDest)
                        destFile.parentFile?.mkdirs()
                        apkFile.inputStream().use { inp -> destFile.outputStream().use { out -> inp.copyTo(out) } }

                        apkFile.parentFile?.absolutePath?.let { pDir ->
                            matchedDiskDirs.getOrPut(pDir) { LinkedHashSet() }.addAll(matched)
                        }

                        val reason = buildApkSelectionReason(manifestPkg, matched)
                        records.add(
                            TargetPackageArtifactRecord(
                                index = records.size + 1,
                                kind = "APK",
                                matchedPackages = matched,
                                detectedApkPackageName = manifestPkg,
                                copiedRelativePath = relDest,
                                originalSourcePath = "unpacked_all/$relFromUnpacked",
                                sizeBytes = destFile.length(),
                                selectionReason = reason
                            )
                        )
                    }
                }

                // 1b. Связанные конфиги с диска (unpacked_all/)
                for (cfgFile in diskConfigEntries) {
                    currentCoroutineContext().ensureActive()
                    val relFromUnpacked = cfgFile.relativeTo(unpackedDir).invariantSeparatorsPath
                    val sourceKey = "disk:$relFromUnpacked"
                    if (seenSourceKeys.contains(sourceKey)) continue
                    if (isStockLocalizationPath("/$relFromUnpacked", cfgFile.name.lowercase(Locale.US))) continue

                    val dirMatched = cfgFile.parentFile?.absolutePath?.let { matchedDiskDirs[it] }?.toList().orEmpty()
                    val snippet = if (cfgFile.length() <= MAX_CONFIG_READ_BYTES) {
                        runCatching { cfgFile.readText(StandardCharsets.UTF_8) }.getOrDefault("")
                    } else {
                        readPrefixText(cfgFile, MAX_CONFIG_READ_BYTES.toInt())
                    }
                    val matched = (dirMatched + matchPackagesForConfig("/$relFromUnpacked", snippet)).distinct()
                    if (matched.isNotEmpty() && cfgFile.length() <= MAX_COPY_FILE_BYTES) {
                        seenSourceKeys.add(sourceKey)
                        val relDest = allocatePreservedPath(relFromUnpacked, usedRelPaths)
                        val destFile = File(outRoot, relDest)
                        destFile.parentFile?.mkdirs()
                        cfgFile.inputStream().use { inp -> destFile.outputStream().use { out -> inp.copyTo(out) } }
                        records.add(
                            TargetPackageArtifactRecord(
                                index = records.size + 1,
                                kind = "CONFIG",
                                matchedPackages = matched,
                                detectedApkPackageName = null,
                                copiedRelativePath = relDest,
                                originalSourcePath = "unpacked_all/$relFromUnpacked",
                                sizeBytes = destFile.length(),
                                selectionReason = buildConfigSelectionReason(dirMatched.isNotEmpty(), matched)
                            )
                        )
                    }
                }
            }

            if (partsDir.exists() && partsDir.isDirectory) {
                partsDir.walkTopDown()
                    .filter { it.isFile && it.length() > 0L }
                    .forEach { f ->
                        val low = f.name.lowercase(Locale.US)
                        if (low.endsWith(".img") || low.endsWith(".bin")) {
                            if (FirmwareEngine.classifyUnopenableAsExt4OrBootReason(f) == null) {
                                ext4CandidateImages.putIfAbsent(f.absolutePath, f)
                            }
                        } else if (low.endsWith(".zip")) {
                            skippedEncryptedOrUnextracted += countEncryptedZipEntries(f)
                        }
                    }
            }

            imgViewerDir.listFiles()
                ?.filter { it.isFile && it.length() > 0L }
                ?.forEach { ext4CandidateImages.putIfAbsent(it.absolutePath, it) }

            additionalExt4Images
                .filter { it.exists() && it.isFile && it.length() > 0L }
                .forEach { ext4CandidateImages.putIfAbsent(it.absolutePath, it) }

            // 2. Отбираем валидные EXT4-образы (со страховкой от шифрованных / не-EXT4)
            val validExt4Images = mutableListOf<File>()
            for (candidate in ext4CandidateImages.values) {
                currentCoroutineContext().ensureActive()
                if (FirmwareEngine.classifyUnopenableAsExt4OrBootReason(candidate) != null) {
                    skippedEncryptedOrUnextracted++
                } else {
                    validExt4Images.add(candidate)
                }
            }

            // 3. Сканирование каждого EXT4-образа: сначала APK (с чтением AndroidManifest.xml), затем связанные конфиги
            validExt4Images.forEachIndexed { imgIdx, imgFile ->
                currentCoroutineContext().ensureActive()
                val imgBaseFrac = 0.15f + 0.78f * (imgIdx.toFloat() / validExt4Images.size.toFloat())
                val imgSpanFrac = 0.78f / validExt4Images.size.toFloat()
                onProgress(imgBaseFrac, "Индексация ${imgFile.name}…")

                val sb = runCatching { Ext4Engine.parseSuperblock(imgFile) }.getOrNull()
                if (sb == null) {
                    skippedEncryptedOrUnextracted++
                    return@forEachIndexed
                }

                val entries = runCatching { Ext4Engine.walkAllFiles(imgFile, sb) }.getOrNull().orEmpty()
                val apkEntries = entries
                    .filter { !it.isDir && !it.isSymlink && it.size > 0L && isApkFileName(it.name) }
                    .sortedBy { it.fullPath.lowercase(Locale.US) }
                val configEntries = entries
                    .filter {
                        !it.isDir && !it.isSymlink && it.size > 0L &&
                            !isApkFileName(it.name) &&
                            isConfigCandidateName(it.name.lowercase(Locale.US))
                    }
                    .sortedBy { it.fullPath.lowercase(Locale.US) }

                val safeImgPrefix = sanitizeSegment(imgFile.name)
                val matchedApkDirsInImg = linkedMapOf<String, MutableSet<String>>() // parentDirPath -> packages

                val totalImgSteps = (apkEntries.size + configEntries.size).coerceAtLeast(1)
                var doneSteps = 0

                // 3a. APK внутри EXT4
                for (entry in apkEntries) {
                    currentCoroutineContext().ensureActive()
                    doneSteps++
                    if (doneSteps % 4 == 1) {
                        onProgress(
                            (imgBaseFrac + imgSpanFrac * (doneSteps.toFloat() / totalImgSteps.toFloat())).coerceIn(0.15f, 0.93f),
                            "${imgFile.name}: APK ${entry.name}"
                        )
                    }

                    val ext4Key = "${imgFile.name}:${entry.fullPath}"
                    if (seenSourceKeys.contains(ext4Key)) continue
                    if (entry.size > MAX_COPY_FILE_BYTES) continue

                    val tempApk = File(probeDir, "apk_${System.nanoTime()}.apk")
                    try {
                        val extractOk = runCatching {
                            Ext4Engine.extractEntryToTempFile(imgFile, sb, entry, tempApk)
                        }.isSuccess
                        if (!extractOk || !tempApk.exists() || tempApk.length() <= 0L) continue

                        val manifestPkg = readApkPackageNameSafely(tempApk)
                        val matched = matchPackagesForApk(entry.fullPath, manifestPkg)
                        if (matched.isNotEmpty()) {
                            seenSourceKeys.add(ext4Key)
                            val desiredRel = "$safeImgPrefix/${entry.fullPath.trimStart('/')}"
                            val relDest = allocatePreservedPath(desiredRel, usedRelPaths)
                            val destFile = File(outRoot, relDest)
                            destFile.parentFile?.mkdirs()

                            moveOrCopyFile(tempApk, destFile)

                            matchedApkDirsInImg
                                .getOrPut(entry.parentDirPath) { LinkedHashSet() }
                                .addAll(matched)

                            records.add(
                                TargetPackageArtifactRecord(
                                    index = records.size + 1,
                                    kind = "APK",
                                    matchedPackages = matched,
                                    detectedApkPackageName = manifestPkg,
                                    copiedRelativePath = relDest,
                                    originalSourcePath = ext4Key,
                                    sizeBytes = destFile.length(),
                                    selectionReason = buildApkSelectionReason(manifestPkg, matched)
                                )
                            )
                        }
                    } finally {
                        if (tempApk.exists()) {
                            runCatching { tempApk.delete() }
                        }
                    }
                }

                // 3b. Связанные конфиги внутри EXT4
                for (entry in configEntries) {
                    currentCoroutineContext().ensureActive()
                    doneSteps++
                    val ext4Key = "${imgFile.name}:${entry.fullPath}"
                    if (seenSourceKeys.contains(ext4Key)) continue
                    val normPath = entry.fullPath.lowercase(Locale.US)
                    val nameLower = entry.name.lowercase(Locale.US)
                    if (isStockLocalizationPath(normPath, nameLower)) continue
                    if (entry.size > MAX_COPY_FILE_BYTES) continue

                    val siblingMatched = matchedApkDirsInImg.entries
                        .firstOrNull { (apkDir, _) ->
                            entry.parentDirPath == apkDir ||
                                (apkDir.length > 1 && entry.parentDirPath.startsWith("$apkDir/"))
                        }
                        ?.value
                        ?.toList()
                        .orEmpty()

                    val pathMatched = matchPackagesForPath(normPath)
                    val shouldReadContent = entry.size <= MAX_CONFIG_READ_BYTES && (
                        siblingMatched.isNotEmpty() ||
                            pathMatched.isNotEmpty() ||
                            isLikelyPackageConfigLocation(normPath)
                        )
                    val contentSnippet = if (shouldReadContent) {
                        readExt4ConfigSnippet(imgFile, sb, entry)
                    } else {
                        ""
                    }
                    val contentMatched = if (contentSnippet.isNotBlank()) {
                        matchPackagesForContent(contentSnippet)
                    } else {
                        emptyList()
                    }
                    val allMatched = (siblingMatched + pathMatched + contentMatched).distinct()
                    if (allMatched.isEmpty()) continue

                    seenSourceKeys.add(ext4Key)
                    val desiredRel = "$safeImgPrefix/${entry.fullPath.trimStart('/')}"
                    val relDest = allocatePreservedPath(desiredRel, usedRelPaths)
                    val destFile = File(outRoot, relDest)
                    destFile.parentFile?.mkdirs()

                    val copied = runCatching {
                        Ext4Engine.extractEntryToTempFile(imgFile, sb, entry, destFile)
                    }.isSuccess
                    if (copied && destFile.exists() && destFile.length() > 0L) {
                        records.add(
                            TargetPackageArtifactRecord(
                                index = records.size + 1,
                                kind = "CONFIG",
                                matchedPackages = allMatched,
                                detectedApkPackageName = null,
                                copiedRelativePath = relDest,
                                originalSourcePath = ext4Key,
                                sizeBytes = destFile.length(),
                                selectionReason = buildConfigSelectionReason(siblingMatched.isNotEmpty(), allMatched)
                            )
                        )
                    } else {
                        runCatching { destFile.delete() }
                    }
                }
            }

            onProgress(0.95f, "Формирование индексного списка (INDEX.txt / INDEX.json)…")
            val pkgStatuses = TARGET_PACKAGE_IDS.map { pkgId ->
                val matchingRecords = records.filter { pkgId in it.matchedPackages }
                TargetPackageStatus(
                    packageId = pkgId,
                    foundApkCount = matchingRecords.count { it.kind == "APK" },
                    foundConfigCount = matchingRecords.count { it.kind == "CONFIG" },
                    matchedPaths = matchingRecords.map { it.copiedRelativePath }
                )
            }

            val indexJsonFile = File(outRoot, INDEX_JSON_NAME)
            val indexTxtFile = File(outRoot, INDEX_TXT_NAME)
            val summary = TargetPackagesCollectionSummary(
                targetDirPath = outRoot.absolutePath,
                indexJsonFilePath = indexJsonFile.absolutePath,
                indexTxtFilePath = indexTxtFile.absolutePath,
                generatedAtIso = nowIsoUtc(),
                totalCopiedCount = records.size,
                apksCount = records.count { it.kind == "APK" },
                configsCount = records.count { it.kind == "CONFIG" },
                scannedExt4ImagesCount = validExt4Images.size,
                skippedEncryptedOrUnextractedCount = skippedEncryptedOrUnextracted,
                packageStatuses = pkgStatuses,
                items = records,
                durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)
            )

            indexJsonFile.writeText(serializeIndexJson(summary), StandardCharsets.UTF_8)
            indexTxtFile.writeText(serializeIndexTxt(summary), StandardCharsets.UTF_8)
            onProgress(1f, "Готово: скопировано файлов ${records.size}")
            return summary
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }
    }

    fun exportDirectoryToZip(sourceDir: File, outputStream: OutputStream): Int {
        require(sourceDir.exists() && sourceDir.isDirectory) {
            "Папка ${sourceDir.name} ещё не создана"
        }
        val files = sourceDir.walkTopDown()
            .filter { it.isFile }
            .sortedBy { it.relativeTo(sourceDir).invariantSeparatorsPath.lowercase(Locale.US) }
            .toList()
        require(files.isNotEmpty()) { "В папке ${sourceDir.name} нет файлов для экспорта" }

        val buf = ByteArray(64 * 1024)
        ZipOutputStream(outputStream.buffered()).use { zos ->
            for (file in files) {
                val relPath = file.relativeTo(sourceDir).invariantSeparatorsPath.trimStart('/')
                if (relPath.isBlank()) continue
                zos.putNextEntry(ZipEntry(relPath))
                FileInputStream(file).use { inp ->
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

    internal fun matchPackagesForApk(pathOrName: String, manifestPackageName: String?): List<String> {
        val matched = LinkedHashSet<String>()
        val pkgLow = manifestPackageName?.trim()?.lowercase(Locale.US).orEmpty()
        if (pkgLow.isNotEmpty()) {
            for (rule in PACKAGE_RULES) {
                if (pkgLow == rule.packageId || pkgLow.startsWith("${rule.packageId}.")) {
                    matched.add(rule.packageId)
                }
            }
            if (matched.isNotEmpty()) {
                return matched.toList()
            }
        }

        // Если manifest package отсутствует (или нестандартный/заглушка), сверяем по имени/пути APK
        val normPath = "/" + pathOrName.replace('\\', '/').trimStart('/').lowercase(Locale.US)
        val fileBase = normPath.substringAfterLast('/').removeSuffix(".apk").removeSuffix(".bak")
        for (rule in PACKAGE_RULES) {
            if (rule.packageId == "com.android.car") {
                val isCarServiceApk = fileBase == "carservice" ||
                    fileBase == "carserviceprebuilt" ||
                    fileBase.startsWith("com.android.car") ||
                    normPath.contains("/carservice/") ||
                    normPath.contains("/com.android.car/")
                if (isCarServiceApk) {
                    matched.add(rule.packageId)
                }
            } else {
                if (rule.pathTokens.any { token -> normPath.contains(token) }) {
                    matched.add(rule.packageId)
                }
            }
        }
        return matched.toList()
    }

    internal fun matchPackagesForConfig(path: String, content: String): List<String> {
        val normPath = "/" + path.replace('\\', '/').trimStart('/').lowercase(Locale.US)
        val fromPath = matchPackagesForPath(normPath)
        val fromContent = if (content.isNotBlank()) matchPackagesForContent(content) else emptyList()
        return (fromPath + fromContent).distinct()
    }

    private fun matchPackagesForPath(normPathLower: String): List<String> {
        val matched = LinkedHashSet<String>()
        for (rule in PACKAGE_RULES) {
            if (rule.packageId == "com.android.car") {
                val carCfgMatch = normPathLower.contains("com.android.car") ||
                    normPathLower.contains("android.car.xml") ||
                    normPathLower.contains("carservice") ||
                    normPathLower.contains("car_service") ||
                    normPathLower.contains("car_config") ||
                    normPathLower.contains("/etc/car/")
                if (carCfgMatch) matched.add(rule.packageId)
            } else {
                if (rule.pathTokens.any { token -> normPathLower.contains(token) }) {
                    matched.add(rule.packageId)
                }
            }
        }
        return matched.toList()
    }

    private fun matchPackagesForContent(content: String): List<String> {
        val low = content.lowercase(Locale.US)
        val matched = LinkedHashSet<String>()
        for (rule in PACKAGE_RULES) {
            if (rule.contentTokens.any { token -> low.contains(token) }) {
                matched.add(rule.packageId)
            }
        }
        return matched.toList()
    }

    private fun readApkPackageNameSafely(apkFile: File): String? {
        return runCatching {
            val entries = ZipSectionReader.listEntriesFromPartFile(apkFile)
            val manifestEntry = entries.firstOrNull {
                it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
            } ?: return@runCatching null
            if (manifestEntry.isEncrypted) return@runCatching null
            RandomAccessFile(apkFile, "r").use { raf ->
                val xmlBytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                    raf = raf,
                    baseOffset = 0L,
                    sectionSize = apkFile.length(),
                    entry = manifestEntry,
                    maxBytes = 512 * 1024
                )
                ApkManifestParser.parse(xmlBytes)?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            }
        }.getOrNull()
    }

    private fun readExt4ConfigSnippet(imgFile: File, sb: Ext4Superblock, entry: Ext4Entry): String {
        return runCatching {
            val baos = ByteArrayOutputStream(minOf(entry.size, MAX_CONFIG_READ_BYTES).toInt().coerceAtLeast(64))
            Ext4Engine.streamScanEntryData(imgFile, sb, entry, maxBytes = MAX_CONFIG_READ_BYTES) { chunk, off, len ->
                if (len > 0) baos.write(chunk, off, len)
            }
            baos.toString(StandardCharsets.UTF_8.name())
        }.getOrDefault("")
    }

    private fun isApkFileName(name: String): Boolean {
        val low = name.lowercase(Locale.US)
        return low.endsWith(".apk") || low.endsWith(".apk.bak")
    }

    private fun isConfigCandidateName(nameLower: String): Boolean {
        val ext = nameLower.substringAfterLast('.', "")
        return ext in CONFIG_EXTENSIONS
    }

    private fun isStockLocalizationPath(normPathLower: String, nameLower: String): Boolean {
        return LOCALIZATION_PATH_REGEX.containsMatchIn(normPathLower) ||
            nameLower == "strings.xml" ||
            nameLower == "arrays.xml" ||
            nameLower == "plurals.xml"
    }

    private fun isLikelyPackageConfigLocation(normPathLower: String): Boolean {
        return normPathLower.contains("/etc/") ||
            normPathLower.contains("/oem/") ||
            normPathLower.contains("/preload/") ||
            normPathLower.contains("/car/") ||
            normPathLower.contains("/hmi/") ||
            normPathLower.contains("/product/") ||
            normPathLower.contains("/odm/") ||
            normPathLower.endsWith("build.prop")
    }

    private fun countEncryptedZipEntries(zipFile: File): Int {
        return runCatching {
            RandomAccessFile(zipFile, "r").use { raf ->
                ZipSectionReader.listEntries(raf, 0L, zipFile.length()).count { it.isEncrypted }
            }
        }.getOrDefault(0)
    }

    private fun buildApkSelectionReason(manifestPkg: String?, matched: List<String>): String {
        val pkgList = matched.joinToString(", ")
        return if (!manifestPkg.isNullOrBlank()) {
            "APK пакета $manifestPkg (совпадение: $pkgList)"
        } else {
            "APK по имени/пути целевого пакета ($pkgList)"
        }
    }

    private fun buildConfigSelectionReason(fromApkDir: Boolean, matched: List<String>): String {
        val pkgList = matched.joinToString(", ")
        return if (fromApkDir) {
            "Конфиг из каталога APK или ссылка на пакет ($pkgList)"
        } else {
            "Конфиг/permissions со ссылкой на пакет ($pkgList)"
        }
    }

    private fun allocatePreservedPath(
        desiredRelativePath: String,
        usedRelPaths: MutableSet<String>
    ): String {
        val segments = desiredRelativePath
            .replace('\\', '/')
            .split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .map { sanitizeSegment(it) }
            .ifEmpty { listOf("artifact.bin") }

        val dirPart = if (segments.size > 1) segments.dropLast(1).joinToString("/") else ""
        val filePart = segments.last()
        val dotIdx = filePart.lastIndexOf('.')
        val stem = if (dotIdx > 0) filePart.substring(0, dotIdx) else filePart
        val ext = if (dotIdx > 0) filePart.substring(dotIdx) else ""

        fun join(fName: String): String = if (dirPart.isEmpty()) fName else "$dirPart/$fName"

        var candidate = join("$stem$ext")
        var counter = 2
        while (!usedRelPaths.add(candidate)) {
            candidate = join("${stem}_$counter$ext")
            counter++
        }
        return candidate
    }

    private fun sanitizeSegment(seg: String): String {
        return seg.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            .trim('_')
            .ifBlank { "item" }
    }

    private fun moveOrCopyFile(src: File, dest: File) {
        if (dest.exists()) dest.delete()
        if (!src.renameTo(dest)) {
            src.inputStream().use { inp -> dest.outputStream().use { out -> inp.copyTo(out) } }
            runCatching { src.delete() }
        }
    }

    private fun readPrefixText(file: File, maxBytes: Int): String {
        return runCatching {
            file.inputStream().use { inp ->
                val buf = ByteArray(maxBytes)
                val n = inp.read(buf)
                if (n > 0) String(buf, 0, n, StandardCharsets.UTF_8) else ""
            }
        }.getOrDefault("")
    }

    fun serializeIndexJson(summary: TargetPackagesCollectionSummary): String {
        val sb = StringBuilder(4096)
        sb.append("{\n")
        sb.append("  \"generatedAtIso\": ").append(jsonStr(summary.generatedAtIso)).append(",\n")
        sb.append("  \"targetDirPath\": ").append(jsonStr(summary.targetDirPath)).append(",\n")
        sb.append("  \"totalCopiedCount\": ").append(summary.totalCopiedCount).append(",\n")
        sb.append("  \"apksCount\": ").append(summary.apksCount).append(",\n")
        sb.append("  \"configsCount\": ").append(summary.configsCount).append(",\n")
        sb.append("  \"scannedExt4ImagesCount\": ").append(summary.scannedExt4ImagesCount).append(",\n")
        sb.append("  \"skippedEncryptedOrUnextractedCount\": ").append(summary.skippedEncryptedOrUnextractedCount).append(",\n")
        sb.append("  \"durationMs\": ").append(summary.durationMs).append(",\n")

        sb.append("  \"targetPackages\": [")
        if (summary.packageStatuses.isNotEmpty()) sb.append('\n')
        summary.packageStatuses.forEachIndexed { idx, st ->
            sb.append("    {\n")
            sb.append("      \"packageId\": ").append(jsonStr(st.packageId)).append(",\n")
            sb.append("      \"foundApkCount\": ").append(st.foundApkCount).append(",\n")
            sb.append("      \"foundConfigCount\": ").append(st.foundConfigCount).append(",\n")
            sb.append("      \"status\": ").append(jsonStr(st.statusLabel)).append(",\n")
            sb.append("      \"matchedPaths\": [")
            st.matchedPaths.forEachIndexed { pIdx, p ->
                if (pIdx > 0) sb.append(", ")
                sb.append(jsonStr(p))
            }
            sb.append("]\n")
            sb.append("    }")
            if (idx + 1 < summary.packageStatuses.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"items\": [")
        if (summary.items.isNotEmpty()) sb.append('\n')
        summary.items.forEachIndexed { idx, item ->
            sb.append("    {\n")
            sb.append("      \"index\": ").append(item.index).append(",\n")
            sb.append("      \"kind\": ").append(jsonStr(item.kind)).append(",\n")
            sb.append("      \"matchedPackages\": [")
            item.matchedPackages.forEachIndexed { mIdx, m ->
                if (mIdx > 0) sb.append(", ")
                sb.append(jsonStr(m))
            }
            sb.append("],\n")
            sb.append("      \"detectedApkPackageName\": ")
            sb.append(item.detectedApkPackageName?.let { jsonStr(it) } ?: "null")
            sb.append(",\n")
            sb.append("      \"copiedRelativePath\": ").append(jsonStr(item.copiedRelativePath)).append(",\n")
            sb.append("      \"originalSourcePath\": ").append(jsonStr(item.originalSourcePath)).append(",\n")
            sb.append("      \"sizeBytes\": ").append(item.sizeBytes).append(",\n")
            sb.append("      \"selectionReason\": ").append(jsonStr(item.selectionReason)).append("\n")
            sb.append("    }")
            if (idx + 1 < summary.items.size) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")
        return sb.toString()
    }

    fun serializeIndexTxt(summary: TargetPackagesCollectionSummary): String = buildString {
        appendLine("ИНДЕКС ПАКЕТОВ РАЗРАБОТКИ (APK + СВЯЗАННЫЕ КОНФИГИ)")
        appendLine("====================================================")
        appendLine("Дата (UTC): ${summary.generatedAtIso}")
        appendLine("Папка: ${summary.targetDirPath}")
        appendLine("Скопировано файлов: ${summary.totalCopiedCount} (APK: ${summary.apksCount}, конфиги: ${summary.configsCount})")
        appendLine("Просканировано EXT4-образов: ${summary.scannedExt4ImagesCount}")
        appendLine("Пропущено зашифрованных/нераспакованных секций: ${summary.skippedEncryptedOrUnextractedCount}")
        appendLine()
        appendLine("СВОДКА ПО ЦЕЛЕВЫМ ПАКЕТАМ:")
        appendLine("---------------------------")
        summary.packageStatuses.forEach { st ->
            appendLine("• ${st.packageId}: ${st.statusLabel}")
        }
        appendLine()
        appendLine("СПИСОК СКОПИРОВАННЫХ ФАЙЛОВ (С СОХРАНЕНИЕМ ПУТЕЙ):")
        appendLine("--------------------------------------------------")
        if (summary.items.isEmpty()) {
            appendLine("(Целевые APK и связанные конфиги в текущих образах не найдены)")
        } else {
            summary.items.forEach { item ->
                val pkgs = item.matchedPackages.joinToString(", ")
                val detected = item.detectedApkPackageName?.let { " | manifest=$it" }.orEmpty()
                appendLine("[#${item.index}] [${item.kind}] ${item.copiedRelativePath} (${item.sizeBytes} Б)")
                appendLine("    Пакеты: $pkgs$detected")
                appendLine("    Источник: ${item.originalSourcePath}")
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
