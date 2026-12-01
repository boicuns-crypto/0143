package com.example.fwtool

import android.content.Context
import android.net.Uri
import java.io.BufferedWriter
import java.io.File
import java.io.OutputStreamWriter
import java.io.Writer
import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.math.roundToLong

data class BatchAuditAppRecord(
    val path: String,
    val packageName: String,
    val appName: String,
    val sharedUserId: String? = null,
    val sizeMb: Double,
    val activitiesCount: Int,
    val preliminaryRisk: String,
    val action: String,
    val stringsCount: Int
)

data class BatchAuditStringRecord(
    val packageName: String,
    val index: Int,
    val original: String,
    val translation: String = ""
)

data class BatchAuditDocument(
    val format: String = BatchAuditEngine.FORMAT_V1,
    val imageName: String,
    val apps: List<BatchAuditAppRecord>,
    val strings: List<BatchAuditStringRecord>
)

data class BatchAuditExportStats(
    val appsCount: Int,
    val criticalCount: Int,
    val stringsCount: Int,
    val outputBytes: Long
)

data class BatchExt4PatchInfo(
    val originalPath: String,
    val currentPath: String,
    val isDisabled: Boolean,
    val patchedByteOffset: Long,
    val summary: String
)

data class BatchImportResult(
    val disabledCount: Int,
    val enabledCount: Int,
    val skippedCriticalCount: Int,
    val translatedApkCount: Int,
    val translatedStringsApplied: Int,
    val translatedOutDir: String,
    val patches: List<BatchExt4PatchInfo>,
    val logLines: List<String>
)

object BatchAuditEngine {

    const val FORMAT_V1 = "firmware_bin_tool_batch_v1"

    val BATCH_SCAN_ROOTS = listOf(
        "/app",
        "/priv-app",
        "/system/app",
        "/system/priv-app",
        "/vendor/app",
        "/vendor/priv-app"
    )

    val HEADUNIT_WHITELIST_PACKAGES = setOf(
        "com.ebo.settings",
        "com.ebo.dialer",
        "com.ebo.home",
        "com.ebo.tuner",
        "com.ebo.weather",
        "com.ebo.mediacenter",
        "com.ebo.rvc",
        "com.ebo.media",
        "com.ebo.btmusic"
    )

    val AOSP_BLACKLIST_PACKAGES = setOf(
        "com.android.phone",
        "com.android.bluetooth",
        "com.android.settings",
        "com.android.systemui",
        "com.android.webview"
    )

    fun shouldExtractStringsForPackage(
        packageName: String,
        risk: DebloatRisk
    ): Boolean {
        val normPkg = packageName.trim().lowercase(Locale.US)
        if (normPkg in AOSP_BLACKLIST_PACKAGES) return false
        if (normPkg in HEADUNIT_WHITELIST_PACKAGES) return true
        return risk != DebloatRisk.CRITICAL
    }

    fun mapRiskToBatchString(risk: DebloatRisk): String = when (risk) {
        DebloatRisk.SAFE -> "SAFE_TO_DISABLE"
        DebloatRisk.CAUTION -> "CAUTION"
        DebloatRisk.CRITICAL -> "CRITICAL"
    }

    fun buildBatchAuditDocumentFromExt4(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        imageName: String,
        onProgress: (fraction: Float?, message: String) -> Unit
    ): BatchAuditDocument {
        onProgress(null, "Поиск APK и .bak в системных каталогах…")
        val apkEntries = Ext4Engine.findAllApks(
            imgFile = imgFile,
            superblock = superblock,
            roots = BATCH_SCAN_ROOTS,
            includeBak = true
        ) { dir, found ->
            onProgress(null, "Сканирую $dir (найдено: $found)…")
        }
        if (apkEntries.isEmpty()) {
            return BatchAuditDocument(
                format = FORMAT_V1,
                imageName = imageName,
                apps = emptyList(),
                strings = emptyList()
            )
        }

        val probeDir = File(context.cacheDir, "batch_audit_probe").apply { mkdirs() }
        val appRecords = ArrayList<BatchAuditAppRecord>(apkEntries.size)
        val stringRecords = ArrayList<BatchAuditStringRecord>(1024)

        try {
            apkEntries.forEachIndexed { idx, entry ->
                val frac = (idx.toFloat() / apkEntries.size.toFloat()).coerceIn(0f, 1f)
                onProgress(frac, "Аудит (${idx + 1}/${apkEntries.size}): ${entry.name}")

                val tempApk = File(probeDir, "batch_${idx}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tempApk)

                    val inspected = ApkInspector.inspect(
                        context = context,
                        apkFile = tempApk,
                        fallbackName = entry.name,
                        includeUiPreviewGallery = false
                    )
                    val pkgName = if (inspected.packageName == "Не определён" || inspected.packageName.isBlank()) {
                        entry.name.substringBeforeLast('.')
                    } else {
                        inspected.packageName
                    }

                    val (risk, _) = DebloatAnalyzer.classifyApp(
                        packageName = pkgName,
                        fileName = entry.name,
                        fullPath = entry.fullPath,
                        sharedUserId = inspected.sharedUserId
                    )
                    val riskStr = mapRiskToBatchString(risk)
                    val actionStr = if (entry.isBak) "disable" else "review"
                    val sizeMb = ((entry.size / (1024.0 * 1024.0)) * 100.0).roundToLong() / 100.0

                    var extractedStringsCount = 0
                    if (shouldExtractStringsForPackage(pkgName, risk)) {
                        val arscPool = runCatching {
                            ArscTranslatorEngine.loadStringsFromApk(tempApk)
                        }.getOrNull()

                        if (arscPool != null) {
                            for (item in arscPool.entries) {
                                if (ArscTranslatorEngine.isUsefulBatchUiString(item.original)) {
                                    stringRecords.add(
                                        BatchAuditStringRecord(
                                            packageName = pkgName,
                                            index = item.index,
                                            original = item.original,
                                            translation = ""
                                        )
                                    )
                                    extractedStringsCount++
                                }
                            }
                        }
                    }

                    appRecords.add(
                        BatchAuditAppRecord(
                            path = entry.fullPath,
                            packageName = pkgName,
                            appName = inspected.rawAppName,
                            sharedUserId = inspected.sharedUserId,
                            sizeMb = sizeMb,
                            activitiesCount = inspected.activities.size,
                            preliminaryRisk = riskStr,
                            action = actionStr,
                            stringsCount = extractedStringsCount
                        )
                    )
                } finally {
                    // КРИТИЧНО: сразу удаляем временный APK, чтобы не забивать память телефона
                    if (tempApk.exists()) {
                        tempApk.delete()
                    }
                }
            }
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }

        return BatchAuditDocument(
            format = FORMAT_V1,
            imageName = imageName,
            apps = appRecords,
            strings = stringRecords
        )
    }

    fun writeBatchAuditJson(doc: BatchAuditDocument, writer: Writer): Long {
        val bw = if (writer is BufferedWriter) writer else BufferedWriter(writer, 64 * 1024)
        var bytesApprox = 0L

        fun emit(s: String) {
            bw.write(s)
            bytesApprox += s.toByteArray(StandardCharsets.UTF_8).size
        }

        emit("{\n")
        emit("  \"format\": \"${ArscTranslatorEngine.escapeJsonString(doc.format)}\",\n")
        emit("  \"imageName\": \"${ArscTranslatorEngine.escapeJsonString(doc.imageName)}\",\n")
        emit("  \"apps\": [\n")
        doc.apps.forEachIndexed { idx, app ->
            val comma = if (idx == doc.apps.lastIndex) "" else ","
            val sizeStr = String.format(Locale.US, "%.2f", app.sizeMb)
            emit("    {\n")
            emit("      \"path\": \"${ArscTranslatorEngine.escapeJsonString(app.path)}\",\n")
            emit("      \"packageName\": \"${ArscTranslatorEngine.escapeJsonString(app.packageName)}\",\n")
            emit("      \"appName\": \"${ArscTranslatorEngine.escapeJsonString(app.appName)}\",\n")
            if (!app.sharedUserId.isNullOrBlank()) {
                emit("      \"sharedUserId\": \"${ArscTranslatorEngine.escapeJsonString(app.sharedUserId)}\",\n")
            } else {
                emit("      \"sharedUserId\": null,\n")
            }
            emit("      \"sizeMb\": $sizeStr,\n")
            emit("      \"activitiesCount\": ${app.activitiesCount},\n")
            emit("      \"preliminaryRisk\": \"${ArscTranslatorEngine.escapeJsonString(app.preliminaryRisk)}\",\n")
            emit("      \"action\": \"${ArscTranslatorEngine.escapeJsonString(app.action)}\",\n")
            emit("      \"stringsCount\": ${app.stringsCount}\n")
            emit("    }$comma\n")
        }
        emit("  ],\n")
        emit("  \"strings\": [\n")
        doc.strings.forEachIndexed { idx, str ->
            val comma = if (idx == doc.strings.lastIndex) "" else ","
            emit("    {\n")
            emit("      \"packageName\": \"${ArscTranslatorEngine.escapeJsonString(str.packageName)}\",\n")
            emit("      \"index\": ${str.index},\n")
            emit("      \"original\": \"${ArscTranslatorEngine.escapeJsonString(str.original)}\",\n")
            emit("      \"translation\": \"${ArscTranslatorEngine.escapeJsonString(str.translation)}\"\n")
            emit("    }$comma\n")
        }
        emit("  ]\n")
        emit("}")
        bw.flush()
        return bytesApprox
    }

    fun exportBatchAuditToUri(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        imageName: String,
        outputUri: Uri,
        onProgress: (fraction: Float?, message: String) -> Unit
    ): BatchAuditExportStats {
        val doc = buildBatchAuditDocumentFromExt4(
            context = context,
            imgFile = imgFile,
            superblock = superblock,
            imageName = imageName,
            onProgress = onProgress
        )
        onProgress(0.98f, "Сохранение firmware_batch_audit.json (${doc.apps.size} APK, ${doc.strings.size} строк)…")
        val writtenBytes = context.contentResolver.openOutputStream(outputUri)?.use { out ->
            val writer = OutputStreamWriter(out, StandardCharsets.UTF_8)
            writeBatchAuditJson(doc, writer)
        } ?: error("Не удалось открыть файл для сохранения firmware_batch_audit.json")

        val criticalCount = doc.apps.count { it.preliminaryRisk == "CRITICAL" }
        return BatchAuditExportStats(
            appsCount = doc.apps.size,
            criticalCount = criticalCount,
            stringsCount = doc.strings.size,
            outputBytes = writtenBytes
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseBatchAuditJson(jsonText: String): BatchAuditDocument {
        val root = ArscTranslatorEngine.parseJsonValue(jsonText) as? Map<String, Any?>
            ?: error("Неверный формат пакетного JSON (ожидается JSON-объект)")
        val format = (root["format"] as? String).orEmpty()
        require(format.isEmpty() || format == FORMAT_V1 || root.containsKey("apps") || root.containsKey("strings")) {
            "Неподдерживаемый формат пакетного файла: $format"
        }
        val imageName = (root["imageName"] as? String).orEmpty()

        val rawApps = (root["apps"] as? List<*>) ?: emptyList<Any?>()
        val apps = rawApps.mapNotNull { el ->
            val obj = el as? Map<String, Any?> ?: return@mapNotNull null
            val path = (obj["path"] as? String)?.trim().orEmpty()
            val pkg = (obj["packageName"] as? String)?.trim().orEmpty()
            if (path.isEmpty() && pkg.isEmpty()) return@mapNotNull null
            BatchAuditAppRecord(
                path = path,
                packageName = pkg,
                appName = (obj["appName"] as? String).orEmpty(),
                sharedUserId = (obj["sharedUserId"] as? String)?.takeIf { it.isNotBlank() },
                sizeMb = (obj["sizeMb"] as? Number)?.toDouble() ?: 0.0,
                activitiesCount = (obj["activitiesCount"] as? Number)?.toInt() ?: 0,
                preliminaryRisk = (obj["preliminaryRisk"] as? String)?.trim().orEmpty(),
                action = (obj["action"] as? String)?.trim()?.lowercase(Locale.US).orEmpty(),
                stringsCount = (obj["stringsCount"] as? Number)?.toInt() ?: 0
            )
        }

        val rawStrings = (root["strings"] as? List<*>) ?: emptyList<Any?>()
        val strings = rawStrings.mapNotNull { el ->
            val obj = el as? Map<String, Any?> ?: return@mapNotNull null
            val pkg = (obj["packageName"] as? String)?.trim().orEmpty()
            val idx = (obj["index"] as? Number)?.toInt() ?: return@mapNotNull null
            val orig = (obj["original"] as? String).orEmpty()
            val trans = (obj["translation"] as? String).orEmpty()
            if (pkg.isEmpty()) return@mapNotNull null
            BatchAuditStringRecord(
                packageName = pkg,
                index = idx,
                original = orig,
                translation = trans
            )
        }

        return BatchAuditDocument(
            format = format.ifBlank { FORMAT_V1 },
            imageName = imageName,
            apps = apps,
            strings = strings
        )
    }

    internal fun buildPathLookupCandidates(requestedPath: String): List<String> {
        val clean = requestedPath.trim().replace('\\', '/')
        if (clean.isEmpty()) return emptyList()
        val norm = "/" + clean.trimStart('/')
        val lower = norm.lowercase(Locale.US)
        return buildList {
            add(norm)
            when {
                lower.endsWith(".apk.bak") -> {
                    val stem = norm.dropLast(8)
                    add("$stem.apk")
                    add("$stem.bak")
                }
                lower.endsWith(".apk") -> {
                    val stem = norm.dropLast(4)
                    add("$stem.bak")
                    add("$stem.apk.bak")
                }
                lower.endsWith(".bak") -> {
                    val stem = norm.dropLast(4)
                    add("$stem.apk")
                    add("$stem.apk.bak")
                }
                else -> {
                    add("$norm.apk")
                    add("$norm.bak")
                }
            }
        }.distinct()
    }

    internal fun findExt4EntryByPathVariants(
        entries: List<Ext4Entry>,
        imgFile: File,
        superblock: Ext4Superblock,
        requestedPath: String
    ): Ext4Entry? {
        val candidates = buildPathLookupCandidates(requestedPath)
        if (candidates.isEmpty()) return null
        for (cand in candidates) {
            val hit = entries.firstOrNull { it.fullPath.equals(cand, ignoreCase = true) }
            if (hit != null) return hit
        }
        for (cand in candidates) {
            val resolved = runCatching { Ext4Engine.resolveEntry(imgFile, superblock, cand) }.getOrNull()
            if (resolved != null && !resolved.isDir) return resolved
        }
        return null
    }

    private fun formatFileSizeReadable(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe < 1024L -> "$safe Б"
            safe < 1024L * 1024L -> String.format(Locale.US, "%.1f КБ", safe / 1024.0)
            else -> String.format(Locale.US, "%.2f МБ", safe / (1024.0 * 1024.0))
        }
    }

    fun applyBatchImportToExt4(
        context: Context?,
        imgFile: File,
        superblock: Ext4Superblock,
        doc: BatchAuditDocument,
        translatedOutDirOverride: File? = null,
        signingKeyDirOverride: File? = null,
        onProgress: (fraction: Float?, message: String) -> Unit
    ): BatchImportResult {
        onProgress(0.05f, "Индексация APK в EXT4-образе…")
        val allImgEntries = Ext4Engine.findAllApks(
            imgFile = imgFile,
            superblock = superblock,
            roots = BATCH_SCAN_ROOTS,
            includeBak = true
        )

        var disabledCount = 0
        var enabledCount = 0
        var skippedCritical = 0
        val logLines = mutableListOf<String>()
        val patches = mutableListOf<BatchExt4PatchInfo>()

        val actionApps = doc.apps.filter {
            val act = it.action.trim()
            act.equals("disable", ignoreCase = true) || act.equals("enable", ignoreCase = true)
        }
        val disabledPackagesLower = doc.apps
            .filter { it.packageName.isNotBlank() && it.action.trim().equals("disable", ignoreCase = true) }
            .mapTo(HashSet()) { it.packageName.trim().lowercase(Locale.US) }

        // Переводим любой пакет из strings (с непустым translation), кроме тех, для которых в apps указано action == "disable"
        val translatedByPkg = doc.strings
            .filter {
                val pkg = it.packageName.trim()
                pkg.isNotEmpty() &&
                    it.translation.isNotBlank() &&
                    pkg.lowercase(Locale.US) !in disabledPackagesLower
            }
            .groupBy { it.packageName.trim() }

        val totalSteps = (actionApps.size + translatedByPkg.size).coerceAtLeast(1)
        var doneSteps = 0

        // 1. Применение отключений / включений (.apk <-> .bak) прямо в EXT4
        for (app in actionApps) {
            doneSteps++
            onProgress(
                (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                "EXT4 (${app.action}): ${app.packageName}"
            )
            val wantDisable = app.action.trim().equals("disable", ignoreCase = true)
            if (wantDisable) {
                val assessment = SafeDisableEngine.assessSafety(
                    packageName = app.packageName,
                    sharedUserId = app.sharedUserId,
                    fullPath = app.path
                )
                if (assessment.isCriticalBlocked || app.preliminaryRisk.equals("CRITICAL", ignoreCase = true)) {
                    skippedCritical++
                    logLines.add("[ЗАЩИТА CRITICAL] Пропущено отключение ${app.packageName} (${app.path})")
                    continue
                }
            }

            val entry = findExt4EntryByPathVariants(
                entries = allImgEntries,
                imgFile = imgFile,
                superblock = superblock,
                requestedPath = app.path
            )
            if (entry == null) {
                logLines.add("[ПРОПУСК] Не найден в образе: ${app.path}")
                continue
            }
            if (wantDisable && entry.isBak) continue
            if (!wantDisable && entry.isApk) continue

            runCatching {
                Ext4Engine.toggleApkInExt4(imgFile, entry.fullPath, disable = wantDisable)
            }.onSuccess { res ->
                if (wantDisable) disabledCount++ else enabledCount++
                logLines.add(res.message)
                patches.add(
                    BatchExt4PatchInfo(
                        originalPath = res.oldFullPath,
                        currentPath = res.newFullPath,
                        isDisabled = res.isDisabled,
                        patchedByteOffset = res.patchedByteOffset,
                        summary = "${res.oldFullPath} → ${res.newFileName}"
                    )
                )
            }.onFailure { err ->
                logLines.add("[ОШИБКА] ${app.path}: ${err.message}")
            }
        }

        // 2. Пакетная сборка и переподпись переведённых APK в workspace/translated_apks/
        val outDir = translatedOutDirOverride
            ?: context?.let { File(FirmwareEngine.workDir(it), "translated_apks") }
            ?: File(imgFile.parentFile ?: File("."), "translated_apks")
        var translatedApkCount = 0
        var translatedStringsApplied = 0

        if (translatedByPkg.isNotEmpty()) {
            outDir.mkdirs()
            val keyDir = signingKeyDirOverride
                ?: File(
                    requireNotNull(context) { "Для переподписи APK требуется Android Context" }.filesDir,
                    "apk_signing_keys"
                ).apply { mkdirs() }
            val freshEntries = Ext4Engine.findAllApks(
                imgFile = imgFile,
                superblock = superblock,
                roots = BATCH_SCAN_ROOTS,
                includeBak = true
            )
            val pathByPkgLower = LinkedHashMap<String, String>()
            for (app in doc.apps) {
                val pkgKey = app.packageName.trim().lowercase(Locale.US)
                val p = app.path.trim()
                if (pkgKey.isNotEmpty() && p.isNotEmpty() && !pathByPkgLower.containsKey(pkgKey)) {
                    pathByPkgLower[pkgKey] = p
                }
            }

            for ((pkgName, strList) in translatedByPkg) {
                doneSteps++
                onProgress(
                    (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                    "Перевод и подпись APK: $pkgName (${strList.size} строк)…"
                )
                val targetPath = pathByPkgLower[pkgName.lowercase(Locale.US)]
                val entry = if (!targetPath.isNullOrBlank()) {
                    findExt4EntryByPathVariants(
                        entries = freshEntries,
                        imgFile = imgFile,
                        superblock = superblock,
                        requestedPath = targetPath
                    )
                } else {
                    null
                }

                if (entry == null) {
                    val pathHint = if (!targetPath.isNullOrBlank()) " (путь: $targetPath)" else ""
                    logLines.add("[ПРОПУСК ПЕРЕВОДА] Не найден APK для $pkgName$pathHint")
                    continue
                }

                val safePkg = pkgName.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "app" }
                val signedOutApk = File(outDir, "${safePkg}_ru.apk")
                val tmpExtract = File(outDir, ".tmp_${safePkg}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tmpExtract)
                    if (signedOutApk.exists()) signedOutApk.delete()
                    tmpExtract.copyTo(signedOutApk, overwrite = true)

                    val transMap = strList.associate { it.index to it.translation }
                    val applyRes = ArscTranslatorEngine.applyTranslationsToApkAndResignWithStats(
                        keyDir = keyDir,
                        workingApkFile = signedOutApk,
                        translationsByIndex = transMap
                    )
                    val outSize = signedOutApk.length()
                    val sizeLabel = formatFileSizeReadable(outSize)
                    val replacedCount = applyRes.replacedStringsCount
                    translatedApkCount++
                    translatedStringsApplied += replacedCount
                    logLines.add(
                        "[OK] Переведён и подписан: ${signedOutApk.name} • размер: $sizeLabel ($outSize Б) • заменено строк: $replacedCount"
                    )
                } catch (err: Throwable) {
                    runCatching { if (signedOutApk.exists()) signedOutApk.delete() }
                    logLines.add("[ОШИБКА ПЕРЕВОДА] $pkgName: ${err.message}")
                } finally {
                    if (tmpExtract.exists()) tmpExtract.delete()
                }
            }
        }

        return BatchImportResult(
            disabledCount = disabledCount,
            enabledCount = enabledCount,
            skippedCriticalCount = skippedCritical,
            translatedApkCount = translatedApkCount,
            translatedStringsApplied = translatedStringsApplied,
            translatedOutDir = outDir.absolutePath,
            patches = patches,
            logLines = logLines
        )
    }
}
