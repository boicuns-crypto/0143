package com.example.fwtool

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale

enum class DebloatRisk(val shortLabel: String, val badgeLabel: String) {
    SAFE("Безопасные", "Безопасно отключить"),
    CAUTION("Осторожно", "Осторожно (Функции ГУ)"),
    CRITICAL("Критичные", "Критично (Не трогать!)")
}

data class DebloatAppItem(
    val ext4Entry: Ext4Entry,
    val appName: String,
    val packageName: String,
    val sharedUserId: String?,
    val sizeBytes: Long,
    val risk: DebloatRisk,
    val explanation: String
) {
    val sizeMb: Double
        get() = sizeBytes / (1024.0 * 1024.0)

    /**
     * Точный путь папки для удаления при пересборке system.img (например /system/app/AmapAuto),
     * либо путь к самому APK, если он лежит прямо в корне /app или /priv-app.
     */
    val removalTargetPath: String
        get() {
            val parent = ext4Entry.parentDirPath
            val containerNames = setOf(
                "app", "priv-app", "preinstall",
                "system", "vendor", "product", "system_ext", "/"
            )
            val parentBase = parent.substringAfterLast('/').lowercase(Locale.US)
            return if (parent != "/" && parentBase !in containerNames) {
                parent
            } else {
                ext4Entry.fullPath
            }
        }
}

object DebloatAnalyzer {

    private const val EXPLANATION_SAFE =
        "Внешнее или пользовательское приложение (навигатор/медиа). Отключение не влияет на загрузку и работу ГУ."
    private const val EXPLANATION_CAUTION =
        "Отвечает за штатные функции магнитолы (радио, Bluetooth, камеры, лаунчер). Отключайте только если есть замена."
    private const val EXPLANATION_CRITICAL =
        "Критически важный компонент системы или шины CAN/MCU. Удаление приведёт к сбою интерфейса или циклической перезагрузке."

    private val SAFE_SUBSTRINGS = listOf(
        "autonavi", "amap", "baidu", "gaode", "navitel", "yandex.navi", "sygic",
        "kuwo", "qqmusic", "kugou", "ximalaya", "iflytek", "aispeech", "txz",
        "wechat", "weibo", "weather", "browser", "video", "music", "gallery",
        "manual", "market"
    )
    private val SAFE_TOKENS = setOf(
        "navi", "map", "maps", "igo", "txz", "demo", "help", "ota", "store"
    )

    private val CAUTION_SUBSTRINGS = listOf(
        "launcher", "radio", "tuner", "bluetooth", "phone", "dialer",
        "carplay", "carlife", "easyconn", "camera", "theme", "voice"
    )
    private val CAUTION_TOKENS = setOf(
        "bt", "link", "dvr", "avm", "360", "dsp", "eq"
    )

    private val CRITICAL_SUBSTRINGS = listOf(
        "systemui", "settings", "carservice", "canbus", "desay", "vehicle",
        "hvac", "aircondition", "keyguard", "inputmethod", "providers",
        "telecom", "telephony", "webview", "packageinstaller", "permission",
        "certinstaller", "framework-res"
    )
    private val CRITICAL_TOKENS = setOf(
        "mcu", "can", "ime", "shell"
    )

    @Suppress("DEPRECATION")
    fun scanExt4ImageForDebloat(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        onProgress: (fraction: Float?, message: String) -> Unit
    ): List<DebloatAppItem> {
        onProgress(null, "Поиск APK в системных каталогах…")
        val apkEntries = Ext4Engine.findDebloatCandidateApks(
            imgFile = imgFile,
            superblock = superblock,
            includeBak = true
        ) { dir, found ->
            onProgress(null, "Сканирую $dir (найдено APK: $found)…")
        }
        if (apkEntries.isEmpty()) return emptyList()

        val probeDir = File(context.cacheDir, "debloat_probe").apply { mkdirs() }
        val pm = context.packageManager
        val results = ArrayList<DebloatAppItem>(apkEntries.size)

        try {
            apkEntries.forEachIndexed { idx, entry ->
                val frac = (idx.toFloat() / apkEntries.size.toFloat()).coerceIn(0f, 1f)
                onProgress(frac, "Анализ (${idx + 1}/${apkEntries.size}): ${entry.name}")

                val tempApk = File(probeDir, "probe_${idx}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tempApk)

                    val pkgInfo: PackageInfo? = runCatching {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            pm.getPackageArchiveInfo(
                                tempApk.absolutePath,
                                PackageManager.PackageInfoFlags.of(0L)
                            )
                        } else {
                            pm.getPackageArchiveInfo(tempApk.absolutePath, 0)
                        }
                    }.getOrNull()

                    val appInfo = pkgInfo?.applicationInfo?.apply {
                        sourceDir = tempApk.absolutePath
                        publicSourceDir = tempApk.absolutePath
                    }

                    val pmLabel = runCatching {
                        appInfo?.loadLabel(pm)?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    }.getOrNull()

                    val fallback = if (pkgInfo == null || pmLabel == null) {
                        readManifestFallback(tempApk)
                    } else {
                        null
                    }

                    val packageName = pkgInfo?.packageName?.takeIf { it.isNotBlank() }
                        ?: fallback?.packageName
                        ?: entry.name.substringBeforeLast('.')
                    val appName = pmLabel
                        ?: fallback?.appLabel
                        ?: entry.name.substringBeforeLast('.')
                    val sharedUserId = pkgInfo?.sharedUserId?.takeIf { it.isNotBlank() }

                    val (risk, explanation) = classifyApp(
                        packageName = packageName,
                        fileName = entry.name,
                        fullPath = entry.fullPath,
                        sharedUserId = sharedUserId
                    )

                    results.add(
                        DebloatAppItem(
                            ext4Entry = entry,
                            appName = appName,
                            packageName = packageName,
                            sharedUserId = sharedUserId,
                            sizeBytes = entry.size,
                            risk = risk,
                            explanation = explanation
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

        return results.sortedWith(
            compareBy<DebloatAppItem> { it.risk.ordinal }
                .thenByDescending { it.sizeBytes }
                .thenBy { it.appName.lowercase(Locale.US) }
        )
    }

    fun classifyApp(
        packageName: String,
        fileName: String,
        fullPath: String,
        sharedUserId: String? = null
    ): Pair<DebloatRisk, String> {
        val pkgLower = packageName.lowercase(Locale.US)
        val combined = "$pkgLower ${fileName.lowercase(Locale.US)} ${fullPath.lowercase(Locale.US)}"
        val tokens = tokenize(combined)

        if (sharedUserId.equals("android.uid.system", ignoreCase = true)) {
            return DebloatRisk.CRITICAL to EXPLANATION_CRITICAL
        }

        if (pkgLower == "android" ||
            CRITICAL_SUBSTRINGS.any { combined.contains(it) } ||
            CRITICAL_TOKENS.any { it in tokens }
        ) {
            return DebloatRisk.CRITICAL to EXPLANATION_CRITICAL
        }

        val hasCautionMatch = CAUTION_SUBSTRINGS.any { combined.contains(it) } ||
            CAUTION_TOKENS.any { it in tokens }
        val hasSafeMatch = SAFE_SUBSTRINGS.any { combined.contains(it) } ||
            SAFE_TOKENS.any { it in tokens }
        val isSafeVoiceService = setOf("txz", "iflytek", "aispeech").any { combined.contains(it) }
        val hasStrongCaution = (CAUTION_SUBSTRINGS - "voice").any { combined.contains(it) } ||
            CAUTION_TOKENS.any { it in tokens }

        if (hasStrongCaution || (hasCautionMatch && !isSafeVoiceService && !hasSafeMatch)) {
            return DebloatRisk.CAUTION to EXPLANATION_CAUTION
        }
        if (hasSafeMatch || isSafeVoiceService) {
            return DebloatRisk.SAFE to EXPLANATION_SAFE
        }

        // Остальные базовые компоненты com.android.* без совпадений Safe/Caution считаем системными
        if (pkgLower.startsWith("com.android.") || pkgLower.startsWith("android.")) {
            return DebloatRisk.CRITICAL to EXPLANATION_CRITICAL
        }

        return DebloatRisk.CAUTION to EXPLANATION_CAUTION
    }

    fun buildHeadUnitTerminalScript(selectedApps: List<DebloatAppItem>): String {
        val totalMb = selectedApps.sumOf { it.sizeBytes } / (1024.0 * 1024.0)
        return buildString {
            appendLine("#!/system/bin/sh")
            appendLine("# Firmware Bin Tool — Скрипт отключения ПО напрямую на ГУ (БЕЗ ADB)")
            appendLine("# Выбрано программ: ${selectedApps.size} | Освободит: ${String.format(Locale.US, "%.2f", totalMb)} МБ")
            appendLine("# Запустите в терминале магнитолы (или с root/sh правами).")
            appendLine()
            appendLine("# === МЯГКОЕ ОТКЛЮЧЕНИЕ (легко вернуть командой pm enable) ===")
            selectedApps.forEach { app ->
                appendLine("# ${app.appName} (${String.format(Locale.US, "%.2f", app.sizeMb)} МБ) — ${app.risk.badgeLabel}")
                appendLine("pm disable-user --user 0 ${app.packageName}")
                appendLine("# Альтернатива (удаление для текущего пользователя с сохранением данных):")
                appendLine("# pm uninstall -k --user 0 ${app.packageName}")
                appendLine()
            }
            appendLine("# === ОТКАТ (ВКЛЮЧЕНИЕ ОБРАТНО) ===")
            selectedApps.forEach { app ->
                appendLine("pm enable ${app.packageName}")
            }
        }
    }

    fun buildManualDisableGuide(selectedApps: List<DebloatAppItem>): String {
        val totalMb = selectedApps.sumOf { it.sizeBytes } / (1024.0 * 1024.0)
        return buildString {
            appendLine("Firmware Bin Tool — Памятка для ручного отключения приложений на ГУ")
            appendLine("Выбрано: ${selectedApps.size} | Оценка размера: ${String.format(Locale.US, "%.2f", totalMb)} МБ")
            appendLine("Формат: Название приложения | packageName | Размер | Статус риска")
            appendLine("--------------------------------------------------------------------")
            selectedApps.forEach { app ->
                appendLine(
                    "${app.appName} | ${app.packageName} | ${String.format(Locale.US, "%.2f МБ", app.sizeMb)} | ${app.risk.badgeLabel}"
                )
            }
        }
    }

    fun buildSystemImgRemovalPaths(selectedApps: List<DebloatAppItem>): String {
        val distinctPaths = selectedApps.map { it.removalTargetPath }.distinct()
        return buildString {
            appendLine("# Firmware Bin Tool — Точные пути для удаления при пересборке system.img / vendor.img")
            appendLine("# Всего путей: ${distinctPaths.size}")
            distinctPaths.forEach { path ->
                appendLine(path)
            }
        }
    }

    private fun readManifestFallback(apkFile: File): ApkManifestInfo? {
        return runCatching {
            val entries = ZipSectionReader.listEntriesFromPartFile(apkFile)
            val manifestEntry = entries.firstOrNull {
                it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
            } ?: return@runCatching null
            RandomAccessFile(apkFile, "r").use { raf ->
                val xmlBytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                    raf = raf,
                    baseOffset = 0L,
                    sectionSize = apkFile.length(),
                    entry = manifestEntry,
                    maxBytes = 512 * 1024
                )
                ApkManifestParser.parse(xmlBytes)
            }
        }.getOrNull()
    }

    private fun tokenize(text: String): Set<String> {
        val result = HashSet<String>()
        val rawTokens = text.split('.', '/', '_', '-', ' ', ':', ';')
        for (tok in rawTokens) {
            if (tok.isEmpty()) continue
            result.add(tok)
        }
        return result
    }
}
