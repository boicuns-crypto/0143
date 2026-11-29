package com.example.fwtool

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

data class SafeDisableSafetyAssessment(
    val risk: DebloatRisk,
    val isCriticalBlocked: Boolean,
    val blockReason: String?,
    val explanation: String
)

data class SafeShellResult(
    val success: Boolean,
    val usedRoot: Boolean,
    val rawOutput: String,
    val userMessage: String
)

data class DisabledAppRecord(
    val packageName: String,
    val appName: String,
    val disabledAtMillis: Long
) {
    fun formattedDate(): String {
        val fmt = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault())
        return fmt.format(Date(disabledAtMillis))
    }
}

object SafeDisableEngine {

    const val PREFS_NAME = "safe_disabled_apps_prefs"
    private const val PREFS_KEY_ENTRIES = "disabled_entries_json"

    const val CRITICAL_BLOCK_MESSAGE =
        "Отключение этого компонента может нарушить работу экрана, звука или загрузку ГУ"
    const val NOT_INSTALLED_ON_DEVICE_MESSAGE =
        "Установите Firmware Bin Tool на магнитолу, чтобы отключать этот пакет в один клик"

    private val VALID_PACKAGE_REGEX = Regex("^[a-zA-Z0-9._]+$")

    private val EXACT_CRITICAL_PACKAGES = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.packageinstaller"
    )

    private val CRITICAL_PKG_SUBSTRINGS = setOf(
        "mcu", "canbus", "desay", "carservice", "vehicle", "hvac"
    )

    fun assessSafety(
        packageName: String,
        sharedUserId: String? = null,
        fileName: String = "",
        fullPath: String = ""
    ): SafeDisableSafetyAssessment {
        val pkgLower = packageName.trim().lowercase(Locale.US)
        val isExplicitCritical =
            pkgLower in EXACT_CRITICAL_PACKAGES ||
                pkgLower == "com.android.providers" ||
                pkgLower.startsWith("com.android.providers.") ||
                CRITICAL_PKG_SUBSTRINGS.any { pkgLower.contains(it) } ||
                sharedUserId.equals("android.uid.system", ignoreCase = true)

        val (classifiedRisk, explanation) = DebloatAnalyzer.classifyApp(
            packageName = packageName,
            fileName = fileName,
            fullPath = fullPath,
            sharedUserId = sharedUserId
        )

        val effectiveRisk = if (isExplicitCritical) DebloatRisk.CRITICAL else classifiedRisk
        val blocked = effectiveRisk == DebloatRisk.CRITICAL

        return SafeDisableSafetyAssessment(
            risk = effectiveRisk,
            isCriticalBlocked = blocked,
            blockReason = if (blocked) CRITICAL_BLOCK_MESSAGE else null,
            explanation = explanation
        )
    }

    fun isValidPackageName(packageName: String): Boolean {
        val trimmed = packageName.trim()
        return trimmed.isNotEmpty() &&
            trimmed != "Не определён" &&
            VALID_PACKAGE_REGEX.matches(trimmed)
    }

    @Suppress("DEPRECATION")
    fun isPackageInstalledOnDevice(context: Context, packageName: String): Boolean {
        if (!isValidPackageName(packageName)) return false
        val pm = context.packageManager
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName.trim(), PackageManager.PackageInfoFlags.of(0L))
            } else {
                pm.getPackageInfo(packageName.trim(), 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        } catch (_: Throwable) {
            false
        }
    }

    fun buildAppSettingsIntent(packageName: String): Intent {
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${packageName.trim()}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    fun backupDir(context: Context): File =
        File(FirmwareEngine.workDir(context), "backups").apply { mkdirs() }

    fun backupFileForPackage(context: Context, packageName: String): File {
        val safeName = packageName.trim().replace(Regex("[^a-zA-Z0-9._-]"), "_")
            .ifBlank { "backup_app" }
        return File(backupDir(context), "$safeName.apk")
    }

    fun hasWorkspaceBackup(context: Context, packageName: String): Boolean {
        if (!isValidPackageName(packageName)) return false
        val f = backupFileForPackage(context, packageName)
        return f.exists() && f.length() > 0L
    }

    fun backupApkFileToWorkspace(
        context: Context,
        sourceApkFile: File,
        packageName: String
    ): File {
        require(sourceApkFile.exists() && sourceApkFile.length() > 0L) {
            "Исходный APK-файл для бэкапа не найден"
        }
        val destFile = backupFileForPackage(context, packageName)
        if (sourceApkFile.canonicalPath == destFile.canonicalPath) {
            return destFile
        }
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        sourceApkFile.inputStream().use { input ->
            destFile.outputStream().use { out ->
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    out.write(buffer, 0, read)
                }
            }
        }
        return destFile
    }

    fun backupExt4ApkToWorkspace(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        ext4Entry: Ext4Entry,
        packageName: String
    ): File {
        val destFile = backupFileForPackage(context, packageName)
        Ext4Engine.extractEntryToTempFile(imgFile, superblock, ext4Entry, destFile)
        return destFile
    }

    fun disableViaLocalShell(packageName: String): SafeShellResult {
        val pkg = packageName.trim()
        if (!isValidPackageName(pkg)) {
            return SafeShellResult(
                success = false,
                usedRoot = false,
                rawOutput = "",
                userMessage = "Некорректный packageName: $packageName"
            )
        }

        val direct = execShellCommand(listOf("pm", "disable-user", "--user", "0", pkg))
        if (direct.first == 0 && !looksLikePermissionFailure(direct.second)) {
            return SafeShellResult(
                success = true,
                usedRoot = false,
                rawOutput = direct.second,
                userMessage = if (direct.second.isNotBlank()) {
                    "[OK] Отключено (${direct.second.trim()})"
                } else {
                    "[OK] Отключено"
                }
            )
        }

        val root = execShellCommand(listOf("su", "-c", "pm disable-user --user 0 $pkg"))
        if (root.first == 0 && !looksLikePermissionFailure(root.second)) {
            return SafeShellResult(
                success = true,
                usedRoot = true,
                rawOutput = root.second,
                userMessage = if (root.second.isNotBlank()) {
                    "[OK] Отключено через root (${root.second.trim()})"
                } else {
                    "[OK] Отключено через root"
                }
            )
        }

        val detail = root.second.ifBlank { direct.second }.trim()
        val msg = if (detail.isNotBlank()) {
            "Ошибка прав доступа для shell/su: $detail"
        } else {
            "Нет системных или root-прав для выполнения pm disable-user (используйте системное «Отключить» или скрипт .sh)"
        }
        return SafeShellResult(
            success = false,
            usedRoot = false,
            rawOutput = detail,
            userMessage = msg
        )
    }

    fun enableViaLocalShell(packageName: String): SafeShellResult {
        val pkg = packageName.trim()
        if (!isValidPackageName(pkg)) {
            return SafeShellResult(
                success = false,
                usedRoot = false,
                rawOutput = "",
                userMessage = "Некорректный packageName: $packageName"
            )
        }

        val direct = execShellCommand(listOf("pm", "enable", pkg))
        if (direct.first == 0 && !looksLikePermissionFailure(direct.second)) {
            return SafeShellResult(
                success = true,
                usedRoot = false,
                rawOutput = direct.second,
                userMessage = "[OK] Включено обратно: $pkg"
            )
        }

        val root = execShellCommand(listOf("su", "-c", "pm enable $pkg"))
        if (root.first == 0 && !looksLikePermissionFailure(root.second)) {
            return SafeShellResult(
                success = true,
                usedRoot = true,
                rawOutput = root.second,
                userMessage = "[OK] Включено обратно через root: $pkg"
            )
        }

        val detail = root.second.ifBlank { direct.second }.trim()
        val msg = if (detail.isNotBlank()) {
            "Не удалось включить через shell/su: $detail"
        } else {
            "Нет прав для pm enable — откройте страницу приложения в Android и нажмите «Включить»"
        }
        return SafeShellResult(
            success = false,
            usedRoot = false,
            rawOutput = detail,
            userMessage = msg
        )
    }

    fun buildSafeDisableScript(appName: String, packageName: String): String {
        val pkg = packageName.trim()
        return buildString {
            appendLine("#!/system/bin/sh")
            appendLine("# Firmware Bin Tool — Безопасное отключение и откат APK (БЕЗ ADB)")
            appendLine("# Приложение: $appName ($pkg)")
            appendLine()
            appendLine("# === ОТКЛЮЧЕНИЕ (для текущего пользователя, без удаления APK) ===")
            appendLine("pm disable-user --user 0 $pkg")
            appendLine()
            appendLine("# === БЕЗОПАСНЫЙ ВОЗВРАТ (ОТКАТ) ===")
            appendLine("pm enable $pkg")
        }
    }

    // ==================== Журнал отключённых приложений (SharedPreferences) ====================

    fun loadDisabledApps(context: Context): List<DisabledAppRecord> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(PREFS_KEY_ENTRIES, null).orEmpty()
        if (raw.isBlank()) return emptyList()
        return parseDisabledAppsJson(raw)
    }

    fun recordDisabledApp(
        context: Context,
        packageName: String,
        appName: String,
        timestampMillis: Long = System.currentTimeMillis()
    ): List<DisabledAppRecord> {
        val existing = loadDisabledApps(context)
            .filterNot { it.packageName.equals(packageName, ignoreCase = true) }
        val updated = listOf(
            DisabledAppRecord(
                packageName = packageName.trim(),
                appName = appName.ifBlank { packageName.trim() },
                disabledAtMillis = timestampMillis
            )
        ) + existing
        saveDisabledApps(context, updated)
        return updated
    }

    fun removeDisabledApp(context: Context, packageName: String): List<DisabledAppRecord> {
        val updated = loadDisabledApps(context)
            .filterNot { it.packageName.equals(packageName, ignoreCase = true) }
        saveDisabledApps(context, updated)
        return updated
    }

    private fun saveDisabledApps(context: Context, list: List<DisabledAppRecord>) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(PREFS_KEY_ENTRIES, serializeDisabledAppsJson(list)).apply()
    }

    fun serializeDisabledAppsJson(records: List<DisabledAppRecord>): String {
        return buildString {
            append('[')
            records.forEachIndexed { idx, rec ->
                if (idx > 0) append(',')
                append('{')
                append("\"pkg\":\"").append(escapeJson(rec.packageName)).append("\",")
                append("\"name\":\"").append(escapeJson(rec.appName)).append("\",")
                append("\"ts\":").append(rec.disabledAtMillis)
                append('}')
            }
            append(']')
        }
    }

    fun parseDisabledAppsJson(json: String): List<DisabledAppRecord> {
        return runCatching {
            val trimmed = json.trim()
            if (!trimmed.startsWith("[")) return emptyList()
            val out = mutableListOf<DisabledAppRecord>()
            var pos = 1
            while (pos < trimmed.length) {
                while (pos < trimmed.length && (trimmed[pos].isWhitespace() || trimmed[pos] == ',')) pos++
                if (pos >= trimmed.length || trimmed[pos] == ']') break
                if (trimmed[pos] != '{') break
                pos++
                var pkg = ""
                var name = ""
                var ts = 0L
                while (pos < trimmed.length) {
                    while (pos < trimmed.length && (trimmed[pos].isWhitespace() || trimmed[pos] == ',')) pos++
                    if (pos >= trimmed.length || trimmed[pos] == '}') {
                        pos++
                        break
                    }
                    val (key, afterKey) = readJsonString(trimmed, pos)
                    pos = afterKey
                    while (pos < trimmed.length && (trimmed[pos].isWhitespace() || trimmed[pos] == ':')) pos++
                    if (pos < trimmed.length && trimmed[pos] == '"') {
                        val (valStr, afterVal) = readJsonString(trimmed, pos)
                        pos = afterVal
                        when (key) {
                            "pkg" -> pkg = valStr
                            "name" -> name = valStr
                        }
                    } else {
                        val startNum = pos
                        while (pos < trimmed.length && (trimmed[pos].isDigit() || trimmed[pos] == '-')) pos++
                        val num = trimmed.substring(startNum, pos).toLongOrNull() ?: 0L
                        if (key == "ts") ts = num
                    }
                }
                if (pkg.isNotBlank()) {
                    out.add(DisabledAppRecord(packageName = pkg, appName = name.ifBlank { pkg }, disabledAtMillis = ts))
                }
            }
            out
        }.getOrDefault(emptyList())
    }

    private fun readJsonString(src: String, start: Int): Pair<String, Int> {
        if (start >= src.length || src[start] != '"') return "" to start
        var pos = start + 1
        val sb = StringBuilder()
        while (pos < src.length) {
            val ch = src[pos++]
            when (ch) {
                '"' -> return sb.toString() to pos
                '\\' -> {
                    if (pos >= src.length) return sb.toString() to pos
                    when (val esc = src[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 <= src.length) {
                                val code = src.substring(pos, pos + 4).toIntOrNull(16)
                                if (code != null) sb.append(code.toChar())
                                pos += 4
                            }
                        }
                        else -> sb.append(esc)
                    }
                }
                else -> sb.append(ch)
            }
        }
        return sb.toString() to pos
    }

    private fun escapeJson(raw: String): String {
        val sb = StringBuilder(raw.length + 8)
        for (ch in raw) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun execShellCommand(command: List<String>): Pair<Int, String> {
        return try {
            val proc = ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(10, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return -1 to "Таймаут выполнения команды"
            }
            val output = proc.inputStream.bufferedReader().use { it.readText() }.trim()
            proc.exitValue() to output
        } catch (err: Throwable) {
            -1 to (err.message ?: "Не удалось запустить команду")
        }
    }

    private fun looksLikePermissionFailure(output: String): Boolean {
        val lower = output.lowercase(Locale.US)
        return lower.contains("securityexception") ||
            lower.contains("permission denial") ||
            lower.contains("neither user") ||
            lower.contains("not allowed") ||
            lower.contains("permission denied") ||
            lower.contains("cannot disable")
    }
}
