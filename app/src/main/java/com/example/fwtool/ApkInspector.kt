package com.example.fwtool

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale

data class AutoAppMatch(
    val id: String,
    val friendlyName: String,
    val description: String
)

data class ReadablePermissionChip(
    val permission: String,
    val label: String
)

data class ApkUiPreviewImage(
    val entry: ZipSectionEntry,
    val width: Int,
    val height: Int,
    val bitmap: ImageBitmap?
)

data class ApkInspectionResult(
    val rawAppName: String,
    val displayTitle: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int?,
    val targetSdk: Int?,
    val fileSize: Long,
    val sharedUserId: String?,
    val icon: ImageBitmap?,
    val description: String,
    val permissionChips: List<ReadablePermissionChip>,
    val rawPermissions: List<String>,
    val activities: List<String>,
    val isBackgroundService: Boolean,
    val uiPreviews: List<ApkUiPreviewImage>
)

object KnownAutoAppsDict {

    private data class DictRule(
        val id: String,
        val substrings: List<String>,
        val tokens: Set<String> = emptySet(),
        val friendlyName: String,
        val description: String
    )

    private val RULES = listOf(
        DictRule(
            id = "kuwo",
            substrings = listOf("kuwo", "kwmusic"),
            friendlyName = "Kuwo Music",
            description = "Kuwo Music — китайский музыкальный стриминг и онлайн-радио. В РФ не нужен."
        ),
        DictRule(
            id = "autonavi",
            substrings = listOf("autonavi", "amap", "ebonavi", "gaode"),
            friendlyName = "AutoNavi / Gaode",
            description = "Штатный навигатор (AutoNavi / Gaode). Карты Китая, в РФ бесполезен."
        ),
        DictRule(
            id = "ximalaya",
            substrings = listOf("ximalaya"),
            friendlyName = "Ximalaya",
            description = "Ximalaya — китайские подкасты и аудиокниги."
        ),
        DictRule(
            id = "voice_assistant",
            substrings = listOf("iflytek", "aispeech", "txz"),
            tokens = setOf("txz"),
            friendlyName = "Голосовой ассистент",
            description = "Голосовой ассистент (китайский). Управляет голосом, часто привязан к кнопке на руле."
        ),
        DictRule(
            id = "phone_mirror",
            substrings = listOf("carlife", "easyconn", "carbit"),
            friendlyName = "CarLife / EasyConnection",
            description = "Зеркалирование экрана смартфона (Baidu CarLife / EasyConnection)."
        ),
        DictRule(
            id = "desay_can_mcu",
            substrings = listOf("desay", "svauto", "canbus", "mcu"),
            tokens = setOf("mcu", "can"),
            friendlyName = "Desay SV / CAN / MCU",
            description = "Фирменная служба магнитолы Desay SV (связь с автомобилем, климатом, рулём и шиной CAN)."
        ),
        DictRule(
            id = "radio",
            substrings = listOf("radio", "tuner"),
            tokens = setOf("fm", "am"),
            friendlyName = "Штатное радио",
            description = "Штатное FM/AM радио."
        ),
        DictRule(
            id = "bluetooth_phone",
            substrings = listOf("bluetooth", "btphone", "btdialer", "dialer"),
            tokens = setOf("bt", "phone"),
            friendlyName = "Bluetooth / Телефон",
            description = "Громкая связь Bluetooth и звонилка."
        ),
        DictRule(
            id = "cameras_dvr",
            substrings = listOf("avm", "dvr", "camera", "panorama", "surround"),
            tokens = setOf("avm", "360", "dvr", "cam"),
            friendlyName = "Камеры 360° / DVR",
            description = "Камеры кругового обзора 360° / видеорегистратор / камера заднего вида."
        ),
        DictRule(
            id = "climate_hvac",
            substrings = listOf("hvac", "climate", "climatronic", "aircond", "aircondition", "空调"),
            friendlyName = "Климат-контроль (HVAC)",
            description = "Управление климат-контролем, температурой, обдувом и кондиционером автомобиля."
        ),
        DictRule(
            id = "launcher",
            substrings = listOf("launcher"),
            tokens = setOf("home"),
            friendlyName = "Рабочий стол (Launcher)",
            description = "Главный экран (рабочий стол) магнитолы."
        )
    )

    fun match(
        packageName: String,
        appLabel: String = "",
        fileName: String = "",
        fullPath: String = ""
    ): AutoAppMatch? {
        val combined = "$packageName $appLabel $fileName $fullPath".lowercase(Locale.US)
        val tokens = combined
            .split('.', '/', '_', '-', ' ', ':', ';', '(', ')')
            .filter { it.isNotEmpty() }
            .toSet()

        val matchedRule = RULES.firstOrNull { rule ->
            rule.substrings.any { combined.contains(it) } ||
                rule.tokens.any { it in tokens }
        } ?: return null

        return AutoAppMatch(
            id = matchedRule.id,
            friendlyName = matchedRule.friendlyName,
            description = matchedRule.description
        )
    }

    fun formatDisplayTitle(rawLabel: String, match: AutoAppMatch?): String {
        val cleanRaw = rawLabel.trim()
        if (match == null) return cleanRaw.ifBlank { "Без названия" }
        if (cleanRaw.isBlank()) return match.friendlyName
        if (cleanRaw.equals(match.friendlyName, ignoreCase = true)) return match.friendlyName
        return if (ArscTranslatorEngine.containsChinese(cleanRaw)) {
            "${match.friendlyName} ($cleanRaw)"
        } else if (cleanRaw.contains('.') && !cleanRaw.contains(' ')) {
            // Если метка была техническим packageName, ставим понятное имя первым
            "${match.friendlyName} ($cleanRaw)"
        } else if (cleanRaw.lowercase(Locale.US).contains(match.friendlyName.lowercase(Locale.US))) {
            cleanRaw
        } else {
            "${match.friendlyName} ($cleanRaw)"
        }
    }
}

object ApkInspector {

    private const val UI_PREVIEW_MIN_BYTES = 8 * 1024L
    private const val UI_PREVIEW_MAX_COUNT = 8
    private const val UI_PREVIEW_TARGET_PX = 512
    private const val MAX_IMAGE_DECODE_BYTES = 8 * 1024 * 1024
    private val IMAGE_EXTS = setOf("png", "webp", "jpg", "jpeg")

    @Suppress("DEPRECATION")
    fun inspect(
        context: Context,
        apkFile: File,
        fallbackName: String = apkFile.name,
        entries: List<ZipSectionEntry>? = null,
        includeUiPreviewGallery: Boolean = true,
        includeSignatureStatus: Boolean = false
    ): ApkInspectionResult {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES
        val pkgInfo: PackageInfo? = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
            }
        }.getOrNull()

        val appInfo = pkgInfo?.applicationInfo?.apply {
            sourceDir = apkFile.absolutePath
            publicSourceDir = apkFile.absolutePath
        }

        val pmLabel = runCatching {
            appInfo?.loadLabel(pm)?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        }.getOrNull()

        val iconBitmap = runCatching {
            appInfo?.loadIcon(pm)?.let { drawableToScaledImageBitmap(it, 128) }
        }.getOrNull()

        val zipEntries: List<ZipSectionEntry> = when {
            entries != null -> entries
            includeUiPreviewGallery || pkgInfo == null || pmLabel == null -> runCatching {
                ZipSectionReader.listEntriesFromPartFile(apkFile)
            }.getOrDefault(emptyList())
            else -> emptyList()
        }

        val manifestFallback = if (pkgInfo == null || pmLabel == null) {
            readManifestFallback(apkFile, zipEntries)
        } else {
            null
        }

        val packageName = pkgInfo?.packageName?.takeIf { it.isNotBlank() }
            ?: manifestFallback?.packageName
            ?: "Не определён"
        val rawAppName = pmLabel
            ?: manifestFallback?.appLabel
            ?: fallbackName.substringBeforeLast('.')
        val versionName = pkgInfo?.versionName?.takeIf { it.isNotBlank() }
            ?: manifestFallback?.versionName
            ?: "—"
        val versionCode = if (pkgInfo != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode
            else pkgInfo.versionCode.toLong()
        } else {
            0L
        }
        val minSdk = appInfo?.minSdkVersion?.takeIf { it > 0 }
        val targetSdk = appInfo?.targetSdkVersion?.takeIf { it > 0 }
        val rawPermissions = pkgInfo?.requestedPermissions?.toList().orEmpty()
        val sharedUserId = pkgInfo?.sharedUserId?.takeIf { it.isNotBlank() }

        val activities = pkgInfo?.activities
            ?.mapNotNull { info ->
                val n = info.name?.trim().orEmpty()
                if (n.isEmpty()) null else n.substringAfterLast('.').ifBlank { n }
            }
            ?.distinct()
            .orEmpty()
        val isBackgroundService = pkgInfo != null && activities.isEmpty()

        val dictMatch = KnownAutoAppsDict.match(
            packageName = packageName,
            appLabel = rawAppName,
            fileName = fallbackName,
            fullPath = apkFile.name
        )
        val displayTitle = KnownAutoAppsDict.formatDisplayTitle(rawAppName, dictMatch)
        val permissionChips = mapPermissionsToRussianChips(rawPermissions)
        val description = dictMatch?.description ?: buildSmartDescription(
            rawPermissions = rawPermissions,
            activitiesCount = activities.size,
            isBackgroundService = isBackgroundService
        )

        val previews = if (includeUiPreviewGallery && zipEntries.isNotEmpty()) {
            decodeUiPreviewsFromApk(apkFile, zipEntries)
        } else {
            emptyList()
        }

        return ApkInspectionResult(
            rawAppName = rawAppName,
            displayTitle = displayTitle,
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            fileSize = apkFile.length(),
            sharedUserId = sharedUserId,
            icon = iconBitmap,
            description = description,
            permissionChips = permissionChips,
            rawPermissions = rawPermissions,
            activities = activities,
            isBackgroundService = isBackgroundService,
            uiPreviews = previews
        )
    }

    fun mapPermissionsToRussianChips(rawPermissions: List<String>): List<ReadablePermissionChip> {
        if (rawPermissions.isEmpty()) return emptyList()
        val chips = LinkedHashMap<String, ReadablePermissionChip>()
        for (perm in rawPermissions) {
            val upper = perm.uppercase(Locale.US)
            val short = upper.substringAfterLast('.')
            when {
                short == "ACCESS_FINE_LOCATION" || short == "ACCESS_COARSE_LOCATION" -> {
                    chips.putIfAbsent("gps", ReadablePermissionChip(perm, "📍 GPS / Геолокация"))
                }
                short == "INTERNET" -> {
                    chips.putIfAbsent("internet", ReadablePermissionChip(perm, "🌐 Интернет"))
                }
                short == "RECORD_AUDIO" -> {
                    chips.putIfAbsent("mic", ReadablePermissionChip(perm, "🎤 Микрофон"))
                }
                short == "BLUETOOTH" || short == "BLUETOOTH_ADMIN" ||
                    short == "BLUETOOTH_CONNECT" || short == "BLUETOOTH_SCAN" -> {
                    chips.putIfAbsent("bt", ReadablePermissionChip(perm, "📶 Bluetooth"))
                }
                short == "CAMERA" -> {
                    chips.putIfAbsent("cam", ReadablePermissionChip(perm, "📷 Камера"))
                }
                short == "RECEIVE_BOOT_COMPLETED" -> {
                    chips.putIfAbsent("boot", ReadablePermissionChip(perm, "🚀 Автозапуск при старте ГУ"))
                }
                short == "SYSTEM_ALERT_WINDOW" -> {
                    chips.putIfAbsent("overlay", ReadablePermissionChip(perm, "🪟 Поверх других окон"))
                }
            }
        }
        return chips.values.toList()
    }

    fun buildSmartDescription(
        rawPermissions: List<String>,
        activitiesCount: Int,
        isBackgroundService: Boolean
    ): String {
        val shorts = rawPermissions.map { it.substringAfterLast('.').uppercase(Locale.US) }.toSet()
        val hasGps = "ACCESS_FINE_LOCATION" in shorts || "ACCESS_COARSE_LOCATION" in shorts
        val hasNet = "INTERNET" in shorts
        val hasMic = "RECORD_AUDIO" in shorts
        val hasCam = "CAMERA" in shorts
        val hasBt = shorts.any { it.startsWith("BLUETOOTH") }
        val hasBoot = "RECEIVE_BOOT_COMPLETED" in shorts

        if (isBackgroundService) {
            val hints = buildList {
                if (hasGps) add("GPS")
                if (hasBt) add("Bluetooth")
                if (hasNet) add("сеть")
                if (hasBoot) add("автозапуск")
            }
            return if (hints.isEmpty()) {
                "Фоновая системная служба без собственного окна."
            } else {
                "Фоновая системная служба без собственного окна (${hints.joinToString(", ")})."
            }
        }

        if (hasGps) {
            return if (hasNet) {
                "Приложение с доступом к GPS, карте и интернету."
            } else {
                "Приложение с доступом к GPS и геоданным."
            }
        }
        if (hasCam || hasMic) {
            val parts = listOfNotNull(
                if (hasCam) "камере" else null,
                if (hasMic) "микрофону" else null
            ).joinToString(" и ")
            return "Мультимедийное или голосовое приложение с доступом к $parts."
        }
        if (hasBt) {
            return "Компонент для взаимодействия с Bluetooth-устройствами и связью."
        }
        if (hasNet) {
            return "Приложение с выходом в интернет и графическим интерфейсом."
        }
        return if (activitiesCount > 0) {
            "Локальное приложение или системная утилита ($activitiesCount экранов)."
        } else {
            "Системный компонент или модуль ресурсов."
        }
    }

    fun selectUiPreviewCandidates(
        entries: List<ZipSectionEntry>,
        maxCount: Int = UI_PREVIEW_MAX_COUNT
    ): List<ZipSectionEntry> {
        return entries.asSequence()
            .filter { entry ->
                if (entry.fileName.endsWith("/") || entry.isEncrypted) return@filter false
                val lower = entry.fileName.lowercase(Locale.US)
                if (lower.endsWith(".9.png")) return@filter false
                val inUiFolder = lower.startsWith("res/drawable") ||
                    lower.startsWith("res/mipmap") ||
                    lower.startsWith("assets/")
                if (!inUiFolder) return@filter false
                val ext = lower.substringAfterLast('.', "")
                ext in IMAGE_EXTS && entry.uncompressedSize >= UI_PREVIEW_MIN_BYTES
            }
            .sortedByDescending { it.uncompressedSize }
            .take(maxCount)
            .toList()
    }

    fun decodeUiPreviewsFromApk(
        apkFile: File,
        entries: List<ZipSectionEntry>
    ): List<ApkUiPreviewImage> {
        val candidates = selectUiPreviewCandidates(entries)
        if (candidates.isEmpty()) return emptyList()
        val fileLen = apkFile.length()
        return RandomAccessFile(apkFile, "r").use { raf ->
            candidates.mapNotNull { entry ->
                runCatching {
                    val bytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                        raf = raf,
                        baseOffset = 0L,
                        sectionSize = fileLen,
                        entry = entry,
                        maxBytes = MAX_IMAGE_DECODE_BYTES
                    )
                    val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOpts)
                    val w = boundsOpts.outWidth
                    val h = boundsOpts.outHeight
                    if (w <= 0 || h <= 0) return@runCatching null

                    val sample = computeInSampleSize(w, h, UI_PREVIEW_TARGET_PX, UI_PREVIEW_TARGET_PX)
                    val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
                    val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)
                        ?: return@runCatching null
                    ApkUiPreviewImage(
                        entry = entry,
                        width = w,
                        height = h,
                        bitmap = bmp.asImageBitmap()
                    )
                }.getOrNull()
            }
        }
    }

    private fun readManifestFallback(apkFile: File, entries: List<ZipSectionEntry>): ApkManifestInfo? {
        return runCatching {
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
                ApkManifestParser.parse(xmlBytes)
            }
        }.getOrNull()
    }

    fun computeInSampleSize(width: Int, height: Int, reqWidth: Int, reqHeight: Int): Int {
        var inSampleSize = 1
        if (height > reqHeight || width > reqWidth) {
            val halfHeight = height / 2
            val halfWidth = width / 2
            while ((halfHeight / inSampleSize) >= reqHeight && (halfWidth / inSampleSize) >= reqWidth) {
                inSampleSize *= 2
            }
        }
        return inSampleSize.coerceAtLeast(1)
    }

    private fun drawableToScaledImageBitmap(drawable: Drawable, maxSizePx: Int): ImageBitmap? {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            val src = drawable.bitmap
            return if (src.width <= maxSizePx && src.height <= maxSizePx) {
                src.asImageBitmap()
            } else {
                val scale = minOf(maxSizePx.toFloat() / src.width, maxSizePx.toFloat() / src.height)
                val tw = (src.width * scale).toInt().coerceAtLeast(1)
                val th = (src.height * scale).toInt().coerceAtLeast(1)
                Bitmap.createScaledBitmap(src, tw, th, true).asImageBitmap()
            }
        }
        val w = drawable.intrinsicWidth.takeIf { it > 0 }?.coerceAtMost(maxSizePx) ?: maxSizePx
        val h = drawable.intrinsicHeight.takeIf { it > 0 }?.coerceAtMost(maxSizePx) ?: maxSizePx
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bmp.asImageBitmap()
    }
}
