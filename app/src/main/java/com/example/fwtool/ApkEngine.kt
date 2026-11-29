package com.example.fwtool

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.android.apksig.ApkVerifier
import net.lingala.zip4j.ZipFile
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale

enum class ApkSourceKind {
    STANDALONE_FILE,
    WORKSPACE_ZIP_SECTION_ENTRY,
    DEEP_SCAN_FRAGMENT,
    EXT4_IMAGE_ENTRY
}

data class ApkPassportInfo(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int?,
    val targetSdk: Int?,
    val fileSize: Long,
    val permissions: List<String>,
    val icon: ImageBitmap?,
    val signatureStatus: String,
    val sharedUserId: String? = null
)

data class ApkResourceEntry(
    val entry: ZipSectionEntry,
    val isImage: Boolean,
    val isEditableText: Boolean,
    val imageWidth: Int? = null,
    val imageHeight: Int? = null,
    val thumbnail: ImageBitmap? = null
)

data class ApkSessionData(
    val workingApkFile: File,
    val displayName: String,
    val sourceKind: ApkSourceKind,
    val parentPart: ManifestPart? = null,
    val parentZipEntry: ZipSectionEntry? = null,
    val ext4ImgFile: File? = null,
    val ext4Superblock: Ext4Superblock? = null,
    val ext4Entry: Ext4Entry? = null,
    val passport: ApkPassportInfo,
    val allEntries: List<ZipSectionEntry>,
    val resourceEntries: List<ApkResourceEntry>,
    val signResult: ApkSignResult? = null
) {
    val canSaveBackToWorkspace: Boolean
        get() = sourceKind == ApkSourceKind.WORKSPACE_ZIP_SECTION_ENTRY &&
            parentPart != null &&
            parentZipEntry != null
}

object ApkEngine {

    private val IMAGE_EXTENSIONS = setOf("png", "webp", "jpg", "jpeg")
    private val ASSET_TEXT_EXTENSIONS = setOf(
        "json", "txt", "cfg", "ini", "html", "htm", "js", "css", "xml", "prop", "conf", "md", "list", "sh"
    )
    private const val MAX_IMAGE_RESOURCE_BYTES = 8 * 1024 * 1024 // 8 МБ на 1 ресурс
    private const val MAX_THUMB_PRELOAD_COUNT = 250

    fun editorCacheDir(context: Context): File =
        File(context.cacheDir, "apk_editor").apply { mkdirs() }

    fun clearApkEditorCache(context: Context) {
        runCatching { File(context.cacheDir, "apk_editor").deleteRecursively() }
    }

    fun openApkFromUri(
        context: Context,
        uri: Uri,
        displayName: String
    ): ApkSessionData {
        clearApkEditorCache(context)
        val workingFile = File(editorCacheDir(context), "working_apk.apk")
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        context.contentResolver.openInputStream(uri)?.use { input ->
            workingFile.outputStream().use { out ->
                while (true) {
                    val r = input.read(buffer)
                    if (r <= 0) break
                    out.write(buffer, 0, r)
                }
            }
        } ?: error("Не удалось прочитать выбранный APK-файл")

        return buildSessionFromWorkingFile(
            context = context,
            workingFile = workingFile,
            displayName = displayName,
            sourceKind = ApkSourceKind.STANDALONE_FILE
        )
    }

    fun openApkFromExt4Entry(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry
    ): ApkSessionData {
        clearApkEditorCache(context)
        val workingFile = File(editorCacheDir(context), "working_apk.apk")
        Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, workingFile)
        return buildSessionFromWorkingFile(
            context = context,
            workingFile = workingFile,
            displayName = entry.name,
            sourceKind = ApkSourceKind.EXT4_IMAGE_ENTRY,
            ext4ImgFile = imgFile,
            ext4Superblock = superblock,
            ext4Entry = entry
        )
    }

    fun openApkFromZipSectionEntry(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): ApkSessionData {
        clearApkEditorCache(context)
        val workingFile = File(editorCacheDir(context), "working_apk.apk")
        val srcFile: File
        val off: Long
        val sz: Long
        if (sourceFile != null) {
            srcFile = sourceFile
            off = baseOffset
            sz = sectionSize
        } else {
            val targetPart = requireNotNull(part) { "Секция не указана" }
            val dir = FirmwareEngine.workDir(context)
            val partFile = File(File(dir, "parts"), targetPart.name)
            if (partFile.exists()) {
                srcFile = partFile
                off = 0L
                sz = partFile.length()
            } else {
                srcFile = FirmwareEngine.originalBinaryFile(context)
                off = targetPart.offset
                sz = targetPart.size
            }
        }

        ZipSectionReader.extractEntryToTempFile(
            sourceFile = srcFile,
            baseOffset = off,
            sectionSize = sz,
            entry = entry,
            destFile = workingFile
        )

        val kind = if (sourceFile == null && part != null) {
            ApkSourceKind.WORKSPACE_ZIP_SECTION_ENTRY
        } else {
            ApkSourceKind.DEEP_SCAN_FRAGMENT
        }

        return buildSessionFromWorkingFile(
            context = context,
            workingFile = workingFile,
            displayName = entry.displayName,
            sourceKind = kind,
            parentPart = part,
            parentZipEntry = entry
        )
    }

    fun openApkFromDeepScanHit(
        context: Context,
        part: ManifestPart,
        hit: DeepScanHit
    ): ApkSessionData {
        clearApkEditorCache(context)
        val workingFile = File(editorCacheDir(context), "working_apk.apk")
        val dir = FirmwareEngine.workDir(context)
        val partFile = File(File(dir, "parts"), part.name)
        val sourceFile: File
        val startPos: Long
        if (partFile.exists()) {
            sourceFile = partFile
            startPos = hit.relativeOffset
        } else {
            sourceFile = FirmwareEngine.originalBinaryFile(context)
            startPos = part.offset + hit.relativeOffset
        }
        require(sourceFile.exists()) { "Исходный файл не найден" }

        val copyLen = minOf(hit.estimatedSize, (sourceFile.length() - startPos).coerceAtLeast(0L))
        require(copyLen > 22L) { ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR }

        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        RandomAccessFile(sourceFile, "r").use { raf ->
            raf.seek(startPos)
            var remaining = copyLen
            workingFile.outputStream().use { out ->
                while (remaining > 0L) {
                    val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                    val r = raf.read(buffer, 0, toRead)
                    if (r <= 0) break
                    out.write(buffer, 0, r)
                    remaining -= r.toLong()
                }
            }
        }

        val zipObj = ZipFile(workingFile)
        val validZip = runCatching { zipObj.isValidZipFile }.getOrDefault(false)
        if (!validZip) {
            workingFile.delete()
            throw IllegalStateException(ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR)
        }

        return buildSessionFromWorkingFile(
            context = context,
            workingFile = workingFile,
            displayName = hit.suggestedExportFileName,
            sourceKind = ApkSourceKind.DEEP_SCAN_FRAGMENT,
            parentPart = part
        )
    }

    fun refreshSession(
        context: Context,
        previous: ApkSessionData,
        signResult: ApkSignResult? = previous.signResult
    ): ApkSessionData {
        return buildSessionFromWorkingFile(
            context = context,
            workingFile = previous.workingApkFile,
            displayName = previous.displayName,
            sourceKind = previous.sourceKind,
            parentPart = previous.parentPart,
            parentZipEntry = previous.parentZipEntry,
            ext4ImgFile = previous.ext4ImgFile,
            ext4Superblock = previous.ext4Superblock,
            ext4Entry = previous.ext4Entry,
            signResult = signResult
        )
    }

    private fun buildSessionFromWorkingFile(
        context: Context,
        workingFile: File,
        displayName: String,
        sourceKind: ApkSourceKind,
        parentPart: ManifestPart? = null,
        parentZipEntry: ZipSectionEntry? = null,
        ext4ImgFile: File? = null,
        ext4Superblock: Ext4Superblock? = null,
        ext4Entry: Ext4Entry? = null,
        signResult: ApkSignResult? = null
    ): ApkSessionData {
        val allEntries = ZipSectionReader.listEntriesFromPartFile(workingFile)
        if (allEntries.isEmpty()) {
            throw IllegalStateException(ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR)
        }
        val passport = readApkPassport(context, workingFile, displayName, allEntries)
        val resources = buildApkResourceEntries(workingFile, allEntries)
        return ApkSessionData(
            workingApkFile = workingFile,
            displayName = displayName,
            sourceKind = sourceKind,
            parentPart = parentPart,
            parentZipEntry = parentZipEntry,
            ext4ImgFile = ext4ImgFile,
            ext4Superblock = ext4Superblock,
            ext4Entry = ext4Entry,
            passport = passport,
            allEntries = allEntries,
            resourceEntries = resources,
            signResult = signResult
        )
    }

    @Suppress("DEPRECATION")
    fun readApkPassport(
        context: Context,
        apkFile: File,
        fallbackName: String,
        entries: List<ZipSectionEntry>
    ): ApkPassportInfo {
        val pm = context.packageManager
        val pkgInfo: PackageInfo? = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_PERMISSIONS)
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
            appInfo?.loadIcon(pm)?.let { drawableToImageBitmap(it, 128) }
        }.getOrNull()

        // Резервный парсер бинарного AndroidManifest.xml, если PackageManager не смог прочитать APK
        val manifestFallback = if (pkgInfo == null || pmLabel == null) {
            runCatching {
                val manifestEntry = entries.firstOrNull {
                    it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
                }
                if (manifestEntry != null && !manifestEntry.isEncrypted) {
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
                } else {
                    null
                }
            }.getOrNull()
        } else {
            null
        }

        val packageName = pkgInfo?.packageName?.takeIf { it.isNotBlank() }
            ?: manifestFallback?.packageName
            ?: "Не определён"
        val appName = pmLabel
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
        val permissions = pkgInfo?.requestedPermissions?.toList().orEmpty()
        val sharedUserId = pkgInfo?.sharedUserId?.takeIf { it.isNotBlank() }
        val sigStatus = inspectApkSignatureStatus(apkFile)

        return ApkPassportInfo(
            appName = appName,
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            fileSize = apkFile.length(),
            permissions = permissions,
            icon = iconBitmap,
            signatureStatus = sigStatus,
            sharedUserId = sharedUserId
        )
    }

    fun inspectApkSignatureStatus(apkFile: File): String {
        return runCatching {
            val res = ApkVerifier.Builder(apkFile).build().verify()
            if (res.isVerified) {
                val schemes = buildList {
                    if (res.isVerifiedUsingV1Scheme) add("v1")
                    if (res.isVerifiedUsingV2Scheme) add("v2")
                    if (res.isVerifiedUsingV3Scheme) add("v3")
                }.joinToString(" + ").ifBlank { "OK" }
                "Подписан ($schemes)"
            } else {
                "Не подписан / подпись устарела"
            }
        }.getOrDefault("Не подписан / не проверен")
    }

    private fun buildApkResourceEntries(
        apkFile: File,
        entries: List<ZipSectionEntry>
    ): List<ApkResourceEntry> {
        val filtered = entries.filter { entry ->
            val lower = entry.fileName.lowercase(Locale.US)
            val ext = lower.substringAfterLast('.', "")
            val inResOrAssets = lower.startsWith("res/") || lower.startsWith("assets/")
            val isImg = ext in IMAGE_EXTENSIONS && (inResOrAssets || !lower.contains('/'))
            val isAssetText = lower.startsWith("assets/") && ext in ASSET_TEXT_EXTENSIONS
            val isResRawText = lower.startsWith("res/raw/") && ext in ASSET_TEXT_EXTENSIONS
            isImg || isAssetText || isResRawText
        }

        var decodedCount = 0
        return RandomAccessFile(apkFile, "r").use { raf ->
            val fileLen = apkFile.length()
            filtered.map { entry ->
                val lower = entry.fileName.lowercase(Locale.US)
                val ext = lower.substringAfterLast('.', "")
                val isImg = ext in IMAGE_EXTENSIONS
                val isAssetText = !isImg &&
                    entry.uncompressedSize in 0L..ZipSectionReader.MAX_TEXT_EDIT_BYTES.toLong() &&
                    !entry.isEncrypted

                if (isImg && !entry.isEncrypted && decodedCount < MAX_THUMB_PRELOAD_COUNT) {
                    decodedCount++
                    val decoded = runCatching {
                        decodeImageBoundsAndThumb(raf, fileLen, entry, maxThumbPx = 96)
                    }.getOrNull()
                    ApkResourceEntry(
                        entry = entry,
                        isImage = true,
                        isEditableText = false,
                        imageWidth = decoded?.first,
                        imageHeight = decoded?.second,
                        thumbnail = decoded?.third
                    )
                } else {
                    ApkResourceEntry(
                        entry = entry,
                        isImage = isImg,
                        isEditableText = isAssetText
                    )
                }
            }
        }
    }

    private fun decodeImageBoundsAndThumb(
        raf: RandomAccessFile,
        fileLen: Long,
        entry: ZipSectionEntry,
        maxThumbPx: Int
    ): Triple<Int, Int, ImageBitmap?> {
        val bytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
            raf = raf,
            baseOffset = 0L,
            sectionSize = fileLen,
            entry = entry,
            maxBytes = MAX_IMAGE_RESOURCE_BYTES
        )
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOpts)
        val w = boundsOpts.outWidth
        val h = boundsOpts.outHeight
        if (w <= 0 || h <= 0) return Triple(0, 0, null)

        val sample = computeInSampleSize(w, h, maxThumbPx, maxThumbPx)
        val thumbOpts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, thumbOpts)
        return Triple(w, h, bmp?.asImageBitmap())
    }

    fun loadFullPreviewImage(apkFile: File, entry: ZipSectionEntry): Pair<Pair<Int, Int>, ImageBitmap?> {
        return RandomAccessFile(apkFile, "r").use { raf ->
            val bytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                raf = raf,
                baseOffset = 0L,
                sectionSize = apkFile.length(),
                entry = entry,
                maxBytes = MAX_IMAGE_RESOURCE_BYTES
            )
            val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOpts)
            val w = boundsOpts.outWidth.coerceAtLeast(0)
            val h = boundsOpts.outHeight.coerceAtLeast(0)
            if (w <= 0 || h <= 0) {
                return@use (0 to 0) to null
            }
            val sample = computeInSampleSize(w, h, 1024, 1024)
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)
            (w to h) to bmp?.asImageBitmap()
        }
    }

    fun readApkEntryTextForEdit(apkFile: File, entry: ZipSectionEntry): String =
        ZipSectionReader.readEntryTextForEdit(
            sourceFile = apkFile,
            baseOffset = 0L,
            sectionSize = apkFile.length(),
            entry = entry
        )

    fun saveTextToApkEntry(apkFile: File, entry: ZipSectionEntry, newText: String) {
        ZipSectionReader.replaceEntryText(
            zipFile = apkFile,
            entryPath = entry.fileName,
            newText = newText,
            compressionMethodCode = entry.compressionMethod
        )
    }

    fun replaceApkEntryFromUri(
        context: Context,
        apkFile: File,
        entry: ZipSectionEntry,
        inputUri: Uri
    ) {
        context.contentResolver.openInputStream(inputUri)?.use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = apkFile,
                entryPath = entry.fileName,
                input = input,
                compressionMethodCode = entry.compressionMethod
            )
        } ?: error("Не удалось открыть выбранный файл для замены")
    }

    fun addFileToApkFromUri(
        context: Context,
        apkFile: File,
        entryPath: String,
        inputUri: Uri
    ) {
        context.contentResolver.openInputStream(inputUri)?.use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = apkFile,
                entryPath = entryPath,
                input = input,
                compressionMethodCode = null
            )
        } ?: error("Не удалось открыть выбранный файл для добавления")
    }

    fun deleteApkEntry(apkFile: File, entry: ZipSectionEntry) {
        ZipSectionReader.deleteEntry(apkFile, entry.fileName)
    }

    fun exportApkEntryToUri(
        context: Context,
        apkFile: File,
        entry: ZipSectionEntry,
        outputUri: Uri
    ): Long = ZipSectionReader.exportEntryToUri(
        context = context,
        sourceFile = apkFile,
        baseOffset = 0L,
        sectionSize = apkFile.length(),
        entry = entry,
        outputUri = outputUri
    )

    fun saveSignedApkToWorkspaceSection(
        context: Context,
        session: ApkSessionData
    ): String {
        val part = requireNotNull(session.parentPart) { "Родительская секция не указана" }
        val zipEntry = requireNotNull(session.parentZipEntry) { "Запись APK в секции не указана" }
        val partFile = FirmwareEngine.ensurePartExtractedToWorkspace(context, part)
        session.workingApkFile.inputStream().use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = partFile,
                entryPath = zipEntry.fileName,
                input = input,
                compressionMethodCode = zipEntry.compressionMethod
            )
        }
        FirmwareEngine.syncManifestModificationFlags(context)
        return "APK ${zipEntry.displayName} обновлён внутри секции ${part.name}"
    }

    fun exportApkToUri(
        context: Context,
        workingApkFile: File,
        outputUri: Uri
    ): Long {
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        var total = 0L
        workingApkFile.inputStream().use { input ->
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                while (true) {
                    val r = input.read(buffer)
                    if (r <= 0) break
                    out.write(buffer, 0, r)
                    total += r.toLong()
                }
            } ?: error("Не удалось открыть файл для сохранения APK")
        }
        return total
    }

    private fun computeInSampleSize(width: Int, height: Int, reqWidth: Int, reqHeight: Int): Int {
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

    private fun drawableToImageBitmap(drawable: Drawable, sizePx: Int): ImageBitmap? {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            val src = drawable.bitmap
            return if (src.width <= sizePx && src.height <= sizePx) {
                src.asImageBitmap()
            } else {
                Bitmap.createScaledBitmap(src, sizePx, sizePx, true).asImageBitmap()
            }
        }
        val w = drawable.intrinsicWidth.takeIf { it > 0 }?.coerceAtMost(sizePx) ?: sizePx
        val h = drawable.intrinsicHeight.takeIf { it > 0 }?.coerceAtMost(sizePx) ?: sizePx
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bmp.asImageBitmap()
    }
}
