package com.example.fwtool

import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipFile

data class ApkIntentFilter(
    val actions: List<String> = emptyList(),
    val categories: List<String> = emptyList(),
    val dataSpecs: List<String> = emptyList()
)

data class ApkUsesLibraryDecl(
    val name: String,
    val required: Boolean = true
)

data class ApkUiResourceSummary(
    val layoutFiles: List<String> = emptyList(),
    val dialogAndOverlayLayouts: List<String> = emptyList(),
    val carSettingsUiStrings: List<String> = emptyList()
)

data class ApkComponentDecl(
    val kind: String, // "activity" | "service" | "receiver" | "provider"
    val name: String,
    val permission: String? = null,
    val exported: Boolean? = null,
    val authorities: String? = null,
    val intentFilters: List<ApkIntentFilter> = emptyList()
) {
    val effectiveExported: Boolean
        get() = exported ?: intentFilters.isNotEmpty()
}

data class ApkMetaDataEntry(
    val name: String,
    val value: String
)

data class ApkDeepManifestInfo(
    val packageName: String? = null,
    val appLabel: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val sharedUserId: String? = null,
    val usesPermissions: List<String> = emptyList(),
    val declaredPermissions: List<String> = emptyList(),
    val usesLibraries: List<ApkUsesLibraryDecl> = emptyList(),
    val activities: List<ApkComponentDecl> = emptyList(),
    val services: List<ApkComponentDecl> = emptyList(),
    val receivers: List<ApkComponentDecl> = emptyList(),
    val providers: List<ApkComponentDecl> = emptyList(),
    val metaData: List<ApkMetaDataEntry> = emptyList(),
    val intentActions: List<String> = emptyList()
)

data class ApkCertificateInfo(
    val sha256: String,
    val sha1: String,
    val subject: String,
    val issuer: String,
    val serialNumberHex: String,
    val notBeforeIso: String,
    val notAfterIso: String,
    val scheme: String
)

data class DexDeepSignals(
    val dexFilesCount: Int = 0,
    val loadedNativeLibs: List<String> = emptyList(),
    val jniNativeMethods: List<String> = emptyList(),
    val aidlInterfaces: List<String> = emptyList(),
    val vhalReferences: List<String> = emptyList(),
    val socketsAndSerial: List<String> = emptyList(),
    val deviceNodeRefs: List<String> = emptyList(),
    val contentUris: List<String> = emptyList(),
    val intentActions: List<String> = emptyList(),
    val cameraAndMcuSignals: List<String> = emptyList(),
    val matchedPackageDescriptors: List<String> = emptyList(),
    val carSettingAndCanSignals: List<String> = emptyList(),
    val dexWriteOps: List<String> = emptyList(),
    val dexReadOps: List<String> = emptyList()
)

object MaxApkDeepParser {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103

    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_FLOAT = 0x04
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val UTF8_FLAG = 0x0100

    private const val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42"
    private const val APK_SIGNATURE_SCHEME_V2_ID = 0x7109871aL
    private const val APK_SIGNATURE_SCHEME_V3_ID = 0xf05368c0L
    private const val APK_SIGNATURE_SCHEME_V31_ID = 0x1b93ad61L

    private const val MAX_DEX_BYTES = 48L * 1024L * 1024L
    private const val MAX_DEX_STRING_BYTES = 512
    private const val MAX_COLLECT_PER_CATEGORY = 64

    // ==================== 1. Full AndroidManifest.xml Parser ====================

    fun parseFullManifest(bytes: ByteArray): ApkDeepManifestInfo? {
        if (bytes.size < 8) return null
        val rootType = readU16LE(bytes, 0)
        return if (rootType == RES_XML_TYPE) {
            parseBinaryFullAxml(bytes)
        } else {
            parseTextXmlFullFallback(bytes)
        }
    }

    private fun parseBinaryFullAxml(bytes: ByteArray): ApkDeepManifestInfo? {
        val rootHdrSize = readU16LE(bytes, 2).coerceAtLeast(8)
        var pos = rootHdrSize
        var strings: List<String> = emptyList()

        var packageName: String? = null
        var appLabel: String? = null
        var versionName: String? = null
        var versionCode: Long? = null
        var minSdk: Int? = null
        var targetSdk: Int? = null
        var sharedUserId: String? = null

        val usesPermissions = LinkedHashSet<String>()
        val declaredPermissions = LinkedHashSet<String>()
        val usesLibraries = ArrayList<ApkUsesLibraryDecl>()
        val activities = ArrayList<ApkComponentDecl>()
        val services = ArrayList<ApkComponentDecl>()
        val receivers = ArrayList<ApkComponentDecl>()
        val providers = ArrayList<ApkComponentDecl>()
        val metaData = ArrayList<ApkMetaDataEntry>()
        val intentActions = LinkedHashSet<String>()
        val tagStack = ArrayList<String>()

        var activeComponentKind: String? = null
        var activeComponentIdx: Int = -1
        var curFilterActions: LinkedHashSet<String>? = null
        var curFilterCategories: LinkedHashSet<String>? = null
        var curFilterData: LinkedHashSet<String>? = null

        fun attachFilterToComponent(kind: String?, idx: Int, filter: ApkIntentFilter) {
            if (filter.actions.isEmpty() && filter.categories.isEmpty() && filter.dataSpecs.isEmpty()) return
            val targetList = when (kind) {
                "activity" -> activities
                "service" -> services
                "receiver" -> receivers
                "provider" -> providers
                else -> return
            }
            if (idx in targetList.indices) {
                val cur = targetList[idx]
                targetList[idx] = cur.copy(intentFilters = cur.intentFilters + filter)
            }
        }

        while (pos + 8 <= bytes.size) {
            val chunkType = readU16LE(bytes, pos)
            val chunkHdrSize = readU16LE(bytes, pos + 2)
            val chunkSizeLong = readU32LE(bytes, pos + 4)
            if (chunkSizeLong < 8L || chunkHdrSize < 8 || pos.toLong() + chunkSizeLong > bytes.size.toLong()) {
                break
            }
            val chunkSize = chunkSizeLong.toInt()

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    if (strings.isEmpty()) {
                        strings = parseStringPool(bytes, pos, chunkHdrSize, chunkSize)
                    }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    if (pos + 36 <= pos + chunkSize) {
                        val nameIdx = readI32LE(bytes, pos + 20)
                        val tagName = strings.getOrNull(nameIdx).orEmpty()
                        tagStack.add(tagName)

                        val attrStart = readU16LE(bytes, pos + 24)
                        val attrSize = readU16LE(bytes, pos + 26).coerceAtLeast(20)
                        val attrCount = readU16LE(bytes, pos + 28)

                        val attrs = LinkedHashMap<String, Pair<Int, Int>>() // attrName -> (dataType, dataVal)
                        val strAttrs = LinkedHashMap<String, String>()
                        for (a in 0 until attrCount) {
                            val attrOff = pos + 16 + attrStart + a * attrSize
                            if (attrOff + 20 > pos + chunkSize) break
                            val attrNameIdx = readI32LE(bytes, attrOff + 4)
                            val rawValIdx = readI32LE(bytes, attrOff + 8)
                            val dataType = bytes[attrOff + 15].toInt() and 0xFF
                            val dataVal = readI32LE(bytes, attrOff + 16)
                            val attrName = strings.getOrNull(attrNameIdx) ?: continue

                            attrs[attrName] = dataType to dataVal
                            val resolved = resolveAttributeString(strings, rawValIdx, dataType, dataVal)
                            if (!resolved.isNullOrBlank()) {
                                strAttrs[attrName] = resolved.trim()
                            }
                        }

                        when (tagName) {
                            "manifest" -> {
                                if (packageName == null) packageName = strAttrs["package"]
                                if (versionName == null) versionName = strAttrs["versionName"]
                                if (sharedUserId == null) sharedUserId = strAttrs["sharedUserId"]
                                if (versionCode == null) {
                                    attrs["versionCode"]?.let { (t, v) ->
                                        versionCode = when (t) {
                                            TYPE_INT_DEC, TYPE_INT_HEX -> v.toLong() and 0xFFFFFFFFL
                                            else -> strAttrs["versionCode"]?.toLongOrNull()
                                        }
                                    }
                                }
                            }
                            "uses-sdk" -> {
                                if (minSdk == null) {
                                    minSdk = attrs["minSdkVersion"]?.let { (t, v) ->
                                        if (t == TYPE_INT_DEC || t == TYPE_INT_HEX) v else strAttrs["minSdkVersion"]?.toIntOrNull()
                                    }
                                }
                                if (targetSdk == null) {
                                    targetSdk = attrs["targetSdkVersion"]?.let { (t, v) ->
                                        if (t == TYPE_INT_DEC || t == TYPE_INT_HEX) v else strAttrs["targetSdkVersion"]?.toIntOrNull()
                                    }
                                }
                            }
                            "application" -> {
                                if (appLabel == null) appLabel = strAttrs["label"]
                            }
                            "uses-library" -> {
                                val libName = strAttrs["name"]
                                if (!libName.isNullOrBlank()) {
                                    val req = attrs["required"]?.let { (_, v) -> v != 0 } ?: true
                                    usesLibraries.add(ApkUsesLibraryDecl(libName, req))
                                }
                            }
                            "uses-permission", "uses-permission-sdk-23" -> {
                                strAttrs["name"]?.let { usesPermissions.add(it) }
                            }
                            "permission" -> {
                                strAttrs["name"]?.let { pName ->
                                    val prot = attrs["protectionLevel"]?.let { (t, v) ->
                                        decodeProtectionLevel(t, v, strAttrs["protectionLevel"])
                                    }
                                    declaredPermissions.add(if (prot != null) "$pName ($prot)" else pName)
                                }
                            }
                            "activity", "activity-alias" -> {
                                val rawName = strAttrs["name"]
                                if (rawName != null) {
                                    activities.add(
                                        ApkComponentDecl(
                                            kind = "activity",
                                            name = qualifyComponentName(packageName, rawName),
                                            permission = strAttrs["permission"],
                                            exported = attrs["exported"]?.let { (_, v) -> v != 0 }
                                        )
                                    )
                                    activeComponentKind = "activity"
                                    activeComponentIdx = activities.lastIndex
                                }
                            }
                            "service" -> {
                                val rawName = strAttrs["name"]
                                if (rawName != null) {
                                    services.add(
                                        ApkComponentDecl(
                                            kind = "service",
                                            name = qualifyComponentName(packageName, rawName),
                                            permission = strAttrs["permission"],
                                            exported = attrs["exported"]?.let { (_, v) -> v != 0 }
                                        )
                                    )
                                    activeComponentKind = "service"
                                    activeComponentIdx = services.lastIndex
                                }
                            }
                            "receiver" -> {
                                val rawName = strAttrs["name"]
                                if (rawName != null) {
                                    receivers.add(
                                        ApkComponentDecl(
                                            kind = "receiver",
                                            name = qualifyComponentName(packageName, rawName),
                                            permission = strAttrs["permission"],
                                            exported = attrs["exported"]?.let { (_, v) -> v != 0 }
                                        )
                                    )
                                    activeComponentKind = "receiver"
                                    activeComponentIdx = receivers.lastIndex
                                }
                            }
                            "provider" -> {
                                val rawName = strAttrs["name"]
                                if (rawName != null) {
                                    providers.add(
                                        ApkComponentDecl(
                                            kind = "provider",
                                            name = qualifyComponentName(packageName, rawName),
                                            permission = strAttrs["permission"],
                                            exported = attrs["exported"]?.let { (_, v) -> v != 0 },
                                            authorities = strAttrs["authorities"]
                                        )
                                    )
                                    activeComponentKind = "provider"
                                    activeComponentIdx = providers.lastIndex
                                }
                            }
                            "intent-filter" -> {
                                curFilterActions = LinkedHashSet()
                                curFilterCategories = LinkedHashSet()
                                curFilterData = LinkedHashSet()
                            }
                            "meta-data" -> {
                                val mName = strAttrs["name"]
                                if (mName != null) {
                                    val mVal = strAttrs["value"]
                                        ?: strAttrs["resource"]
                                        ?: ""
                                    metaData.add(ApkMetaDataEntry(name = mName, value = mVal))
                                }
                            }
                            "action" -> {
                                if ("intent-filter" in tagStack) {
                                    strAttrs["name"]?.let { act ->
                                        intentActions.add(act)
                                        curFilterActions?.add(act)
                                    }
                                }
                            }
                            "category" -> {
                                if ("intent-filter" in tagStack) {
                                    strAttrs["name"]?.let { cat -> curFilterCategories?.add(cat) }
                                }
                            }
                            "data" -> {
                                if ("intent-filter" in tagStack) {
                                    val parts = buildList {
                                        strAttrs["scheme"]?.let { add("scheme=$it") }
                                        strAttrs["host"]?.let { add("host=$it") }
                                        strAttrs["path"]?.let { add("path=$it") }
                                        strAttrs["pathPrefix"]?.let { add("pathPrefix=$it") }
                                        strAttrs["mimeType"]?.let { add("mime=$it") }
                                    }
                                    if (parts.isNotEmpty()) {
                                        curFilterData?.add(parts.joinToString(" "))
                                    }
                                }
                            }
                        }
                    }
                }
                RES_XML_END_ELEMENT_TYPE -> {
                    val closedTag = if (tagStack.isNotEmpty()) tagStack.removeAt(tagStack.lastIndex) else null
                    when (closedTag) {
                        "intent-filter" -> {
                            val actList = curFilterActions?.toList().orEmpty()
                            val catList = curFilterCategories?.toList().orEmpty()
                            val dataList = curFilterData?.toList().orEmpty()
                            attachFilterToComponent(
                                activeComponentKind,
                                activeComponentIdx,
                                ApkIntentFilter(actList, catList, dataList)
                            )
                            curFilterActions = null
                            curFilterCategories = null
                            curFilterData = null
                        }
                        "activity", "activity-alias", "service", "receiver", "provider" -> {
                            activeComponentKind = null
                            activeComponentIdx = -1
                        }
                    }
                }
            }
            pos += chunkSize
        }

        if (packageName == null && appLabel == null && activities.isEmpty() && services.isEmpty()) {
            return null
        }

        return ApkDeepManifestInfo(
            packageName = packageName,
            appLabel = appLabel,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            sharedUserId = sharedUserId,
            usesPermissions = usesPermissions.toList(),
            declaredPermissions = declaredPermissions.toList(),
            usesLibraries = usesLibraries,
            activities = activities,
            services = services,
            receivers = receivers,
            providers = providers,
            metaData = metaData,
            intentActions = intentActions.toList()
        )
    }

    private fun resolveAttributeString(
        strings: List<String>,
        rawValIdx: Int,
        dataType: Int,
        dataVal: Int
    ): String? {
        return when (dataType) {
            TYPE_STRING -> strings.getOrNull(dataVal)
            TYPE_INT_DEC -> dataVal.toString()
            TYPE_INT_HEX -> "0x" + (dataVal.toLong() and 0xFFFFFFFFL).toString(16)
            TYPE_INT_BOOLEAN -> if (dataVal != 0) "true" else "false"
            TYPE_REFERENCE -> "@0x" + (dataVal.toLong() and 0xFFFFFFFFL).toString(16)
            TYPE_FLOAT -> java.lang.Float.intBitsToFloat(dataVal).toString()
            else -> if (rawValIdx >= 0) strings.getOrNull(rawValIdx) else null
        }
    }

    private fun decodeProtectionLevel(dataType: Int, dataVal: Int, textFallback: String?): String? {
        if (!textFallback.isNullOrBlank() && !textFallback.all { it.isDigit() } && !textFallback.startsWith("0x")) {
            return textFallback
        }
        if (dataType != TYPE_INT_DEC && dataType != TYPE_INT_HEX) return textFallback
        val base = dataVal and 0x0F
        val flags = mutableListOf<String>()
        when (base) {
            0 -> flags.add("normal")
            1 -> flags.add("dangerous")
            2 -> flags.add("signature")
            3 -> flags.add("signatureOrSystem")
        }
        if ((dataVal and 0x10) != 0) flags.add("privileged")
        if ((dataVal and 0x20) != 0) flags.add("development")
        if ((dataVal and 0x100) != 0) flags.add("preinstalled")
        return flags.joinToString("|").ifBlank { "0x${dataVal.toString(16)}" }
    }

    private fun qualifyComponentName(pkg: String?, rawName: String): String {
        if (pkg.isNullOrBlank()) return rawName
        return when {
            rawName.startsWith(".") -> "$pkg$rawName"
            !rawName.contains('.') -> "$pkg.$rawName"
            else -> rawName
        }
    }

    private fun parseTextXmlFullFallback(bytes: ByteArray): ApkDeepManifestInfo? {
        val text = String(bytes, 0, minOf(bytes.size, 256 * 1024), StandardCharsets.UTF_8)
        if (!text.contains("<manifest", ignoreCase = true)) return null

        val manifestTag = Regex("""<manifest\b([^>]*)>""", RegexOption.DOT_MATCHES_ALL)
            .find(text)?.groupValues?.getOrNull(1).orEmpty()
        val pkg = attrValue(manifestTag, "package")
        val verName = attrValue(manifestTag, "android:versionName") ?: attrValue(manifestTag, "versionName")
        val verCode = (attrValue(manifestTag, "android:versionCode") ?: attrValue(manifestTag, "versionCode"))?.toLongOrNull()
        val sharedUid = attrValue(manifestTag, "android:sharedUserId") ?: attrValue(manifestTag, "sharedUserId")
        val appLabel = attrValue(text, "android:label")

        val usesSdkMatch = Regex("""<uses-sdk\b([^>]*)/?>""").find(text)?.groupValues?.getOrNull(1).orEmpty()
        val minSdk = (attrValue(usesSdkMatch, "android:minSdkVersion") ?: attrValue(usesSdkMatch, "minSdkVersion"))?.toIntOrNull()
        val targetSdk = (attrValue(usesSdkMatch, "android:targetSdkVersion") ?: attrValue(usesSdkMatch, "targetSdkVersion"))?.toIntOrNull()

        val usesLibs = mutableListOf<ApkUsesLibraryDecl>()
        Regex("""<uses-library\b([^>]*)/?>""").findAll(text).forEach { m ->
            val attrs = m.groupValues[1]
            val libName = attrValue(attrs, "android:name") ?: attrValue(attrs, "name") ?: return@forEach
            val req = (attrValue(attrs, "android:required") ?: attrValue(attrs, "required"))?.toBooleanStrictOrNull() ?: true
            usesLibs.add(ApkUsesLibraryDecl(libName, req))
        }

        val usesPerms = LinkedHashSet<String>()
        Regex("""<uses-permission(?:-sdk-23)?\b([^>]*)/?>""").findAll(text).forEach { m ->
            attrValue(m.groupValues[1], "android:name")?.let { usesPerms.add(it) }
        }
        val declPerms = LinkedHashSet<String>()
        Regex("""<permission\b([^>]*)/?>""").findAll(text).forEach { m ->
            val pName = attrValue(m.groupValues[1], "android:name")
            val prot = attrValue(m.groupValues[1], "android:protectionLevel")
            if (pName != null) {
                declPerms.add(if (prot != null) "$pName ($prot)" else pName)
            }
        }

        fun extractFiltersFromBody(body: String): List<ApkIntentFilter> {
            val filters = mutableListOf<ApkIntentFilter>()
            Regex("""<intent-filter\b[^>]*>(.*?)</intent-filter>""", RegexOption.DOT_MATCHES_ALL)
                .findAll(body)
                .forEach { fm ->
                    val inner = fm.groupValues[1]
                    val fActs = Regex("""<action\b([^>]*)/?>""").findAll(inner)
                        .mapNotNull { attrValue(it.groupValues[1], "android:name") }.toList()
                    val fCats = Regex("""<category\b([^>]*)/?>""").findAll(inner)
                        .mapNotNull { attrValue(it.groupValues[1], "android:name") }.toList()
                    val fData = Regex("""<data\b([^>]*)/?>""").findAll(inner)
                        .mapNotNull { dm ->
                            val da = dm.groupValues[1]
                            buildList {
                                attrValue(da, "android:scheme")?.let { add("scheme=$it") }
                                attrValue(da, "android:host")?.let { add("host=$it") }
                                attrValue(da, "android:mimeType")?.let { add("mime=$it") }
                            }.takeIf { it.isNotEmpty() }?.joinToString(" ")
                        }.toList()
                    if (fActs.isNotEmpty() || fCats.isNotEmpty() || fData.isNotEmpty()) {
                        filters.add(ApkIntentFilter(fActs, fCats, fData))
                    }
                }
            return filters
        }

        fun extractComponents(tag: String): List<ApkComponentDecl> {
            val out = mutableListOf<ApkComponentDecl>()
            val blockRegex = Regex("""<$tag\b([^>/]*)(?:>(.*?)</$tag>|/>)""", RegexOption.DOT_MATCHES_ALL)
            blockRegex.findAll(text).forEach { m ->
                val attrsStr = m.groupValues[1]
                val body = m.groupValues.getOrElse(2) { "" }
                val name = attrValue(attrsStr, "android:name") ?: return@forEach
                out.add(
                    ApkComponentDecl(
                        kind = if (tag == "activity-alias") "activity" else tag,
                        name = qualifyComponentName(pkg, name),
                        permission = attrValue(attrsStr, "android:permission"),
                        exported = attrValue(attrsStr, "android:exported")?.toBooleanStrictOrNull(),
                        authorities = if (tag == "provider") attrValue(attrsStr, "android:authorities") else null,
                        intentFilters = extractFiltersFromBody(body)
                    )
                )
            }
            return out
        }

        val activities = extractComponents("activity") + extractComponents("activity-alias")
        val services = extractComponents("service")
        val receivers = extractComponents("receiver")
        val providers = extractComponents("provider")

        val metaList = mutableListOf<ApkMetaDataEntry>()
        Regex("""<meta-data\b([^>]*)/?>""").findAll(text).forEach { m ->
            val attrsStr = m.groupValues[1]
            val n = attrValue(attrsStr, "android:name") ?: return@forEach
            val v = attrValue(attrsStr, "android:value") ?: attrValue(attrsStr, "android:resource") ?: ""
            metaList.add(ApkMetaDataEntry(n, v))
        }

        val actions = LinkedHashSet<String>()
        Regex("""<action\b([^>]*)/?>""").findAll(text).forEach { m ->
            attrValue(m.groupValues[1], "android:name")?.let { actions.add(it) }
        }

        return ApkDeepManifestInfo(
            packageName = pkg,
            appLabel = appLabel,
            versionName = verName,
            versionCode = verCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            sharedUserId = sharedUid,
            usesPermissions = usesPerms.toList(),
            declaredPermissions = declPerms.toList(),
            usesLibraries = usesLibs,
            activities = activities,
            services = services,
            receivers = receivers,
            providers = providers,
            metaData = metaList,
            intentActions = actions.toList()
        )
    }

    private fun attrValue(attrsText: String, attrName: String): String? {
        val escaped = Regex.escape(attrName)
        return Regex("""\b$escaped\s*=\s*"([^"]*)"""").find(attrsText)?.groupValues?.getOrNull(1)?.trim()
            ?.takeIf { it.isNotEmpty() }
    }

    private fun parseStringPool(
        bytes: ByteArray,
        chunkStart: Int,
        chunkHdrSize: Int,
        chunkSize: Int
    ): List<String> {
        if (chunkStart + 28 > bytes.size || chunkHdrSize < 28) return emptyList()
        val stringCount = readU32LE(bytes, chunkStart + 8)
        val flags = readU32LE(bytes, chunkStart + 16).toInt()
        val stringsStartRel = readU32LE(bytes, chunkStart + 20)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val offsetsBase = chunkStart + chunkHdrSize
        val safeCount = minOf(stringCount, 65536L).toInt()
        if (offsetsBase + safeCount.toLong() * 4L > chunkStart.toLong() + chunkSize.toLong()) {
            return emptyList()
        }

        val poolDataStart = chunkStart.toLong() + stringsStartRel
        val chunkEnd = chunkStart + chunkSize
        if (poolDataStart < chunkStart.toLong() || poolDataStart >= chunkEnd.toLong()) {
            return emptyList()
        }

        val result = ArrayList<String>(safeCount)
        for (i in 0 until safeCount) {
            val strRelOffset = readU32LE(bytes, offsetsBase + i * 4)
            val strPosLong = poolDataStart + strRelOffset
            if (strPosLong < poolDataStart || strPosLong >= chunkEnd.toLong()) {
                result.add("")
                continue
            }
            var p = strPosLong.toInt()
            if (isUtf8) {
                if (p >= chunkEnd) {
                    result.add("")
                    continue
                }
                val u16First = bytes[p++].toInt() and 0xFF
                if ((u16First and 0x80) != 0 && p < chunkEnd) p++
                if (p >= chunkEnd) {
                    result.add("")
                    continue
                }
                var u8Len = bytes[p++].toInt() and 0xFF
                if ((u8Len and 0x80) != 0 && p < chunkEnd) {
                    val low = bytes[p++].toInt() and 0xFF
                    u8Len = ((u8Len and 0x7F) shl 8) or low
                }
                val safeLen = u8Len.coerceIn(0, chunkEnd - p)
                result.add(String(bytes, p, safeLen, StandardCharsets.UTF_8))
            } else {
                if (p + 2 > chunkEnd) {
                    result.add("")
                    continue
                }
                var charLen = readU16LE(bytes, p)
                p += 2
                if ((charLen and 0x8000) != 0 && p + 2 <= chunkEnd) {
                    val low = readU16LE(bytes, p)
                    p += 2
                    charLen = ((charLen and 0x7FFF) shl 16) or low
                }
                val byteLen = (charLen * 2).coerceIn(0, chunkEnd - p)
                result.add(String(bytes, p, byteLen, StandardCharsets.UTF_16LE))
            }
        }
        return result
    }

    // ==================== 2. APK Signing Certificates (v1 + v2 + v3) ====================

    fun extractCertificates(apkFile: File): List<ApkCertificateInfo> {
        if (!apkFile.exists() || !apkFile.isFile || apkFile.length() < 22L) return emptyList()
        val bySha256 = LinkedHashMap<String, ApkCertificateInfo>()

        fun addCert(cert: X509Certificate, schemeTag: String) {
            val encoded = runCatching { cert.encoded }.getOrNull() ?: return
            val sha256 = digestHex(encoded, "SHA-256")
            val sha1 = digestHex(encoded, "SHA-1")
            val existing = bySha256[sha256]
            if (existing != null) {
                val mergedSchemes = (existing.scheme.split("+") + schemeTag).distinct().joinToString("+")
                bySha256[sha256] = existing.copy(scheme = mergedSchemes)
                return
            }
            bySha256[sha256] = ApkCertificateInfo(
                sha256 = sha256,
                sha1 = sha1,
                subject = cert.subjectX500Principal?.name ?: "",
                issuer = cert.issuerX500Principal?.name ?: "",
                serialNumberHex = cert.serialNumber?.toString(16)?.uppercase(Locale.US) ?: "",
                notBeforeIso = formatCertDate(cert.notBefore),
                notAfterIso = formatCertDate(cert.notAfter),
                scheme = schemeTag
            )
        }

        // v1: META-INF/*.RSA / *.DSA / *.EC
        runCatching {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val ze = entries.nextElement()
                    if (ze.isDirectory) continue
                    val up = ze.name.uppercase(Locale.US)
                    if (up.startsWith("META-INF/") &&
                        (up.endsWith(".RSA") || up.endsWith(".DSA") || up.endsWith(".EC")) &&
                        ze.size in 16L..(2L * 1024L * 1024L)
                    ) {
                        val bytes = zip.getInputStream(ze).use { it.readBytes() }
                        val parsed = parsePkcs7OrDerCertificates(bytes)
                        for (c in parsed) addCert(c, "v1")
                    }
                }
            }
        }

        // v2 / v3: APK Signing Block right before Central Directory
        runCatching {
            extractV2V3CertificatesFromApk(apkFile).forEach { (schemeTag, cert) ->
                addCert(cert, schemeTag)
            }
        }

        return bySha256.values.toList()
    }

    private fun parsePkcs7OrDerCertificates(bytes: ByteArray): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        val direct = runCatching {
            cf.generateCertificates(ByteArrayInputStream(bytes))
                .mapNotNull { it as? X509Certificate }
        }.getOrDefault(emptyList())
        if (direct.isNotEmpty()) return direct

        // Fallback: поиск вложенных X.509 DER SEQUENCE внутри PKCS#7 вручную
        val out = mutableListOf<X509Certificate>()
        var i = 0
        while (i + 12 < bytes.size) {
            if (bytes[i] == 0x30.toByte() && (bytes[i + 1].toInt() and 0xFF) == 0x82) {
                val len = ((bytes[i + 2].toInt() and 0xFF) shl 8) or (bytes[i + 3].toInt() and 0xFF)
                val total = 4 + len
                if (len in 128..16384 && i + total <= bytes.size &&
                    bytes[i + 4] == 0x30.toByte()
                ) {
                    val cert = runCatching {
                        cf.generateCertificate(ByteArrayInputStream(bytes, i, total)) as? X509Certificate
                    }.getOrNull()
                    if (cert != null) {
                        out.add(cert)
                        i += total
                        continue
                    }
                }
            }
            i++
        }
        return out
    }

    private fun extractV2V3CertificatesFromApk(apkFile: File): List<Pair<String, X509Certificate>> {
        val result = mutableListOf<Pair<String, X509Certificate>>()
        val fileLen = apkFile.length()
        if (fileLen < 64L) return result

        RandomAccessFile(apkFile, "r").use { raf ->
            val tailLen = minOf(fileLen, 65536L + 22L).toInt()
            val tailStart = fileLen - tailLen
            val tail = ByteArray(tailLen)
            raf.seek(tailStart)
            raf.readFully(tail)

            var eocdIdx = -1
            for (i in tail.size - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                    tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                ) {
                    val commentLen = readU16LE(tail, i + 20)
                    if (i + 22 + commentLen == tail.size) {
                        eocdIdx = i
                        break
                    }
                }
            }
            if (eocdIdx < 0) return result

            val cdOffset = readU32LE(tail, eocdIdx + 16)
            if (cdOffset < 32L || cdOffset >= fileLen) return result

            val footer = ByteArray(24)
            raf.seek(cdOffset - 24L)
            raf.readFully(footer)
            if (String(footer, 8, 16, StandardCharsets.US_ASCII) != APK_SIG_BLOCK_MAGIC) {
                return result
            }
            val blockSizeFooter = readU64LE(footer, 0)
            if (blockSizeFooter < 32L || blockSizeFooter > 16L * 1024L * 1024L || blockSizeFooter + 8L > cdOffset) {
                return result
            }
            val blockStart = cdOffset - blockSizeFooter - 8L
            val blockBytes = ByteArray((cdOffset - blockStart).toInt())
            raf.seek(blockStart)
            raf.readFully(blockBytes)

            val blockSizeHeader = readU64LE(blockBytes, 0)
            if (blockSizeHeader != blockSizeFooter) return result

            val pairsEnd = blockBytes.size - 24
            var pos = 8
            val cf = CertificateFactory.getInstance("X.509")
            while (pos + 12 <= pairsEnd) {
                val pairLen = readU64LE(blockBytes, pos)
                pos += 8
                if (pairLen < 4L || pos + pairLen > pairsEnd.toLong()) break
                val id = readU32LE(blockBytes, pos)
                val valOff = pos + 4
                val valLen = (pairLen - 4L).toInt()
                val schemeLabel = when (id) {
                    APK_SIGNATURE_SCHEME_V2_ID -> "v2"
                    APK_SIGNATURE_SCHEME_V3_ID -> "v3"
                    APK_SIGNATURE_SCHEME_V31_ID -> "v3.1"
                    else -> null
                }
                if (schemeLabel != null && valLen >= 4) {
                    val certs = parseV2V3SignerBlock(blockBytes, valOff, valOff + valLen, cf)
                    certs.forEach { c -> result.add(schemeLabel to c) }
                }
                pos += pairLen.toInt()
            }
        }
        return result
    }

    private fun parseV2V3SignerBlock(
        buf: ByteArray,
        start: Int,
        end: Int,
        cf: CertificateFactory
    ): List<X509Certificate> {
        if (start + 4 > end) return emptyList()
        val out = mutableListOf<X509Certificate>()
        val signersLen = readU32LE(buf, start).toInt()
        var p = start + 4
        val signersEnd = minOf(end, p + signersLen)
        while (p + 4 <= signersEnd) {
            val signerLen = readU32LE(buf, p).toInt()
            p += 4
            if (signerLen <= 0 || p + signerLen > signersEnd) break
            val signerEnd = p + signerLen

            if (p + 4 <= signerEnd) {
                val signedDataLen = readU32LE(buf, p).toInt()
                val sdStart = p + 4
                val sdEnd = minOf(signerEnd, sdStart + signedDataLen)
                if (sdStart + 4 <= sdEnd) {
                    val digestsLen = readU32LE(buf, sdStart).toInt()
                    val certsLenOff = sdStart + 4 + digestsLen
                    if (digestsLen >= 0 && certsLenOff + 4 <= sdEnd) {
                        val certsLen = readU32LE(buf, certsLenOff).toInt()
                        var cp = certsLenOff + 4
                        val certsEnd = minOf(sdEnd, cp + certsLen)
                        while (cp + 4 <= certsEnd) {
                            val certLen = readU32LE(buf, cp).toInt()
                            cp += 4
                            if (certLen <= 0 || cp + certLen > certsEnd) break
                            val cert = runCatching {
                                cf.generateCertificate(ByteArrayInputStream(buf, cp, certLen)) as? X509Certificate
                            }.getOrNull()
                            if (cert != null) out.add(cert)
                            cp += certLen
                        }
                    }
                }
            }
            p = signerEnd
        }
        return out
    }

    // ==================== 3. Deep DEX Analyzer (JNI / loadLibrary / AIDL / VHAL / Sockets / Intents) ====================

    fun analyzeDexArchive(
        archiveFile: File,
        scratchDir: File,
        targetPkgKeywords: List<String> = emptyList()
    ): DexDeepSignals {
        if (!archiveFile.exists() || !archiveFile.isFile || archiveFile.length() < 22L) {
            return DexDeepSignals()
        }
        scratchDir.mkdirs()

        var dexFilesCount = 0
        val loadedLibs = LinkedHashSet<String>()
        val jniMethods = LinkedHashSet<String>()
        val aidlIfaces = LinkedHashSet<String>()
        val vhalRefs = LinkedHashSet<String>()
        val socketsAndSerial = LinkedHashSet<String>()
        val devRefs = LinkedHashSet<String>()
        val contentUris = LinkedHashSet<String>()
        val intentActions = LinkedHashSet<String>()
        val cameraMcu = LinkedHashSet<String>()
        val pkgDescriptors = LinkedHashSet<String>()
        val carSettingCan = LinkedHashSet<String>()
        val dexWriteOps = LinkedHashSet<String>()
        val dexReadOps = LinkedHashSet<String>()

        runCatching {
            ZipFile(archiveFile).use { zip ->
                val entries = zip.entries()
                var dexIdx = 0
                while (entries.hasMoreElements()) {
                    val ze = entries.nextElement()
                    if (ze.isDirectory) continue
                    val low = ze.name.lowercase(Locale.US)
                    if (!low.startsWith("classes") || !low.endsWith(".dex")) continue
                    if (ze.size <= 0x70L || ze.size > MAX_DEX_BYTES) continue

                    val tempDex = File(scratchDir, "max_dex_${dexIdx++}_${System.nanoTime()}.dex")
                    try {
                        zip.getInputStream(ze).use { inp ->
                            tempDex.outputStream().use { out ->
                                val buf = ByteArray(64 * 1024)
                                var total = 0L
                                while (true) {
                                    val r = inp.read(buf)
                                    if (r <= 0) break
                                    total += r
                                    if (total > MAX_DEX_BYTES) break
                                    out.write(buf, 0, r)
                                }
                            }
                        }
                        if (tempDex.length() >= 0x70L && tempDex.length() <= MAX_DEX_BYTES) {
                            dexFilesCount++
                            scanSingleDexFile(
                                dexFile = tempDex,
                                targetPkgKeywords = targetPkgKeywords,
                                loadedLibs = loadedLibs,
                                jniMethods = jniMethods,
                                aidlIfaces = aidlIfaces,
                                vhalRefs = vhalRefs,
                                socketsAndSerial = socketsAndSerial,
                                devRefs = devRefs,
                                contentUris = contentUris,
                                intentActions = intentActions,
                                cameraMcu = cameraMcu,
                                pkgDescriptors = pkgDescriptors,
                                carSettingCan = carSettingCan,
                                dexWriteOps = dexWriteOps,
                                dexReadOps = dexReadOps
                            )
                        }
                    } finally {
                        if (tempDex.exists()) runCatching { tempDex.delete() }
                    }
                }
            }
        }

        return DexDeepSignals(
            dexFilesCount = dexFilesCount,
            loadedNativeLibs = loadedLibs.take(MAX_COLLECT_PER_CATEGORY),
            jniNativeMethods = jniMethods.take(MAX_COLLECT_PER_CATEGORY),
            aidlInterfaces = aidlIfaces.take(MAX_COLLECT_PER_CATEGORY),
            vhalReferences = vhalRefs.take(MAX_COLLECT_PER_CATEGORY),
            socketsAndSerial = socketsAndSerial.take(MAX_COLLECT_PER_CATEGORY),
            deviceNodeRefs = devRefs.take(MAX_COLLECT_PER_CATEGORY),
            contentUris = contentUris.take(MAX_COLLECT_PER_CATEGORY),
            intentActions = intentActions.take(MAX_COLLECT_PER_CATEGORY),
            cameraAndMcuSignals = cameraMcu.take(MAX_COLLECT_PER_CATEGORY),
            matchedPackageDescriptors = pkgDescriptors.take(32),
            carSettingAndCanSignals = carSettingCan.take(MAX_COLLECT_PER_CATEGORY),
            dexWriteOps = dexWriteOps.take(32),
            dexReadOps = dexReadOps.take(32)
        )
    }

    private fun scanSingleDexFile(
        dexFile: File,
        targetPkgKeywords: List<String>,
        loadedLibs: MutableSet<String>,
        jniMethods: MutableSet<String>,
        aidlIfaces: MutableSet<String>,
        vhalRefs: MutableSet<String>,
        socketsAndSerial: MutableSet<String>,
        devRefs: MutableSet<String>,
        contentUris: MutableSet<String>,
        intentActions: MutableSet<String>,
        cameraMcu: MutableSet<String>,
        pkgDescriptors: MutableSet<String>,
        carSettingCan: MutableSet<String>,
        dexWriteOps: MutableSet<String>,
        dexReadOps: MutableSet<String>
    ) {
        val fileLen = dexFile.length()
        if (fileLen < 0x70L) return

        RandomAccessFile(dexFile, "r").use { raf ->
            val hdr = ByteArray(0x70)
            raf.seek(0L)
            raf.readFully(hdr)
            if (hdr[0] != 'd'.code.toByte() ||
                hdr[1] != 'e'.code.toByte() ||
                hdr[2] != 'x'.code.toByte() ||
                hdr[3] != '\n'.code.toByte() ||
                hdr[7] != 0.toByte()
            ) {
                return
            }

            val stringIdsSize = readU32LE(hdr, 0x38).toInt().coerceIn(0, 260_000)
            val stringIdsOff = readU32LE(hdr, 0x3C)
            val typeIdsSize = readU32LE(hdr, 0x40).toInt().coerceIn(0, 120_000)
            val typeIdsOff = readU32LE(hdr, 0x44)
            val methodIdsSize = readU32LE(hdr, 0x58).toInt().coerceIn(0, 160_000)
            val methodIdsOff = readU32LE(hdr, 0x5C)
            val classDefsSize = readU32LE(hdr, 0x60).toInt().coerceIn(0, 65_536)
            val classDefsOff = readU32LE(hdr, 0x64)

            if (stringIdsSize <= 0 || stringIdsOff < 0x70L || stringIdsOff + stringIdsSize * 4L > fileLen) {
                return
            }

            // 1. Загружаем таблицу string_ids для быстрого разрешения дескрипторов и bytecode const-string
            val strings = ArrayList<String>(stringIdsSize)
            val paged = DexPagedRafReader(raf, fileLen)
            val idChunk = ByteArray(4096 * 4)
            val strBuf = ByteArray(MAX_DEX_STRING_BYTES)

            var sIdx = 0
            while (sIdx < stringIdsSize) {
                val batch = minOf(4096, stringIdsSize - sIdx)
                raf.seek(stringIdsOff + sIdx * 4L)
                raf.readFully(idChunk, 0, batch * 4)
                for (i in 0 until batch) {
                    val dataOff = readU32LE(idChunk, i * 4)
                    val s = readDexStringAt(paged, fileLen, dataOff, strBuf)
                    strings.add(s)
                    if (s.length >= 3) {
                        classifyDexString(
                            s = s,
                            targetPkgKeywords = targetPkgKeywords,
                            loadedLibs = loadedLibs,
                            aidlIfaces = aidlIfaces,
                            vhalRefs = vhalRefs,
                            socketsAndSerial = socketsAndSerial,
                            devRefs = devRefs,
                            contentUris = contentUris,
                            intentActions = intentActions,
                            cameraMcu = cameraMcu,
                            pkgDescriptors = pkgDescriptors,
                            carSettingCan = carSettingCan
                        )
                    }
                }
                sIdx += batch
            }

            // 2. Читаем type_ids (4 байта/элемент -> string_idx)
            val typeNames = ArrayList<String>(typeIdsSize)
            if (typeIdsSize > 0 && typeIdsOff >= 0x70L && typeIdsOff + typeIdsSize * 4L <= fileLen) {
                var tIdx = 0
                while (tIdx < typeIdsSize) {
                    val batch = minOf(4096, typeIdsSize - tIdx)
                    raf.seek(typeIdsOff + tIdx * 4L)
                    raf.readFully(idChunk, 0, batch * 4)
                    for (i in 0 until batch) {
                        val strIdx = readI32LE(idChunk, i * 4)
                        val tStr = if (strIdx in strings.indices) strings[strIdx] else ""
                        typeNames.add(tStr)
                    }
                    tIdx += batch
                }
            }

            // 3. Читаем method_ids (8 байт: u16 class_idx, u16 proto_idx, u32 name_idx)
            val loadLibMethodIndices = HashSet<Int>()
            val loadMethodIndices = HashSet<Int>()
            val serialOrIoctlMethodIndices = HashSet<Int>()
            if (methodIdsSize > 0 && methodIdsOff >= 0x70L && methodIdsOff + methodIdsSize * 8L <= fileLen) {
                val methChunk = ByteArray(2048 * 8)
                var mIdx = 0
                while (mIdx < methodIdsSize) {
                    val batch = minOf(2048, methodIdsSize - mIdx)
                    raf.seek(methodIdsOff + mIdx * 8L)
                    raf.readFully(methChunk, 0, batch * 8)
                    for (i in 0 until batch) {
                        val off = i * 8
                        val classIdx = readU16LE(methChunk, off)
                        val nameIdx = readI32LE(methChunk, off + 4)
                        val cName = typeNames.getOrNull(classIdx).orEmpty()
                        val mName = if (nameIdx in strings.indices) strings[nameIdx] else ""
                        val absMethodIdx = mIdx + i
                        if ((cName == "Ljava/lang/System;" || cName == "Ljava/lang/Runtime;") &&
                            mName == "loadLibrary"
                        ) {
                            loadLibMethodIndices.add(absMethodIdx)
                        } else if ((cName == "Ljava/lang/System;" || cName == "Ljava/lang/Runtime;") &&
                            mName == "load"
                        ) {
                            loadMethodIndices.add(absMethodIdx)
                        } else if (mName.contains("ioctl", ignoreCase = true) ||
                            cName.contains("SerialPort", ignoreCase = true)
                        ) {
                            serialOrIoctlMethodIndices.add(absMethodIdx)
                        }
                        val cLow = cName.lowercase(Locale.US)
                        if (cLow.contains("car") || cLow.contains("hvac") || cLow.contains("vehicle") ||
                            cLow.contains("can") || cLow.contains("mcu") || cLow.contains("desay") ||
                            cLow.contains("ebo") || cLow.contains("adas") || cLow.contains("rvc")
                        ) {
                            val mLow = mName.lowercase(Locale.US)
                            val shortClass = descriptorToJavaName(cName).substringAfterLast('.')
                            when {
                                mLow.startsWith("set") || mLow.startsWith("send") || mLow.startsWith("write") ||
                                    mLow.startsWith("request") || mLow.startsWith("control") || mLow.startsWith("enable") -> {
                                    if (dexWriteOps.size < 32 && !shortClass.startsWith("R\$")) {
                                        dexWriteOps.add("$shortClass.$mName()")
                                    }
                                }
                                mLow.startsWith("get") || mLow.startsWith("is") || mLow.startsWith("register") ||
                                    mLow.startsWith("query") || mLow.startsWith("read") -> {
                                    if (dexReadOps.size < 32 && !shortClass.startsWith("R\$")) {
                                        dexReadOps.add("$shortClass.$mName()")
                                    }
                                }
                            }
                        }
                    }
                    mIdx += batch
                }
            }

            // 4. Читаем class_defs (32 байта каждый) -> ACC_NATIVE методы + System.loadLibrary("<lib>") из bytecode
            if (classDefsSize > 0 && classDefsOff >= 0x70L && classDefsOff + classDefsSize * 32L <= fileLen) {
                val cdChunk = ByteArray(512 * 32)
                var cIdx = 0
                while (cIdx < classDefsSize) {
                    val batch = minOf(512, classDefsSize - cIdx)
                    raf.seek(classDefsOff + cIdx * 32L)
                    raf.readFully(cdChunk, 0, batch * 32)
                    for (i in 0 until batch) {
                        val off = i * 32
                        val classTypeIdx = readI32LE(cdChunk, off)
                        val classDataOff = readU32LE(cdChunk, off + 24)
                        if (classDataOff < 0x70L || classDataOff >= fileLen) continue
                        val rawClassDesc = typeNames.getOrNull(classTypeIdx).orEmpty()
                        val cleanClassName = descriptorToJavaName(rawClassDesc)

                        inspectClassDataForJniAndLoadLib(
                            paged = paged,
                            raf = raf,
                            fileLen = fileLen,
                            classDataOff = classDataOff,
                            cleanClassName = cleanClassName,
                            strings = strings,
                            loadLibMethodIndices = loadLibMethodIndices,
                            loadMethodIndices = loadMethodIndices,
                            jniMethods = jniMethods,
                            loadedLibs = loadedLibs
                        )
                    }
                    cIdx += batch
                }
            }
        }
    }

    private fun inspectClassDataForJniAndLoadLib(
        paged: DexPagedRafReader,
        raf: RandomAccessFile,
        fileLen: Long,
        classDataOff: Long,
        cleanClassName: String,
        strings: List<String>,
        loadLibMethodIndices: Set<Int>,
        loadMethodIndices: Set<Int>,
        jniMethods: MutableSet<String>,
        loadedLibs: MutableSet<String>
    ) {
        val cursor = longArrayOf(classDataOff)
        val staticFieldsSize = readUleb128(paged, fileLen, cursor).coerceIn(0, 10000)
        val instanceFieldsSize = readUleb128(paged, fileLen, cursor).coerceIn(0, 10000)
        val directMethodsSize = readUleb128(paged, fileLen, cursor).coerceIn(0, 10000)
        val virtualMethodsSize = readUleb128(paged, fileLen, cursor).coerceIn(0, 10000)

        // Пропускаем поля (field_idx_diff, access_flags)
        repeat(staticFieldsSize + instanceFieldsSize) {
            readUleb128(paged, fileLen, cursor)
            readUleb128(paged, fileLen, cursor)
        }

        val methodCodeOffsets = ArrayList<Long>()
        fun readEncodedMethods(count: Int) {
            var methodIdx = 0
            for (m in 0 until count) {
                if (cursor[0] >= fileLen) break
                val diff = readUleb128(paged, fileLen, cursor)
                methodIdx += diff
                val accessFlags = readUleb128(paged, fileLen, cursor)
                val codeOff = readUleb128(paged, fileLen, cursor).toLong()
                if ((accessFlags and 0x0100) != 0) { // ACC_NATIVE
                    if (jniMethods.size < MAX_COLLECT_PER_CATEGORY) {
                        jniMethods.add(cleanClassName)
                    }
                }
                if (codeOff >= 0x70L && codeOff + 16L < fileLen &&
                    (loadLibMethodIndices.isNotEmpty() || loadMethodIndices.isNotEmpty())
                ) {
                    methodCodeOffsets.add(codeOff)
                }
            }
        }

        readEncodedMethods(directMethodsSize)
        readEncodedMethods(virtualMethodsSize)

        if (methodCodeOffsets.isEmpty()) return

        for (codeOff in methodCodeOffsets) {
            if (loadedLibs.size >= MAX_COLLECT_PER_CATEGORY) break
            scanCodeItemForLoadLibrary(
                raf = raf,
                fileLen = fileLen,
                codeOff = codeOff,
                strings = strings,
                loadLibMethodIndices = loadLibMethodIndices,
                loadMethodIndices = loadMethodIndices,
                loadedLibs = loadedLibs
            )
        }
    }

    private fun scanCodeItemForLoadLibrary(
        raf: RandomAccessFile,
        fileLen: Long,
        codeOff: Long,
        strings: List<String>,
        loadLibMethodIndices: Set<Int>,
        loadMethodIndices: Set<Int>,
        loadedLibs: MutableSet<String>
    ) {
        if (codeOff + 16L > fileLen) return
        val hdr = ByteArray(16)
        raf.seek(codeOff)
        raf.readFully(hdr)
        val insnsSize = readU32LE(hdr, 12).toInt() // 16-bit code units
        if (insnsSize <= 0 || insnsSize > 16384 || codeOff + 16L + insnsSize * 2L > fileLen) return

        val insnBytes = ByteArray(insnsSize * 2)
        raf.readFully(insnBytes)

        val regStrings = HashMap<Int, String>(8)
        var pc = 0
        while (pc < insnsSize) {
            val word = readU16LE(insnBytes, pc * 2)
            val op = word and 0xFF
            when (op) {
                0x1A -> { // const-string vAA, string@BBBB (format 21c, len 2)
                    if (pc + 1 < insnsSize) {
                        val reg = (word ushr 8) and 0xFF
                        val strIdx = readU16LE(insnBytes, (pc + 1) * 2)
                        if (strIdx in strings.indices) {
                            regStrings[reg] = strings[strIdx]
                        }
                    }
                    pc += 2
                }
                0x1B -> { // const-string/jumbo vAA, string@BBBBBBBB (format 31c, len 3)
                    if (pc + 2 < insnsSize) {
                        val reg = (word ushr 8) and 0xFF
                        val lo = readU16LE(insnBytes, (pc + 1) * 2)
                        val hi = readU16LE(insnBytes, (pc + 2) * 2)
                        val strIdx = lo or (hi shl 16)
                        if (strIdx in strings.indices) {
                            regStrings[reg] = strings[strIdx]
                        }
                    }
                    pc += 3
                }
                0x6E, 0x6F, 0x70, 0x71, 0x72 -> { // invoke-*/35c (len 3)
                    if (pc + 2 < insnsSize) {
                        val methIdx = readU16LE(insnBytes, (pc + 1) * 2)
                        val argRegsWord = readU16LE(insnBytes, (pc + 2) * 2)
                        val isLoadLib = methIdx in loadLibMethodIndices
                        val isLoadPath = methIdx in loadMethodIndices
                        if (isLoadLib || isLoadPath) {
                            val argCount = (word ushr 12) and 0x0F
                            val regC = argRegsWord and 0x0F
                            val regD = (argRegsWord ushr 4) and 0x0F
                            val targetReg = if (op == 0x71 && argCount >= 1) regC else regD
                            regStrings[targetReg]?.let { rawName ->
                                val normalized = normalizeLoadedLibName(rawName, isLoadLib)
                                if (normalized != null) loadedLibs.add(normalized)
                            }
                        }
                    }
                    pc += 3
                }
                0x74, 0x75, 0x76, 0x77, 0x78 -> { // invoke-*/range (len 3)
                    if (pc + 2 < insnsSize) {
                        val methIdx = readU16LE(insnBytes, (pc + 1) * 2)
                        val firstReg = readU16LE(insnBytes, (pc + 2) * 2)
                        val isLoadLib = methIdx in loadLibMethodIndices
                        val isLoadPath = methIdx in loadMethodIndices
                        if (isLoadLib || isLoadPath) {
                            val targetReg = if (op == 0x77) firstReg else firstReg + 1
                            regStrings[targetReg]?.let { rawName ->
                                val normalized = normalizeLoadedLibName(rawName, isLoadLib)
                                if (normalized != null) loadedLibs.add(normalized)
                            }
                        }
                    }
                    pc += 3
                }
                else -> pc += dalvikInsnLength(op, word)
            }
        }
    }

    private fun normalizeLoadedLibName(raw: String, isShortLibName: Boolean): String? {
        val t = raw.trim()
        if (t.isEmpty() || t.length > 160 || t.contains('\n')) return null
        return if (isShortLibName) {
            if (t.endsWith(".so")) t else "lib$t.so"
        } else {
            t
        }
    }

    private fun dalvikInsnLength(op: Int, firstWord: Int): Int {
        // Длина в 16-битных словах для корректного сканирования по инструкциям метода
        if (op == 0x00) {
            return when (firstWord) {
                0x0100, 0x0200, 0x0300 -> 1 // payload tables won't align linearly, bail safely by +1
                else -> 1
            }
        }
        return when (op) {
            in 0x01..0x01 -> 1
            0x02 -> 2
            0x03 -> 3
            0x04 -> 1
            0x05 -> 2
            0x06 -> 3
            0x07 -> 1
            0x08 -> 2
            0x09 -> 3
            in 0x0A..0x12 -> 1
            0x13 -> 2
            0x14 -> 3
            0x15 -> 2
            0x16 -> 2
            0x17 -> 3
            0x18 -> 5
            0x19 -> 2
            0x1A -> 2
            0x1B -> 3
            0x1C -> 2
            in 0x1D..0x1E -> 1
            in 0x1F..0x20 -> 2
            0x21 -> 1
            in 0x22..0x23 -> 2
            in 0x24..0x26 -> 3
            0x27 -> 1
            0x28 -> 1
            0x29 -> 2
            0x2A -> 3
            in 0x2B..0x2C -> 3
            in 0x2D..0x31 -> 2
            in 0x32..0x3D -> 2
            in 0x44..0x51 -> 2
            in 0x52..0x6D -> 2
            in 0x6E..0x78 -> 3
            in 0x7B..0x8F -> 1
            in 0x90..0xAF -> 2
            in 0xB0..0xCF -> 1
            in 0xD0..0xD7 -> 2
            in 0xD8..0xE2 -> 2
            else -> 1
        }
    }

    private fun classifyDexString(
        s: String,
        targetPkgKeywords: List<String>,
        loadedLibs: MutableSet<String>,
        aidlIfaces: MutableSet<String>,
        vhalRefs: MutableSet<String>,
        socketsAndSerial: MutableSet<String>,
        devRefs: MutableSet<String>,
        contentUris: MutableSet<String>,
        intentActions: MutableSet<String>,
        cameraMcu: MutableSet<String>,
        pkgDescriptors: MutableSet<String>,
        carSettingCan: MutableSet<String>
    ) {
        val trimmed = s.trim()
        if (trimmed.length < 3) return
        val low = trimmed.lowercase(Locale.US)

        // Совпадения по пакетным дескрипторам (для JAR / DEX-индекса)
        if (targetPkgKeywords.isNotEmpty() && trimmed.startsWith("L") && trimmed.endsWith(";")) {
            val clean = descriptorToJavaName(trimmed)
            val cleanLow = clean.lowercase(Locale.US)
            if (targetPkgKeywords.any { kw -> cleanLow.contains(kw) }) {
                if (pkgDescriptors.size < 32) {
                    pkgDescriptors.add(clean.substringBeforeLast('.'))
                }
            }
        }

        // 1. .so упоминания (запасной эвристический путь к bytecode System.loadLibrary)
        if (low.startsWith("lib") && low.endsWith(".so") && !low.contains(' ')) {
            if (loadedLibs.size < MAX_COLLECT_PER_CATEGORY) loadedLibs.add(trimmed)
        }

        // 2. AIDL интерфейсы ($Stub / $Stub$Proxy / IVehicle / ICar...)
        if ((trimmed.contains("\$Stub") || trimmed.endsWith(".aidl")) &&
            (trimmed.startsWith("L") || trimmed.contains('.'))
        ) {
            val normalized = descriptorToJavaName(trimmed)
                .removeSuffix("\$Stub\$Proxy")
                .removeSuffix("\$Stub")
            if (!normalized.startsWith("android.os.") &&
                !normalized.startsWith("android.app.") &&
                !normalized.startsWith("android.content.") &&
                !normalized.startsWith("android.view.") &&
                aidlIfaces.size < MAX_COLLECT_PER_CATEGORY
            ) {
                aidlIfaces.add(normalized)
            }
        }

        // 3. VHAL
        if (low.contains("automotive.vehicle") || low.contains("carproperty") || low.contains("ivehicle") ||
            low.contains("carhvacmanager") || low.contains("carinfomanager") || low.contains("carsensormanager")
        ) {
            val clean = descriptorToJavaName(trimmed)
            if (vhalRefs.size < MAX_COLLECT_PER_CATEGORY) vhalRefs.add(clean)
        }

        // 4. Сокеты / SerialPort / ioctl
        if (low.contains("localsocket") ||
            low.contains("serialport") ||
            low.contains("android_serialport") ||
            low.contains("cansocket") ||
            low.contains("socketcan") ||
            low == "ioctl" ||
            low.contains("javasocket") ||
            (low.contains("socket") && (low.contains("mcu") || low.contains("can") || low.contains("desay") || low.contains("ebo") || low.contains("vw") || low.contains("car")))
        ) {
            val clean = descriptorToJavaName(trimmed)
            if (socketsAndSerial.size < MAX_COLLECT_PER_CATEGORY) socketsAndSerial.add(clean)
        }

        // 5. Прямые пути к /dev/*
        if (low.startsWith("/dev/") && !low.contains(' ')) {
            if (devRefs.size < MAX_COLLECT_PER_CATEGORY) devRefs.add(trimmed)
        }

        // 6. ContentProvider URI
        if (low.startsWith("content://") && trimmed.length > 10) {
            if (contentUris.size < MAX_COLLECT_PER_CATEGORY) contentUris.add(trimmed)
        }

        // 7. Системные/OEM Intent actions
        if (!trimmed.contains(' ') && !trimmed.startsWith("L") &&
            (low.contains(".intent.action.") ||
                low.startsWith("android.car.intent.") ||
                ((low.startsWith("com.desaysv.") || low.startsWith("com.desay_svautomotive.") ||
                    low.startsWith("com.ebo.") || low.startsWith("com.vw.") || low.startsWith("com.vag.")) &&
                    (low.contains(".action.") || low.endsWith("action") || low.contains("broadcast"))))
        ) {
            if (intentActions.size < MAX_COLLECT_PER_CATEGORY) intentActions.add(trimmed)
        }

        // 8. Камеры A5 / RVC / 360 / CAN / MCU протокольные маркеры
        if (!trimmed.startsWith("androidx.") && !trimmed.startsWith("kotlin") &&
            (low.contains("rvc") || low.contains("avm") || low.contains("360") ||
                low.contains("a5_cam") || low.contains("camera_a5") || low.contains("a5camera") ||
                low.contains("canbus") || low.contains("mcu_") || low.contains("_mcu") ||
                low.contains("cluster") || low.contains("tpms") || low.contains("2q0980653"))
        ) {
            val clean = descriptorToJavaName(trimmed)
            if (clean.length in 4..100 && cameraMcu.size < MAX_COLLECT_PER_CATEGORY) {
                cameraMcu.add(clean)
            }
        }

        // 9. Настройки авто и константы CAN/HVAC/ADAS
        if (!trimmed.startsWith("androidx.") && !trimmed.startsWith("kotlin") &&
            (low.contains("carsetting") || low.contains("car_setting") || low.contains("vehiclesetting") ||
                low.contains("carcontrol") || low.contains("drivemode") || low.contains("ambient") ||
                low.contains("mirror") || low.contains("wiper") || low.contains("central_lock") ||
                low.contains("door_lock") || low.contains("hvac_") || low.contains("clima") ||
                low.contains("seat_heat") || low.contains("defrost") || low.contains("adas") ||
                low.contains("caninfoservice") || low.contains("generalcarservice") ||
                low.contains("mycar") || low.contains("engmode") || low.contains("svadapter") ||
                (trimmed.all { it.isUpperCase() || it.isDigit() || it == '_' } && trimmed.length >= 6 &&
                    (low.startsWith("hvac_") || low.startsWith("car_") || low.startsWith("can_") ||
                        low.startsWith("mcu_") || low.startsWith("vehicle_") || low.startsWith("adas_"))))
        ) {
            val clean = descriptorToJavaName(trimmed)
            if (clean.length in 4..110 && carSettingCan.size < MAX_COLLECT_PER_CATEGORY) {
                carSettingCan.add(clean)
            }
        }
    }

    // ==================== 4. UI Resource & Layout Summary (for Car Settings / Reverse Report) ====================

    fun extractUiResourceSummary(archiveFile: File): ApkUiResourceSummary {
        if (!archiveFile.exists() || !archiveFile.isFile || archiveFile.length() < 22L) {
            return ApkUiResourceSummary()
        }
        val layouts = LinkedHashSet<String>()
        val dialogOverlays = LinkedHashSet<String>()
        val uiStrings = LinkedHashSet<String>()

        runCatching {
            ZipFile(archiveFile).use { zip ->
                val entries = zip.entries()
                var arscEntry: java.util.zip.ZipEntry? = null
                while (entries.hasMoreElements()) {
                    val ze = entries.nextElement()
                    if (ze.isDirectory) continue
                    val name = ze.name
                    val low = name.lowercase(Locale.US)
                    if (low.startsWith("res/layout") && low.endsWith(".xml")) {
                        val fileOnly = name.substringAfterLast('/')
                        if (layouts.size < 48) layouts.add(fileOnly)
                        if (low.contains("dialog") || low.contains("popup") || low.contains("overlay") ||
                            low.contains("float") || low.contains("window") || low.contains("hvac") ||
                            low.contains("setting") || low.contains("car") || low.contains("adas") ||
                            low.contains("rvc") || low.contains("park") || low.contains("clima")
                        ) {
                            if (dialogOverlays.size < 32) dialogOverlays.add(fileOnly)
                        }
                    } else if (low == "resources.arsc" && ze.size in 16L..(8L * 1024L * 1024L)) {
                        arscEntry = ze
                    }
                }
                arscEntry?.let { ae ->
                    val bytes = zip.getInputStream(ae).use { it.readBytes() }
                    val parsed = runCatching { ArscTranslatorEngine.parseResourcesArsc(bytes) }.getOrNull()
                    if (parsed != null) {
                        for (s in parsed.entries) {
                            val str = s.original.trim()
                            if (str.length !in 2..72 || str.startsWith("res/")) continue
                            val low = str.lowercase(Locale.US)
                            val isAutoSettingText =
                                UI_SETTING_TEXT_KEYWORDS.any { low.contains(it) }
                            if (isAutoSettingText) {
                                uiStrings.add(str)
                                if (uiStrings.size >= 40) break
                            }
                        }
                    }
                }
            }
        }

        return ApkUiResourceSummary(
            layoutFiles = layouts.toList(),
            dialogAndOverlayLayouts = dialogOverlays.toList(),
            carSettingsUiStrings = uiStrings.toList()
        )
    }

    private val UI_SETTING_TEXT_KEYWORDS = listOf(
        "hvac", "climate", "clima", "defrost", "seat", "mirror", "wiper", "door", "lock",
        "light", "ambient", "adas", "lane", "park", "rvc", "tpms", "tire", "drive mode",
        "comfort", "cluster", "vehicle", "car setting", "engmode", "canbus",
        "климат", "обогрев", "зеркал", "двер", "свет", "подсвет", "ассист", "шин", "прибор", "авто",
        "空调", "车门", "灯光", "后视镜", "驾驶辅助", "胎压", "座椅", "氛围灯", "雨刮", "设置"
    )

    private fun descriptorToJavaName(desc: String): String {
        return if (desc.startsWith("L") && desc.endsWith(";") && desc.length > 2) {
            desc.substring(1, desc.length - 1).replace('/', '.')
        } else {
            desc
        }
    }

    private fun readDexStringAt(
        paged: DexPagedRafReader,
        fileLen: Long,
        dataOff: Long,
        buf: ByteArray
    ): String {
        if (dataOff < 0x70L || dataOff >= fileLen) return ""
        val cursor = longArrayOf(dataOff)
        readUleb128(paged, fileLen, cursor) // utf16 length
        var pos = cursor[0]
        var len = 0
        while (len < buf.size && pos < fileLen) {
            val b = paged.readUnsignedByte(pos++)
            if (b <= 0) break
            buf[len++] = b.toByte()
        }
        if (len == 0) return ""
        return String(buf, 0, len, StandardCharsets.UTF_8)
    }

    private fun readUleb128(paged: DexPagedRafReader, fileLen: Long, cursor: LongArray): Int {
        var result = 0
        var shift = 0
        var pos = cursor[0]
        while (shift < 35 && pos < fileLen) {
            val b = paged.readUnsignedByte(pos++)
            if (b < 0) break
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
        }
        cursor[0] = pos
        return result
    }

    private class DexPagedRafReader(
        private val raf: RandomAccessFile,
        private val fileLen: Long
    ) {
        private val pageSize = 64 * 1024
        private val page = ByteArray(pageSize)
        private var currentPageStart = -1L
        private var currentPageLen = 0

        fun readUnsignedByte(offset: Long): Int {
            if (offset < 0L || offset >= fileLen) return -1
            val pageStart = (offset / pageSize) * pageSize
            if (pageStart != currentPageStart) {
                raf.seek(pageStart)
                val toRead = minOf(pageSize.toLong(), fileLen - pageStart).toInt()
                var readTotal = 0
                while (readTotal < toRead) {
                    val r = raf.read(page, readTotal, toRead - readTotal)
                    if (r <= 0) break
                    readTotal += r
                }
                currentPageStart = pageStart
                currentPageLen = readTotal
            }
            val inPage = (offset - pageStart).toInt()
            if (inPage < 0 || inPage >= currentPageLen) return -1
            return page[inPage].toInt() and 0xFF
        }
    }

    // ==================== Utilities ====================

    private fun digestHex(data: ByteArray, alg: String): String {
        val digest = MessageDigest.getInstance(alg).digest(data)
        return digest.joinToString(":") { "%02X".format(Locale.US, it.toInt() and 0xFF) }
    }

    private fun formatCertDate(date: Date?): String {
        if (date == null) return ""
        val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(date)
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readI32LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun readU32LE(buf: ByteArray, offset: Int): Long =
        readI32LE(buf, offset).toLong() and 0xFFFFFFFFL

    private fun readU64LE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = v or ((buf[offset + i].toLong() and 0xFFL) shl (i * 8))
        }
        return v
    }
}
