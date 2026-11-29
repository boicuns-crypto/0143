package com.example.fwtool

import java.nio.charset.StandardCharsets

data class ApkManifestInfo(
    val packageName: String? = null,
    val appLabel: String? = null,
    val versionName: String? = null
)

object ApkManifestParser {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val TYPE_STRING = 0x03
    private const val UTF8_FLAG = 0x0100

    fun parse(bytes: ByteArray): ApkManifestInfo? {
        if (bytes.size < 8) return null
        val rootType = readU16LE(bytes, 0)
        if (rootType == RES_XML_TYPE) {
            return parseBinaryAxml(bytes)
        }
        return parseTextXmlFallback(bytes)
    }

    private fun parseBinaryAxml(bytes: ByteArray): ApkManifestInfo? {
        if (bytes.size < 8) return null
        val rootHdrSize = readU16LE(bytes, 2).coerceAtLeast(8)
        var pos = rootHdrSize
        var strings: List<String> = emptyList()
        var packageName: String? = null
        var appLabel: String? = null
        var versionName: String? = null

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
                        val tagName = strings.getOrNull(nameIdx)
                        val attrStart = readU16LE(bytes, pos + 24)
                        val attrSize = readU16LE(bytes, pos + 26).coerceAtLeast(20)
                        val attrCount = readU16LE(bytes, pos + 28)

                        if (tagName == "manifest" || tagName == "application") {
                            for (a in 0 until attrCount) {
                                val attrOff = pos + 16 + attrStart + a * attrSize
                                if (attrOff + 20 > pos + chunkSize) break
                                val attrNameIdx = readI32LE(bytes, attrOff + 4)
                                val rawValIdx = readI32LE(bytes, attrOff + 8)
                                val dataType = bytes[attrOff + 15].toInt() and 0xFF
                                val dataVal = readI32LE(bytes, attrOff + 16)

                                val attrName = strings.getOrNull(attrNameIdx) ?: continue
                                val resolvedStr = when {
                                    dataType == TYPE_STRING -> strings.getOrNull(dataVal)
                                    rawValIdx >= 0 -> strings.getOrNull(rawValIdx)
                                    else -> null
                                }?.trim()?.takeIf { it.isNotEmpty() }

                                when (tagName) {
                                    "manifest" -> {
                                        if (attrName == "package" && packageName == null && resolvedStr != null) {
                                            packageName = resolvedStr
                                        } else if (attrName == "versionName" && versionName == null && resolvedStr != null) {
                                            versionName = resolvedStr
                                        }
                                    }
                                    "application" -> {
                                        if (attrName == "label" && appLabel == null && resolvedStr != null) {
                                            appLabel = resolvedStr
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (packageName != null && appLabel != null) break
            pos += chunkSize
        }

        if (packageName == null && appLabel == null && versionName == null) return null
        return ApkManifestInfo(
            packageName = packageName,
            appLabel = appLabel,
            versionName = versionName
        )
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
                if ((u16First and 0x80) != 0 && p < chunkEnd) {
                    p++
                }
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

    private fun parseTextXmlFallback(bytes: ByteArray): ApkManifestInfo? {
        val sampleLen = minOf(bytes.size, 32 * 1024)
        val text = String(bytes, 0, sampleLen, StandardCharsets.UTF_8)
        if (!text.contains("<manifest", ignoreCase = true)) return null
        val pkg = Regex("""package\s*=\s*"([^"]+)"""").find(text)?.groupValues?.getOrNull(1)?.trim()
        val label = Regex("""android:label\s*=\s*"([^"@][^"]*)"""").find(text)?.groupValues?.getOrNull(1)?.trim()
        val ver = Regex("""android:versionName\s*=\s*"([^"]+)"""").find(text)?.groupValues?.getOrNull(1)?.trim()
        if (pkg.isNullOrBlank() && label.isNullOrBlank()) return null
        return ApkManifestInfo(packageName = pkg, appLabel = label, versionName = ver)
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
}
