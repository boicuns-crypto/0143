package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.fwtool.ImgContainerKind
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartCategory
import com.example.fwtool.PartRisk
import com.example.fwtool.PayloadPartition
import com.example.ui.theme.CatAppsBgDark
import com.example.ui.theme.CatAppsBgLight
import com.example.ui.theme.CatAppsFgDark
import com.example.ui.theme.CatAppsFgLight
import com.example.ui.theme.CatBootloaderBgDark
import com.example.ui.theme.CatBootloaderBgLight
import com.example.ui.theme.CatBootloaderFgDark
import com.example.ui.theme.CatBootloaderFgLight
import com.example.ui.theme.CatDataBgDark
import com.example.ui.theme.CatDataBgLight
import com.example.ui.theme.CatDataFgDark
import com.example.ui.theme.CatDataFgLight
import com.example.ui.theme.CatDriversBgDark
import com.example.ui.theme.CatDriversBgLight
import com.example.ui.theme.CatDriversFgDark
import com.example.ui.theme.CatDriversFgLight
import com.example.ui.theme.CatOsBgDark
import com.example.ui.theme.CatOsBgLight
import com.example.ui.theme.CatOsFgDark
import com.example.ui.theme.CatOsFgLight
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCautionBgDark
import com.example.ui.theme.RiskCautionBgLight
import com.example.ui.theme.RiskCautionFgDark
import com.example.ui.theme.RiskCautionFgLight
import com.example.ui.theme.RiskCriticalBgDark
import com.example.ui.theme.RiskCriticalBgLight
import com.example.ui.theme.RiskCriticalFgDark
import com.example.ui.theme.RiskCriticalFgLight
import com.example.ui.theme.RiskSafeBgDark
import com.example.ui.theme.RiskSafeBgLight
import com.example.ui.theme.RiskSafeFgDark
import com.example.ui.theme.RiskSafeFgLight
import java.util.Locale

internal data class CategoryBadgeStyle(
    val icon: ImageVector,
    val bg: Color,
    val fg: Color
)

internal data class RiskBadgeStyle(
    val dot: Color,
    val bg: Color,
    val fg: Color
)

internal fun categoryStyle(category: PartCategory, darkTheme: Boolean): CategoryBadgeStyle =
    when (category) {
        PartCategory.BOOTLOADER -> CategoryBadgeStyle(
            icon = Icons.Rounded.PowerSettingsNew,
            bg = if (darkTheme) CatBootloaderBgDark else CatBootloaderBgLight,
            fg = if (darkTheme) CatBootloaderFgDark else CatBootloaderFgLight
        )
        PartCategory.OS_KERNEL -> CategoryBadgeStyle(
            icon = Icons.Rounded.DeveloperBoard,
            bg = if (darkTheme) CatOsBgDark else CatOsBgLight,
            fg = if (darkTheme) CatOsFgDark else CatOsFgLight
        )
        PartCategory.DRIVERS -> CategoryBadgeStyle(
            icon = Icons.Rounded.Tune,
            bg = if (darkTheme) CatDriversBgDark else CatDriversBgLight,
            fg = if (darkTheme) CatDriversFgDark else CatDriversFgLight
        )
        PartCategory.APPS -> CategoryBadgeStyle(
            icon = Icons.Rounded.Apps,
            bg = if (darkTheme) CatAppsBgDark else CatAppsBgLight,
            fg = if (darkTheme) CatAppsFgDark else CatAppsFgLight
        )
        PartCategory.DATA_UNKNOWN -> CategoryBadgeStyle(
            icon = Icons.Rounded.Storage,
            bg = if (darkTheme) CatDataBgDark else CatDataBgLight,
            fg = if (darkTheme) CatDataFgDark else CatDataFgLight
        )
    }

internal fun riskStyle(risk: PartRisk, darkTheme: Boolean): RiskBadgeStyle =
    when (risk) {
        PartRisk.SAFE -> RiskBadgeStyle(
            dot = Color(0xFF22C55E),
            bg = if (darkTheme) RiskSafeBgDark else RiskSafeBgLight,
            fg = if (darkTheme) RiskSafeFgDark else RiskSafeFgLight
        )
        PartRisk.CAUTION -> RiskBadgeStyle(
            dot = Color(0xFFF59E0B),
            bg = if (darkTheme) RiskCautionBgDark else RiskCautionBgLight,
            fg = if (darkTheme) RiskCautionFgDark else RiskCautionFgLight
        )
        PartRisk.CRITICAL -> RiskBadgeStyle(
            dot = Color(0xFFEF4444),
            bg = if (darkTheme) RiskCriticalBgDark else RiskCriticalBgLight,
            fg = if (darkTheme) RiskCriticalFgDark else RiskCriticalFgLight
        )
    }

@Composable
fun PartsTab(
    state: FirmwareUiState,
    onUnpackClick: () -> Unit,
    onOpenApkClick: () -> Unit = {},
    onOpenImgClick: () -> Unit = {},
    onOpenWorkspaceImg: () -> Unit = {},
    onSelectCategoryFilter: (PartCategory?) -> Unit,
    onInspectZipSection: (ManifestPart) -> Unit,
    onDeepScanSection: (ManifestPart) -> Unit,
    onExportPart: (ManifestPart) -> Unit,
    onReplacePart: (ManifestPart) -> Unit,
    onRevertPart: (ManifestPart) -> Unit = {},
    onExtractPayloadPartition: (PayloadPartition) -> Unit = {},
    onOpenPayloadPartition: (PayloadPartition) -> Unit = {},
    onScanMcuCanParts: () -> Unit = {},
    onOpenFirmwareMap: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    if (!state.hasOriginal) {
        Box(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.FolderZip,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(40.dp)
                )
                Text(
                    text = "Нет загруженного образа",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Откройте .bin/.zip/.img на шаге 1, либо откройте отдельный .img или .apk напрямую.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = onOpenImgClick,
                        enabled = !state.isBusy,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("parts_empty_open_img_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Storage,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.open_img_button), maxLines = 1)
                    }
                    FilledTonalButton(
                        onClick = onOpenApkClick,
                        enabled = !state.isBusy,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("parts_empty_open_apk_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Android,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.open_apk_button), maxLines = 1)
                    }
                }
            }
        }
        return
    }

    val payloadInfo = state.analysis?.payloadInfo
    if (payloadInfo != null) {
        PayloadPartitionsContent(
            manifestInfo = payloadInfo,
            selectedCategoryFilter = state.selectedCategoryFilter,
            isDarkTheme = state.isDarkTheme,
            isBusy = state.isBusy || state.payloadExtractPartitionName != null,
            extractingPartitionName = state.payloadExtractPartitionName,
            extractProgress = state.payloadExtractProgress,
            lastExtractionResult = state.payloadLastResult,
            onSelectCategoryFilter = onSelectCategoryFilter,
            onExtractPartition = onExtractPayloadPartition,
            onOpenPartition = onOpenPayloadPartition,
            modifier = modifier
        )
        return
    }

    val countsByCategory = remember(state.parts) {
        state.parts.groupingBy { it.category }.eachCount()
    }
    val filteredParts = remember(state.parts, state.selectedCategoryFilter) {
        val filter = state.selectedCategoryFilter
        if (filter == null) state.parts else state.parts.filter { it.category == filter }
    }

    val filterOrder = remember {
        listOf(
            PartCategory.OS_KERNEL,
            PartCategory.DRIVERS,
            PartCategory.APPS,
            PartCategory.BOOTLOADER,
            PartCategory.DATA_UNKNOWN
        )
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = stringResource(R.string.parts_title),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f)
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = onOpenImgClick,
                            enabled = !state.isBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("parts_tab_open_img_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Storage,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = ".img",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        OutlinedButton(
                            onClick = onOpenApkClick,
                            enabled = !state.isBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("parts_tab_open_apk_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Android,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = ".apk",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        FilledTonalButton(
                            onClick = onUnpackClick,
                            enabled = !state.isBusy,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("parts_tab_unpack_button")
                        ) {
                            Text("Распаковать")
                        }
                    }
                }

                val imgKind = state.analysis?.imgKind
                if (imgKind == ImgContainerKind.EXT4 || imgKind == ImgContainerKind.ANDROID_BOOT) {
                    Button(
                        onClick = onOpenWorkspaceImg,
                        enabled = !state.isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("parts_open_workspace_img_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FolderOpen,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            if (imgKind == ImgContainerKind.EXT4) {
                                "Открыть проводник EXT4 и Debloater"
                            } else {
                                "Открыть Android Boot (.img)"
                            }
                        )
                    }
                }
                if (state.parts.isNotEmpty()) {
                    FilledTonalButton(
                        onClick = onScanMcuCanParts,
                        enabled = !state.isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("parts_scan_mcu_can_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.DeveloperBoard,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = stringResource(R.string.parts_scan_mcu_can),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenFirmwareMap,
                        enabled = !state.isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("parts_firmware_map_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AccountTree,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = stringResource(R.string.firmware_map_title),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        if (state.parts.isNotEmpty()) {
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = state.selectedCategoryFilter == null,
                        onClick = { onSelectCategoryFilter(null) },
                        label = {
                            Text("${stringResource(R.string.filter_all)} (${state.parts.size})")
                        },
                        modifier = Modifier.testTag("filter_chip_all")
                    )

                    filterOrder.forEach { category ->
                        val count = countsByCategory[category] ?: 0
                        val style = categoryStyle(category, state.isDarkTheme)
                        val selected = state.selectedCategoryFilter == category
                        FilterChip(
                            selected = selected,
                            onClick = {
                                onSelectCategoryFilter(if (selected) null else category)
                            },
                            leadingIcon = {
                                Icon(
                                    imageVector = style.icon,
                                    contentDescription = null,
                                    tint = if (selected) style.fg else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            label = {
                                Text("${category.shortLabel} ($count)")
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = style.bg,
                                selectedLabelColor = style.fg,
                                selectedLeadingIconColor = style.fg
                            ),
                            modifier = Modifier.testTag("filter_chip_${category.name.lowercase(Locale.US)}")
                        )
                    }
                }
            }
        }

        if (state.parts.isEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.parts_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else if (filteredParts.isEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.parts_filter_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 12.dp)
                )
            }
        } else {
            itemsIndexed(filteredParts, key = { idx, p -> "${p.name}_${p.offset}_$idx" }) { index, part ->
                PartItemCard(
                    part = part,
                    index = index,
                    isDarkTheme = state.isDarkTheme,
                    isBusy = state.isBusy,
                    onInspectZip = { onInspectZipSection(part) },
                    onDeepScan = { onDeepScanSection(part) },
                    onExport = { onExportPart(part) },
                    onReplace = { onReplacePart(part) },
                    onRevert = { onRevertPart(part) }
                )
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun PartItemCard(
    part: ManifestPart,
    index: Int,
    isDarkTheme: Boolean,
    isBusy: Boolean,
    onInspectZip: () -> Unit,
    onDeepScan: () -> Unit,
    onExport: () -> Unit,
    onReplace: () -> Unit,
    onRevert: () -> Unit
) {
    val catStyle = categoryStyle(part.category, isDarkTheme)
    val riskBadge = riskStyle(part.risk, isDarkTheme)

    val (statusLabel, badgeBg, badgeFg) = when {
        part.isModified -> Triple(
            stringResource(R.string.parts_status_modified_upper),
            if (isDarkTheme) Color(0xFFB45309) else Color(0xFFF59E0B),
            Color.White
        )
        part.isExtracted -> Triple(
            stringResource(R.string.parts_status_extracted),
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer
        )
        else -> Triple(
            stringResource(R.string.parts_status_pending),
            MaterialTheme.colorScheme.surfaceContainerHigh,
            MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("part_card_$index"),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Верхняя строка: категория + индикатор риска + статус извлечения
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = riskBadge.bg,
                        modifier = Modifier.testTag("part_risk_badge_$index")
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(riskBadge.dot)
                            )
                            Text(
                                text = part.risk.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = riskBadge.fg
                            )
                        }
                    }

                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = catStyle.bg,
                        modifier = Modifier.testTag("part_category_badge_$index")
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                imageVector = catStyle.icon,
                                contentDescription = null,
                                tint = catStyle.fg,
                                modifier = Modifier.size(13.dp)
                            )
                            Text(
                                text = part.category.shortLabel,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Medium,
                                color = catStyle.fg
                            )
                        }
                    }
                }

                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (part.isEncrypted) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.testTag("part_encrypted_badge_$index")
                        ) {
                            Text(
                                text = "ЗАШИФРОВАНО",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp)
                            )
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = badgeBg,
                        modifier = Modifier.testTag("part_status_badge_$index")
                    ) {
                        Text(
                            text = if (part.isEncrypted && !part.isExtracted) "НЕ РАСПАКОВАНО" else statusLabel,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (part.isModified || part.isEncrypted) FontWeight.Bold else FontWeight.Medium,
                            color = badgeFg,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }

            // 1. Понятное название крупно + 2. Краткое пояснение простым языком
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = part.friendlyTitle.ifBlank { part.name },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (part.summary.isNotBlank()) {
                    Text(
                        text = part.summary,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            // 4. Технические детали мелким шрифтом ниже
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(horizontal = 10.dp, vertical = 7.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = part.name,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "0x%08X • %s".format(Locale.US, part.offset, formatByteSize(part.size)),
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (part.isModified) {
                    val diff = part.sizeDeltaBytes ?: 0L
                    val diffLabel = when {
                        diff > 0L -> "+$diff Б (${formatByteSize(part.extractedSize ?: part.size)})"
                        diff < 0L -> "$diff Б (${formatByteSize(part.extractedSize ?: part.size)})"
                        else -> stringResource(R.string.parts_size_unchanged)
                    }
                    Text(
                        text = "Изменение размера: $diffLabel",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isDarkTheme) Color(0xFFFBBF24) else Color(0xFFB45309),
                        modifier = Modifier.testTag("part_size_delta_$index")
                    )
                }
            }

            // Действия с секцией
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val isZip = part.isZipSection || part.name.endsWith(".zip", ignoreCase = true)
                if (isZip) {
                    FilledTonalButton(
                        onClick = onInspectZip,
                        enabled = !isBusy,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("zip_contents_button_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FolderOpen,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.parts_contents),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                } else {
                    FilledTonalButton(
                        onClick = onDeepScan,
                        enabled = !isBusy,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("deep_scan_button_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Search,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.parts_deep_scan),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onExport,
                        enabled = part.isExtracted && !isBusy,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_part_button_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Download,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = stringResource(R.string.parts_export),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    FilledTonalButton(
                        onClick = onReplace,
                        enabled = !isBusy,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("replace_part_button_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.UploadFile,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = stringResource(R.string.parts_replace),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                if (part.isModified) {
                    OutlinedButton(
                        onClick = onRevert,
                        enabled = !isBusy,
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("revert_part_button_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Restore,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.parts_revert),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun ManifestTab(
    state: FirmwareUiState,
    onDraftChange: (String) -> Unit,
    onSaveManifest: () -> Unit,
    onAutoGenerate: () -> Unit,
    modifier: Modifier = Modifier
) {
    if (!state.hasOriginal) {
        PlaceholderPane(
            icon = Icons.Rounded.AutoFixHigh,
            title = "manifest.json не создан",
            subtitle = "Откройте .bin файл или .zip архив на шаге 1 — manifest.json с классификацией будет создан автоматически.",
            modifier = modifier
        )
        return
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.manifest_title),
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = stringResource(R.string.manifest_hint),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onAutoGenerate,
                enabled = !state.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .testTag("manifest_auto_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.AutoFixHigh,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.manifest_auto))
            }

            Button(
                onClick = onSaveManifest,
                enabled = !state.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .testTag("manifest_save_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Save,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.manifest_save))
            }
        }

        OutlinedTextField(
            value = state.manifestDraft,
            onValueChange = onDraftChange,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .testTag("manifest_editor_field"),
            textStyle = TextStyle(
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 12.5.sp,
                lineHeight = 18.sp,
                color = MaterialTheme.colorScheme.onSurface
            ),
            shape = MaterialTheme.shapes.medium
        )
    }
}

@Composable
fun LogTab(
    logText: String,
    onCopyLog: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Terminal,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = stringResource(R.string.log_title),
                    style = MaterialTheme.typography.titleMedium
                )
            }
            IconButton(
                onClick = onCopyLog,
                modifier = Modifier.testTag("copy_log_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = stringResource(R.string.cd_copy),
                    tint = MaterialTheme.colorScheme.primary
                )
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .clip(MaterialTheme.shapes.medium)
                .background(MaterialTheme.colorScheme.surface)
                .verticalScroll(rememberScrollState())
                .padding(14.dp)
        ) {
            Text(
                text = logText,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 12.sp,
                lineHeight = 18.sp,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.testTag("console_log_text")
            )
        }
    }
}

@Composable
private fun PlaceholderPane(
    icon: ImageVector,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(40.dp)
            )
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
