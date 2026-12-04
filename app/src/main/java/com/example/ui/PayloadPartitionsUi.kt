package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.fwtool.PartCategory
import com.example.fwtool.PayloadExtractionResult
import com.example.fwtool.PayloadManifestInfo
import com.example.fwtool.PayloadPartition
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PayloadViewerDialog(
    state: PayloadViewerState,
    isDarkTheme: Boolean,
    onSelectCategoryFilter: (PartCategory?) -> Unit,
    onExtractPartition: (PayloadPartition) -> Unit,
    onOpenPartition: (PayloadPartition) -> Unit = {},
    onDismiss: () -> Unit
) {
    BackHandler { onDismiss() }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.onSurface
                    ),
                    navigationIcon = {
                        IconButton(
                            onClick = onDismiss,
                            enabled = state.extractingPartitionName == null,
                            modifier = Modifier.testTag("payload_viewer_back_button")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = stringResource(R.string.action_back)
                            )
                        }
                    },
                    title = {
                        Column {
                            Text(
                                text = stringResource(R.string.payload_screen_title),
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = state.sourceTitle,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                )
            }
        ) { innerPadding ->
            PayloadPartitionsContent(
                manifestInfo = state.manifestInfo,
                selectedCategoryFilter = state.selectedCategoryFilter,
                isDarkTheme = isDarkTheme,
                isBusy = state.extractingPartitionName != null,
                extractingPartitionName = state.extractingPartitionName,
                extractProgress = state.extractProgress,
                lastExtractionResult = state.lastExtractionResult,
                errorText = state.error,
                onSelectCategoryFilter = onSelectCategoryFilter,
                onExtractPartition = onExtractPartition,
                onOpenPartition = onOpenPartition,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            )
        }
    }
}

@Composable
fun PayloadPartitionsContent(
    manifestInfo: PayloadManifestInfo,
    selectedCategoryFilter: PartCategory?,
    isDarkTheme: Boolean,
    isBusy: Boolean,
    extractingPartitionName: String?,
    extractProgress: Float?,
    lastExtractionResult: PayloadExtractionResult?,
    errorText: String? = null,
    onSelectCategoryFilter: (PartCategory?) -> Unit,
    onExtractPartition: (PayloadPartition) -> Unit,
    onOpenPartition: (PayloadPartition) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val countsByCategory = remember(manifestInfo.partitions) {
        manifestInfo.partitions.groupingBy { it.category }.eachCount()
    }
    val filteredPartitions = remember(manifestInfo.partitions, selectedCategoryFilter) {
        if (selectedCategoryFilter == null) {
            manifestInfo.partitions
        } else {
            manifestInfo.partitions.filter { it.category == selectedCategoryFilter }
        }
    }
    val filterOrder = remember {
        listOf(
            PartCategory.OS_KERNEL,
            PartCategory.DRIVERS,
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
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("payload_summary_card"),
                shape = MaterialTheme.shapes.medium,
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Memory,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            text = "Android A/B OTA (CrAU v${manifestInfo.fileFormatVersion})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Text(
                        text = "Разделов: ${manifestInfo.partitions.size} • Блок: ${manifestInfo.blockSize} Б • " +
                            "Data Offset: 0x%X".format(Locale.US, manifestInfo.dataOffset),
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        if (errorText != null) {
            item {
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        }

        if (lastExtractionResult != null) {
            item {
                PayloadShaVerificationBanner(result = lastExtractionResult)
            }
        }

        if (manifestInfo.partitions.isNotEmpty()) {
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = selectedCategoryFilter == null,
                        onClick = { onSelectCategoryFilter(null) },
                        label = {
                            Text("${stringResource(R.string.filter_all)} (${manifestInfo.partitions.size})")
                        },
                        modifier = Modifier.testTag("payload_filter_all")
                    )
                    filterOrder.forEach { cat ->
                        val count = countsByCategory[cat] ?: 0
                        if (count > 0) {
                            val style = categoryStyle(cat, isDarkTheme)
                            val selected = selectedCategoryFilter == cat
                            FilterChip(
                                selected = selected,
                                onClick = { onSelectCategoryFilter(if (selected) null else cat) },
                                leadingIcon = {
                                    Icon(
                                        imageVector = style.icon,
                                        contentDescription = null,
                                        tint = if (selected) style.fg else MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                label = { Text("${cat.shortLabel} ($count)") },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = style.bg,
                                    selectedLabelColor = style.fg,
                                    selectedLeadingIconColor = style.fg
                                ),
                                modifier = Modifier.testTag("payload_filter_${cat.name.lowercase(Locale.US)}")
                            )
                        }
                    }
                }
            }
        }

        if (filteredPartitions.isEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.parts_filter_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            itemsIndexed(
                items = filteredPartitions,
                key = { idx, item -> "${item.name}_$idx" }
            ) { index, partition ->
                PayloadPartitionCard(
                    partition = partition,
                    index = index,
                    isDarkTheme = isDarkTheme,
                    isBusy = isBusy,
                    isThisExtracting = extractingPartitionName == partition.name,
                    extractProgress = if (extractingPartitionName == partition.name) extractProgress else null,
                    onOpenClick = { onOpenPartition(partition) },
                    onExtractClick = { onExtractPartition(partition) }
                )
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun PayloadShaVerificationBanner(result: PayloadExtractionResult) {
    val isMismatch = result.sha256Matched == false
    val bgColor = if (isMismatch) {
        MaterialTheme.colorScheme.errorContainer
    } else {
        MaterialTheme.colorScheme.tertiaryContainer
    }
    val fgColor = if (isMismatch) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        MaterialTheme.colorScheme.onTertiaryContainer
    }
    val statusText = when (result.sha256Matched) {
        true -> stringResource(R.string.payload_sha_ok)
        false -> stringResource(R.string.payload_sha_mismatch)
        null -> stringResource(R.string.payload_sha_unavailable)
    }

    Surface(
        shape = MaterialTheme.shapes.medium,
        color = bgColor,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("payload_sha_result_banner")
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = if (isMismatch) Icons.Rounded.WarningAmber else Icons.Rounded.CheckCircle,
                contentDescription = null,
                tint = fgColor,
                modifier = Modifier.size(22.dp)
            )
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "$statusText • ${result.imgFileName}",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = fgColor
                )
                Text(
                    text = "Размер: ${formatSizeMb(result.bytesWritten)} • SHA-256: ${result.actualSha256.take(24)}...",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = fgColor
                )
            }
        }
    }
}

@Composable
private fun PayloadPartitionCard(
    partition: PayloadPartition,
    index: Int,
    isDarkTheme: Boolean,
    isBusy: Boolean,
    isThisExtracting: Boolean,
    extractProgress: Float?,
    onOpenClick: () -> Unit,
    onExtractClick: () -> Unit
) {
    val catStyle = categoryStyle(partition.category, isDarkTheme)
    val riskBadge = riskStyle(partition.risk, isDarkTheme)

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("payload_part_card_$index"),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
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
                        color = riskBadge.bg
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
                                text = partition.risk.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = riskBadge.fg
                            )
                        }
                    }

                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = catStyle.bg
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
                                text = partition.category.displayName,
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
                    val isNonExt4OrBoot = partition.category == PartCategory.DATA_UNKNOWN ||
                        partition.category == PartCategory.DRIVERS ||
                        (partition.category == PartCategory.BOOTLOADER &&
                            !partition.name.equals("boot", ignoreCase = true) &&
                            !partition.name.equals("recovery", ignoreCase = true))
                    if (isNonExt4OrBoot) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.testTag("payload_unextracted_badge_$index")
                        ) {
                            Text(
                                text = "НЕ EXT4/BOOT",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp)
                            )
                        }
                    }
                    Text(
                        text = formatSizeMb(partition.sizeBytes),
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = partition.imgFileName,
                    fontFamily = JetBrainsMonoFontFamily,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = partition.summary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(horizontal = 10.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Операций: ${partition.operations.size}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = partition.expectedSha256Hex?.let { "SHA-256: ${it.take(12)}…" } ?: "${partition.sizeBytes} Б",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (isThisExtracting) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    val p = extractProgress
                    Text(
                        text = if (p != null) {
                            "Распаковка ${partition.imgFileName} (${(p * 100).toInt()}%)…"
                        } else {
                            "Распаковка ${partition.imgFileName}…"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (p != null) {
                        LinearProgressIndicator(
                            progress = { p.coerceIn(0f, 1f) },
                            modifier = Modifier.fillMaxWidth()
                        )
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = onOpenClick,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("payload_open_button_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.FolderOpen,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.payload_open_img),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                FilledTonalButton(
                    onClick = onExtractClick,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                    modifier = Modifier
                        .weight(1.2f)
                        .heightIn(min = 48.dp)
                        .testTag("payload_extract_button_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Download,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.payload_extract_img),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

private fun formatSizeMb(bytes: Long): String {
    return String.format(Locale.US, "%.2f МБ", bytes / (1024.0 * 1024.0))
}
