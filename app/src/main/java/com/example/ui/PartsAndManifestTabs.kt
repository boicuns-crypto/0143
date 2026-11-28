package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartCategory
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
import java.util.Locale

private data class CategoryBadgeStyle(
    val icon: ImageVector,
    val bg: Color,
    val fg: Color
)

private fun categoryStyle(category: PartCategory, darkTheme: Boolean): CategoryBadgeStyle =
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

@Composable
fun PartsTab(
    state: FirmwareUiState,
    onUnpackClick: () -> Unit,
    onSelectCategoryFilter: (PartCategory?) -> Unit,
    onExportPart: (ManifestPart) -> Unit,
    onReplacePart: (ManifestPart) -> Unit,
    modifier: Modifier = Modifier
) {
    if (!state.hasOriginal) {
        PlaceholderPane(
            icon = Icons.Rounded.FolderZip,
            title = "Нет загруженного образа",
            subtitle = "Сначала выполните шаг 1 — откройте .bin файл или .zip архив прошивки.",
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
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = stringResource(R.string.parts_title),
                    style = MaterialTheme.typography.titleMedium
                )
                FilledTonalButton(
                    onClick = onUnpackClick,
                    enabled = !state.isBusy,
                    modifier = Modifier.testTag("parts_tab_unpack_button")
                ) {
                    Text("Распаковать все")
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
                    onExport = { onExportPart(part) },
                    onReplace = { onReplacePart(part) }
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
    onExport: () -> Unit,
    onReplace: () -> Unit
) {
    val catStyle = categoryStyle(part.category, isDarkTheme)

    val (statusLabel, badgeBg, badgeFg) = when {
        part.isModified -> Triple(
            stringResource(R.string.parts_status_modified),
            MaterialTheme.colorScheme.secondaryContainer,
            MaterialTheme.colorScheme.onSecondaryContainer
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
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = catStyle.bg,
                    modifier = Modifier.testTag("part_category_badge_$index")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Icon(
                            imageVector = catStyle.icon,
                            contentDescription = null,
                            tint = catStyle.fg,
                            modifier = Modifier.size(14.dp)
                        )
                        Text(
                            text = part.category.displayName,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = catStyle.fg
                        )
                    }
                }

                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = badgeBg
                ) {
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelMedium,
                        color = badgeFg,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = part.name,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (part.summary.isNotBlank()) {
                    Text(
                        text = part.summary,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "offset: 0x%06X".format(Locale.US, part.offset),
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.secondary
                )
                Text(
                    text = "slot: ${formatByteSize(part.size)}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "pad: 0x%02X".format(Locale.US, part.padByte),
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onExport,
                    enabled = part.isExtracted && !isBusy,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("export_part_button_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Download,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.parts_export))
                }
                FilledTonalButton(
                    onClick = onReplace,
                    enabled = !isBusy,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("replace_part_button_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.UploadFile,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.parts_replace))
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
