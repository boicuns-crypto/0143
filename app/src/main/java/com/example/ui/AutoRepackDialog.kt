package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.ui.theme.JetBrainsMonoFontFamily

@Composable
fun AutoRepackDialog(
    state: AutoRepackState,
    isDarkTheme: Boolean,
    onConsumeSavePickerTrigger: () -> Unit,
    onRequestSavePicker: () -> Unit,
    onImportTestkeyPk8: () -> Unit = {},
    onDismiss: () -> Unit
) {
    LaunchedEffect(state.shouldLaunchSavePicker) {
        if (state.shouldLaunchSavePicker) {
            onConsumeSavePickerTrigger()
            onRequestSavePicker()
        }
    }

    BackHandler(enabled = state.isRunning) {
        // Блокируем случайное закрытие во время потоковой сборки
    }

    val stages = listOf(
        1 to "Этап 1/4: Пересборка payload.bin (точечное сжатие блоков)",
        2 to if (state.readyIsPayloadOnly) {
            "Этап 2/4: Упаковка в OTA ZIP (пропущено — без DESA)"
        } else {
            "Этап 2/4: Обновление payload_properties.txt и metadata в OTA ZIP"
        },
        3 to if (state.readyIsPayloadOnly) {
            "Этап 3/4: Сборка контейнера DESA .bin (пропущено — без DESA)"
        } else {
            "Этап 3/4: Сборка контейнера DESA .bin и таблицы смещений"
        },
        4 to "Этап 4/4: Сохранение итогового файла (${state.suggestedOutputFileName})"
    )

    Dialog(
        onDismissRequest = { if (!state.isRunning) onDismiss() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 24.dp),
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Заголовок
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.size(40.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Archive,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.auto_repack_title),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = state.stageTitle.ifBlank { "Подготовка цепочки упаковки…" },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = onDismiss,
                        enabled = !state.isRunning,
                        modifier = Modifier.testTag("auto_repack_close_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.action_close)
                        )
                    }
                }

                // Прогресс-бар
                if (state.isRunning) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        val p = state.progress
                        if (p != null) {
                            LinearProgressIndicator(
                                progress = { p.coerceIn(0f, 1f) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("auto_repack_progress")
                            )
                        } else {
                            LinearProgressIndicator(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("auto_repack_progress")
                            )
                        }
                        if (!state.detailMessage.isNullOrBlank()) {
                            Text(
                                text = state.detailMessage,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                // Список 4 этапов
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("auto_repack_stages_card"),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        stages.forEach { (num, label) ->
                            val isDone = when {
                                state.savedDone -> true
                                state.errorMessage != null && state.currentStage == num -> false
                                state.readyTempBinFile != null && num < 4 -> true
                                else -> state.currentStage > num
                            }
                            val isActive = state.isRunning && state.currentStage == num
                            val isFailed = state.errorMessage != null && state.currentStage == num

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                when {
                                    isFailed -> Icon(
                                        imageVector = Icons.Rounded.ErrorOutline,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    isDone -> Icon(
                                        imageVector = Icons.Rounded.CheckCircle,
                                        contentDescription = null,
                                        tint = if (isDarkTheme) Color(0xFF4ADE80) else Color(0xFF15803D),
                                        modifier = Modifier.size(18.dp)
                                    )
                                    isActive -> CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.dp
                                    )
                                    else -> Icon(
                                        imageVector = Icons.Rounded.RadioButtonUnchecked,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = if (isActive || isDone) FontWeight.SemiBold else FontWeight.Normal,
                                    color = when {
                                        isFailed -> MaterialTheme.colorScheme.error
                                        isDone || isActive -> MaterialTheme.colorScheme.onSurface
                                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }
                        }
                    }
                }

                // Ошибка
                if (!state.errorMessage.isNullOrBlank()) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = MaterialTheme.shapes.small,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("auto_repack_error_banner")
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = state.errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                    }
                }

                // Кнопка сохранения готового файла
                if (state.readyTempBinFile != null && !state.savedDone && !state.isRunning) {
                    Button(
                        onClick = onRequestSavePicker,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("auto_repack_save_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Save,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (state.readyIsPayloadOnly) {
                                "Сохранить ${state.suggestedOutputFileName}"
                            } else {
                                stringResource(R.string.auto_repack_save_btn)
                            },
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                // Итоговая сводка после сохранения
                if (state.savedDone) {
                    Surface(
                        color = if (isDarkTheme) Color(0xFF064E3B) else Color(0xFFD1FAE5),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("auto_repack_done_banner")
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46),
                                modifier = Modifier.size(20.dp)
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "Прошивка успешно собрана и сохранена!",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                                )
                                state.savedBytes?.let { bytes ->
                                    Text(
                                        text = "Итоговый размер: ${formatByteSize(bytes)} ($bytes байт)",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 11.sp,
                                        color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                                    )
                                }
                            }
                        }
                    }

                    if (state.appliedEdits.isNotEmpty()) {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "Применённые правки (${state.appliedEdits.size}):",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold
                                )
                                state.appliedEdits.forEach { line ->
                                    Text(
                                        text = "• $line",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 11.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    state.payloadProps?.let { props ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "Обновлённый payload_properties.txt:",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = props.toPropertiesText().trimEnd(),
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }

                    DesaRepackIntegrityCards(
                        state = state,
                        isDarkTheme = isDarkTheme,
                        allowKeyImport = false,
                        onImportTestkeyPk8 = onImportTestkeyPk8
                    )
                }

                // Предварительная сводка DESA CRC и подписи до нажатия «Сохранить»
                if (!state.savedDone && !state.isRunning && state.readyTempBinFile != null) {
                    DesaRepackIntegrityCards(
                        state = state,
                        isDarkTheme = isDarkTheme,
                        allowKeyImport = true,
                        onImportTestkeyPk8 = onImportTestkeyPk8
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    TextButton(
                        onClick = onDismiss,
                        enabled = !state.isRunning,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("auto_repack_dismiss_button")
                    ) {
                        Text(stringResource(R.string.action_close))
                    }
                }
            }
        }
    }
}

@Composable
private fun DesaRepackIntegrityCards(
    state: AutoRepackState,
    isDarkTheme: Boolean,
    allowKeyImport: Boolean,
    onImportTestkeyPk8: () -> Unit
) {
    if (!state.desaCrcFormulaLog.isNullOrBlank()) {
        Surface(
            color = if (isDarkTheme) Color(0xFF064E3B) else Color(0xFFD1FAE5),
            shape = MaterialTheme.shapes.small,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("auto_repack_desa_crc_ok")
        ) {
            Row(
                modifier = Modifier.padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46),
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = state.desaCrcFormulaLog,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                )
            }
        }
    } else if (!state.desaCrcWarning.isNullOrBlank()) {
        Surface(
            color = MaterialTheme.colorScheme.tertiaryContainer,
            shape = MaterialTheme.shapes.small,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onTertiaryContainer,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = state.desaCrcWarning,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onTertiaryContainer
                )
            }
        }
    }

    val sigReport = state.desaSignatureReport
    if (!state.readyIsPayloadOnly && sigReport != null && sigReport.hasPart0Signature) {
        if (sigReport.signUpdated && !sigReport.statusBanner.isNullOrBlank()) {
            Surface(
                color = if (isDarkTheme) Color(0xFF064E3B) else Color(0xFFD1FAE5),
                shape = MaterialTheme.shapes.small,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("auto_repack_sign_updated_banner")
            ) {
                Row(
                    modifier = Modifier.padding(10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46),
                        modifier = Modifier.size(18.dp)
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = sigReport.statusBanner,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                        )
                        Text(
                            text = sigReport.certStatusLabel,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                        )
                        if (sigReport.targetStatusLabel.isNotBlank()) {
                            Text(
                                text = sigReport.targetStatusLabel,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                            )
                        }
                    }
                }
            }
        } else {
            Surface(
                color = MaterialTheme.colorScheme.secondaryContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("auto_repack_sign_diag_banner")
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = if (sigReport.isAospTestkey) {
                                Icons.Rounded.VpnKey
                            } else {
                                Icons.Rounded.Info
                            },
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.size(18.dp)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = sigReport.certStatusLabel,
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                            if (sigReport.targetStatusLabel.isNotBlank()) {
                                Text(
                                    text = sigReport.targetStatusLabel,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                            }
                            if (sigReport.diagnosticMessage.isNotBlank()) {
                                Text(
                                    text = sigReport.diagnosticMessage.lines().lastOrNull().orEmpty(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                            }
                        }
                    }
                    if (allowKeyImport && sigReport.needsTestkeyPrivateKeyImport && !state.isRunning) {
                        OutlinedButton(
                            onClick = onImportTestkeyPk8,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("auto_repack_import_testkey_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.VpnKey,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Выбрать testkey.pk8 и переподписать")
                        }
                    }
                }
            }
        }
    }

    if (!state.readyIsPayloadOnly && state.readyTempBinFile != null) {
        val controlNote = if (sigReport != null && sigReport.hasPart0Signature && !sigReport.signUpdated) {
            "Контроль сборки (.bin): таблица offset/size и CRC32 DESA пересчитаны; не-ZIP/QNX смещения сохранены, но RSA-подпись (sign) в desa_part_0.zip требует переподписи или testkey.pk8."
        } else {
            "Контроль сборки (.bin): размеры и таблица смещений секций DESA выверены, контрольная сумма контейнера пересчитана."
        }
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = MaterialTheme.shapes.small,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("auto_repack_control_warning")
        ) {
            Row(
                modifier = Modifier.padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.tertiary,
                    modifier = Modifier.size(16.dp)
                )
                Text(
                    text = controlNote,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
