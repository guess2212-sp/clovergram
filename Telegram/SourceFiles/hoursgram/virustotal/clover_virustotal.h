/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QString>

class QWidget;

namespace HoursGram::VirusTotal {

[[nodiscard]] bool HasApiKey();
[[nodiscard]] QString LoadApiKey();
[[nodiscard]] bool SaveApiKey(const QString &apiKey);

void ShowSettingsDialog(QWidget *parent = nullptr);
void ScanLocalFile(
	const QString &filePath,
	const QString &displayName = QString(),
	QWidget *parent = nullptr);
void ScanBytes(
	const QByteArray &data,
	const QString &displayName,
	QWidget *parent = nullptr);
void ShowNotDownloadedDialog(
	const QString &displayName,
	QWidget *parent = nullptr);

} // namespace HoursGram::VirusTotal
