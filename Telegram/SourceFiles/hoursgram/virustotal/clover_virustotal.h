/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QString>

#include <memory>

namespace Ui {
class Show;
} // namespace Ui

namespace HoursGram::VirusTotal {

[[nodiscard]] bool HasApiKey();
[[nodiscard]] QString LoadApiKey();
[[nodiscard]] bool SaveApiKey(const QString &apiKey);

[[nodiscard]] QString CachedVerdictForFile(const QString &filePath);
[[nodiscard]] QString CachedVerdictForUrl(const QString &url);

void ShowSettingsDialog(std::shared_ptr<Ui::Show> show);
void ScanLocalFile(
	std::shared_ptr<Ui::Show> show,
	const QString &filePath,
	const QString &displayName = QString());
void ScanBytes(
	std::shared_ptr<Ui::Show> show,
	const QByteArray &data,
	const QString &displayName);
void ScanUrl(
	std::shared_ptr<Ui::Show> show,
	const QString &url);
void ShowNotDownloadedDialog(
	std::shared_ptr<Ui::Show> show,
	const QString &displayName);

} // namespace HoursGram::VirusTotal
