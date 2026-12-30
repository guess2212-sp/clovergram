/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QtGlobal>

#include <functional>

namespace HoursGram::Vault {

void EnsureInitialized();
[[nodiscard]] bool Exists();
[[nodiscard]] bool IsUnlocked();

[[nodiscard]] bool SealPayload(
	qint32 version,
	const QByteArray &plain,
	QByteArray &outSealed);

[[nodiscard]] bool OpenPayload(
	qint32 version,
	const QByteArray &sealed,
	QByteArray &outPlain);

// Called before Local::start(). Returns false if the user cancelled unlock.
[[nodiscard]] bool EnsureUnlockedOnStartup();

// Opens the standalone CloverGram Vault management dialog from Main Settings.
void ShowVaultSettingsDialog(const std::function<void()> &onRestart);

} // namespace HoursGram::Vault
