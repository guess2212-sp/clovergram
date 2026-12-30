/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QtGlobal>

#include <functional>
#include <memory>

namespace Ui {
class Show;
} // namespace Ui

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

// Decrypts/encrypts tdata/ayudata.db at rest using the active Vault master key.
[[nodiscard]] bool UnlockDatabaseFile();
[[nodiscard]] bool LockDatabaseFile();

// Opens the in-app CloverGram Vault overlay box from Main Settings.
void ShowVaultSettingsDialog(
	std::shared_ptr<Ui::Show> show,
	const std::function<void()> &onRestart);

} // namespace HoursGram::Vault
