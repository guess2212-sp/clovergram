/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/vault/clover_vault_ui.h"

#include "clover_filters.h"
#include "settings.h"

#include <QtCore/QLocale>
#include <QtCore/QString>
#include <QtCore/QTimer>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QDialog>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QVBoxLayout>

#include <cstdint>
#include <mutex>

namespace HoursGram::Vault {
namespace {

constexpr auto kMinCodeLength = 4;
constexpr auto kFreeAttempts = 3;
constexpr auto kClvOverhead = size_t(12 + 16);

[[nodiscard]] bool IsRussianUi() {
	const auto locale = QLocale::system();
	return locale.language() == QLocale::Russian;
}

[[nodiscard]] QString Tr(const char *en, const char *ru) {
	return IsRussianUi() ? QString::fromUtf8(ru) : QString::fromUtf8(en);
}

void ApplyDarkStyle(QDialog &dialog) {
	dialog.setStyleSheet(QString::fromLatin1(
		"QDialog { background-color: #17191c; color: #e6e8eb; }"
		"QLabel { color: #e6e8eb; font-size: 13px; }"
		"QLabel#vaultTitle { font-size: 18px; font-weight: 600; color: #f2f4f7; }"
		"QLabel#vaultSub { color: #9aa0a6; font-size: 12px; }"
		"QLabel#vaultErr { color: #ff5a5f; font-size: 12px; }"
		"QLabel#vaultOk { color: #34c759; font-size: 12px; font-weight: 600; }"
		"QLineEdit { background-color: #23262b; color: #f2f4f7; "
		"border: 1px solid #333842; border-radius: 8px; padding: 8px 10px; "
		"font-size: 13px; }"
		"QLineEdit:focus { border: 1px solid #34c759; }"
		"QCheckBox { color: #cfd3d8; font-size: 12px; spacing: 6px; }"
		"QPushButton { background-color: #262a31; color: #e6e8eb; "
		"border: 1px solid #363b45; border-radius: 8px; padding: 8px 14px; "
		"font-size: 13px; }"
		"QPushButton:hover { background-color: #30353e; }"
		"QPushButton:disabled { color: #6c727c; background-color: #1e2126; }"
		"QPushButton#vaultPrimary { background-color: #2ea44f; color: #ffffff; "
		"border: none; font-weight: 600; }"
		"QPushButton#vaultPrimary:hover { background-color: #34b759; }"
		"QPushButton#vaultPrimary:disabled { background-color: #264830; color: #8da393; }"));
	dialog.setMinimumWidth(400);
	dialog.setModal(true);
}

[[nodiscard]] int CooldownSecondsForAttempts(int attempts) {
	if (attempts <= kFreeAttempts) {
		return 0;
	}
	switch (attempts - kFreeAttempts) {
	case 1: return 2;
	case 2: return 5;
	case 3: return 15;
	default: return 30;
	}
}

[[nodiscard]] QByteArray ZeroSafeUtf8(const QString &text) {
	return text.toUtf8();
}

void WipeByteArray(QByteArray &bytes) {
	if (!bytes.isEmpty()) {
		volatile char *p = bytes.data();
		for (qsizetype i = 0; i < bytes.size(); ++i) {
			p[i] = 0;
		}
		bytes.clear();
	}
}

[[nodiscard]] bool RunUnlockDialog() {
	QDialog dialog;
	dialog.setWindowTitle(Tr("CloverGram Vault", "CloverGram Vault — Вход"));
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(
		Tr("Decrypt tdata", "Расшифровка tdata"),
		&dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *sub = new QLabel(
		Tr("This tdata is encrypted by CloverGram Vault (CLV1) and cannot open "
			"in Telegram Desktop or AyuGram. Enter your code to unlock.",
			"Эта tdata зашифрована CloverGram Vault (CLV1) и не открывается "
			"в Telegram Desktop и AyuGram. Введи код для разблокировки."),
		&dialog);
	sub->setObjectName(QString::fromLatin1("vaultSub"));
	sub->setWordWrap(true);
	layout->addWidget(sub);

	auto *codeEdit = new QLineEdit(&dialog);
	codeEdit->setEchoMode(QLineEdit::Password);
	codeEdit->setPlaceholderText(Tr("Vault code / password", "Код / пароль"));
	layout->addWidget(codeEdit);

	auto *showCheck = new QCheckBox(
		Tr("Show code", "Показать код"),
		&dialog);
	layout->addWidget(showCheck);

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *exitBtn = new QPushButton(Tr("Exit", "Выйти"), &dialog);
	auto *unlockBtn = new QPushButton(
		Tr("Unlock", "Разблокировать"),
		&dialog);
	unlockBtn->setObjectName(QString::fromLatin1("vaultPrimary"));
	unlockBtn->setDefault(true);
	btnRow->addWidget(exitBtn);
	btnRow->addStretch();
	btnRow->addWidget(unlockBtn);
	layout->addLayout(btnRow);

	auto attempts = 0;
	auto cooldownLeft = 0;
	auto *timer = new QTimer(&dialog);
	timer->setInterval(1000);

	const auto updateCooldownUi = [&] {
		if (cooldownLeft > 0) {
			unlockBtn->setEnabled(false);
			unlockBtn->setText(
				Tr("Wait %1s", "Жди %1с").arg(cooldownLeft));
		} else {
			unlockBtn->setEnabled(true);
			unlockBtn->setText(Tr("Unlock", "Разблокировать"));
		}
	};

	QObject::connect(timer, &QTimer::timeout, &dialog, [&] {
		if (cooldownLeft > 0) {
			--cooldownLeft;
		}
		if (cooldownLeft <= 0) {
			timer->stop();
		}
		updateCooldownUi();
	});

	QObject::connect(showCheck, &QCheckBox::toggled, &dialog, [=](bool shown) {
		codeEdit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
	});

	QObject::connect(exitBtn, &QPushButton::clicked, &dialog, &QDialog::reject);

	QObject::connect(unlockBtn, &QPushButton::clicked, &dialog, [&] {
		if (cooldownLeft > 0) {
			return;
		}
		auto utf8 = ZeroSafeUtf8(codeEdit->text());
		if (utf8.isEmpty()) {
			errorLabel->setText(Tr("Enter the code.", "Введи код."));
			errorLabel->show();
			return;
		}
		const auto status = clover_vault_unlock(
			reinterpret_cast<const uint8_t*>(utf8.constData()),
			static_cast<size_t>(utf8.size()));
		WipeByteArray(utf8);
		if (status == CLOVER_OK) {
			codeEdit->clear();
			dialog.accept();
			return;
		}
		++attempts;
		codeEdit->selectAll();
		if (status == CLOVER_ERR_WRONG_CODE) {
			errorLabel->setText(Tr(
				"Wrong code. Try again.",
				"Неверный код. Попробуй ещё раз."));
		} else {
			errorLabel->setText(Tr(
				"Failed to read vault (%1).",
				"Ошибка чтения хранилища (%1).").arg(static_cast<int>(status)));
		}
		errorLabel->show();
		const auto waitSec = CooldownSecondsForAttempts(attempts);
		if (waitSec > 0) {
			cooldownLeft = waitSec;
			updateCooldownUi();
			timer->start();
		}
	});

	codeEdit->setFocus();
	return dialog.exec() == QDialog::Accepted;
}

[[nodiscard]] bool RunSetupDialog(QWidget *parent, bool startupPrompt) {
	QDialog dialog(parent);
	dialog.setWindowTitle(
		Tr("CloverGram Vault Setup", "Настройка CloverGram Vault"));
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(
		Tr("Protect tdata with CloverGram Vault", "Защита tdata (CloverGram Vault)"),
		&dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *sub = new QLabel(
		Tr("Encrypts all session files into CLV1 format (ChaCha20-Poly1305 + "
			"PBKDF2 200k). After encryption, stock Telegram Desktop and AyuGram "
			"cannot open this tdata, and moving it to another PC always requires "
			"your code.",
			"Шифрует файлы сессии в формат CLV1 (ChaCha20-Poly1305 + PBKDF2 200k). "
			"После этого обычный Telegram Desktop и AyuGram не откроют эту tdata, "
			"а при переносе на другой ПК всегда потребуется код."),
		&dialog);
	sub->setObjectName(QString::fromLatin1("vaultSub"));
	sub->setWordWrap(true);
	layout->addWidget(sub);

	auto *codeEdit = new QLineEdit(&dialog);
	codeEdit->setEchoMode(QLineEdit::Password);
	codeEdit->setPlaceholderText(
		Tr("New code / password (min 4 chars)", "Новый код / пароль (от 4 символов)"));
	layout->addWidget(codeEdit);

	auto *confirmEdit = new QLineEdit(&dialog);
	confirmEdit->setEchoMode(QLineEdit::Password);
	confirmEdit->setPlaceholderText(
		Tr("Repeat code / password", "Повтори код / пароль"));
	layout->addWidget(confirmEdit);

	auto *rememberCheck = new QCheckBox(
		Tr("Remember unlock on this PC only (still asks after moving tdata)",
			"Запомнить на этом ПК (при переносе всё равно спросит код)"),
		&dialog);
	rememberCheck->setChecked(false);
	layout->addWidget(rememberCheck);

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *cancelBtn = new QPushButton(
		startupPrompt ? Tr("Later", "Позже") : Tr("Cancel", "Отмена"),
		&dialog);
	auto *enableBtn = new QPushButton(
		Tr("Encrypt tdata", "Зашифровать tdata"),
		&dialog);
	enableBtn->setObjectName(QString::fromLatin1("vaultPrimary"));
	enableBtn->setDefault(true);
	btnRow->addWidget(cancelBtn);
	btnRow->addStretch();
	btnRow->addWidget(enableBtn);
	layout->addLayout(btnRow);

	QObject::connect(cancelBtn, &QPushButton::clicked, &dialog, &QDialog::reject);

	QObject::connect(enableBtn, &QPushButton::clicked, &dialog, [&] {
		const auto c1 = codeEdit->text();
		const auto c2 = confirmEdit->text();
		if (c1.size() < kMinCodeLength) {
			errorLabel->setText(Tr(
				"Code must be at least 4 characters.",
				"Код должен быть минимум 4 символа."));
			errorLabel->show();
			return;
		}
		if (c1 != c2) {
			errorLabel->setText(Tr(
				"Codes do not match.",
				"Коды не совпадают."));
			errorLabel->show();
			return;
		}
		auto utf8 = ZeroSafeUtf8(c1);
		auto migrated = size_t(0);
		const auto status = clover_vault_create(
			reinterpret_cast<const uint8_t*>(utf8.constData()),
			static_cast<size_t>(utf8.size()),
			rememberCheck->isChecked() ? 1 : 0,
			&migrated);
		WipeByteArray(utf8);
		if (status != CLOVER_OK) {
			errorLabel->setText(Tr(
				"Failed to create vault (error %1).",
				"Не удалось зашифровать tdata (ошибка %1).")
				.arg(static_cast<int>(status)));
			errorLabel->show();
			return;
		}
		codeEdit->clear();
		confirmEdit->clear();
		QMessageBox::information(
			&dialog,
			Tr("CloverGram Vault", "CloverGram Vault"),
			Tr("tdata encrypted (%1 files converted to CLV1).",
				"tdata зашифрована (переведено файлов в CLV1: %1).")
				.arg(static_cast<qulonglong>(migrated)));
		dialog.accept();
	});

	codeEdit->setFocus();
	return dialog.exec() == QDialog::Accepted;
}

void RunChangeCodeDialog(QWidget *parent) {
	QDialog dialog(parent);
	dialog.setWindowTitle(Tr("Change Vault Code", "Смена кода хранилища"));
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(
		Tr("Change Vault Code", "Смена кода хранилища"),
		&dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *oldEdit = new QLineEdit(&dialog);
	oldEdit->setEchoMode(QLineEdit::Password);
	oldEdit->setPlaceholderText(Tr("Current code", "Текущий код"));
	layout->addWidget(oldEdit);

	auto *newEdit = new QLineEdit(&dialog);
	newEdit->setEchoMode(QLineEdit::Password);
	newEdit->setPlaceholderText(
		Tr("New code (min 4 chars)", "Новый код (от 4 символов)"));
	layout->addWidget(newEdit);

	auto *confirmEdit = new QLineEdit(&dialog);
	confirmEdit->setEchoMode(QLineEdit::Password);
	confirmEdit->setPlaceholderText(
		Tr("Repeat new code", "Повтори новый код"));
	layout->addWidget(confirmEdit);

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	auto *cancelBtn = new QPushButton(Tr("Cancel", "Отмена"), &dialog);
	auto *saveBtn = new QPushButton(Tr("Save", "Сохранить"), &dialog);
	saveBtn->setObjectName(QString::fromLatin1("vaultPrimary"));
	saveBtn->setDefault(true);
	btnRow->addWidget(cancelBtn);
	btnRow->addStretch();
	btnRow->addWidget(saveBtn);
	layout->addLayout(btnRow);

	QObject::connect(cancelBtn, &QPushButton::clicked, &dialog, &QDialog::reject);
	QObject::connect(saveBtn, &QPushButton::clicked, &dialog, [&] {
		if (newEdit->text().size() < kMinCodeLength) {
			errorLabel->setText(Tr(
				"New code must be at least 4 characters.",
				"Новый код должен быть минимум 4 символа."));
			errorLabel->show();
			return;
		}
		if (newEdit->text() != confirmEdit->text()) {
			errorLabel->setText(Tr(
				"New codes do not match.",
				"Новые коды не совпадают."));
			errorLabel->show();
			return;
		}
		auto oldBytes = ZeroSafeUtf8(oldEdit->text());
		auto newBytes = ZeroSafeUtf8(newEdit->text());
		const auto status = clover_vault_change_code(
			reinterpret_cast<const uint8_t*>(oldBytes.constData()),
			static_cast<size_t>(oldBytes.size()),
			reinterpret_cast<const uint8_t*>(newBytes.constData()),
			static_cast<size_t>(newBytes.size()));
		WipeByteArray(oldBytes);
		WipeByteArray(newBytes);
		if (status == CLOVER_OK) {
			QMessageBox::information(
				&dialog,
				Tr("CloverGram Vault", "CloverGram Vault"),
				Tr("Vault code updated.", "Код хранилища обновлён."));
			dialog.accept();
			return;
		}
		errorLabel->setText(status == CLOVER_ERR_WRONG_CODE
			? Tr("Current code is wrong.", "Текущий код неверен.")
			: Tr("Failed to update code (%1).", "Ошибка смены кода (%1).")
				.arg(static_cast<int>(status)));
		errorLabel->show();
	});

	oldEdit->setFocus();
	dialog.exec();
}

} // namespace

void EnsureInitialized() {
	static std::mutex initMutex;
	static QString initializedDir;
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return;
	}
	const auto dir = working + u"tdata"_q;
	const auto lock = std::lock_guard(initMutex);
	if (initializedDir == dir) {
		return;
	}
	const auto utf8 = dir.toUtf8();
	if (clover_init_store(utf8.constData()) == CLOVER_OK) {
		initializedDir = dir;
	}
}

bool Exists() {
	EnsureInitialized();
	return clover_vault_exists() != 0;
}

bool IsUnlocked() {
	EnsureInitialized();
	return clover_vault_is_unlocked() != 0;
}

bool SealPayload(
		qint32 version,
		const QByteArray &plain,
		QByteArray &outSealed) {
	EnsureInitialized();
	if (plain.size() < 0) {
		return false;
	}
	const auto plainLen = static_cast<size_t>(plain.size());
	outSealed.resize(static_cast<qsizetype>(plainLen + kClvOverhead));
	auto outLen = size_t(0);
	const auto status = clover_vault_seal_tdf_payload(
		static_cast<int32_t>(version),
		plain.isEmpty()
			? nullptr
			: reinterpret_cast<const uint8_t*>(plain.constData()),
		plainLen,
		reinterpret_cast<uint8_t*>(outSealed.data()),
		static_cast<size_t>(outSealed.size()),
		&outLen);
	if (status != CLOVER_OK) {
		outSealed.clear();
		return false;
	}
	outSealed.resize(static_cast<qsizetype>(outLen));
	return true;
}

bool OpenPayload(
		qint32 version,
		const QByteArray &sealed,
		QByteArray &outPlain) {
	EnsureInitialized();
	if (sealed.size() < static_cast<qsizetype>(kClvOverhead)) {
		return false;
	}
	const auto sealedLen = static_cast<size_t>(sealed.size());
	outPlain.resize(static_cast<qsizetype>(sealedLen - kClvOverhead));
	auto outLen = size_t(0);
	const auto status = clover_vault_open_clv_payload(
		static_cast<int32_t>(version),
		reinterpret_cast<const uint8_t*>(sealed.constData()),
		sealedLen,
		outPlain.isEmpty()
			? nullptr
			: reinterpret_cast<uint8_t*>(outPlain.data()),
		static_cast<size_t>(outPlain.size()),
		&outLen);
	if (status != CLOVER_OK) {
		outPlain.clear();
		return false;
	}
	outPlain.resize(static_cast<qsizetype>(outLen));
	return true;
}

bool EnsureUnlockedOnStartup() {
	EnsureInitialized();
	if (clover_vault_exists() != 0) {
		if (clover_vault_try_auto_unlock() == CLOVER_OK) {
			return true;
		}
		return RunUnlockDialog();
	}
	if (clover_vault_has_legacy_tdf() != 0) {
		(void)RunSetupDialog(nullptr, true);
	}
	return true;
}

void ShowVaultSettingsDialog(const std::function<void()> &onRestart) {
	EnsureInitialized();
	if (clover_vault_exists() == 0) {
		(void)RunSetupDialog(nullptr, false);
		return;
	}

	QDialog dialog;
	dialog.setWindowTitle(
		Tr("CloverGram Vault (tdata)", "CloverGram Vault (tdata)"));
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(
		Tr("tdata Vault", "Шифрование tdata"),
		&dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *badge = new QLabel(
		Tr("Protected · CLV1 (ChaCha20-Poly1305 + PBKDF2 200k)",
			"Защищено · CLV1 (ChaCha20-Poly1305 + PBKDF2 200k)"),
		&dialog);
	badge->setObjectName(QString::fromLatin1("vaultOk"));
	layout->addWidget(badge);

	auto *sub = new QLabel(
		Tr("Plain Telegram Desktop and AyuGram cannot read this tdata. "
			"When moved to another PC, CloverGram always asks for your code. "
			"Uncheck 'Remember on this PC' to require the code on every launch here.",
			"Обычный Telegram Desktop и AyuGram не могут прочитать эту tdata. "
			"При переносе на другой ПК CloverGram всегда запросит код. "
			"Сними галочку 'Запомнить на этом ПК', чтобы код спрашивался при каждом запуске."),
		&dialog);
	sub->setObjectName(QString::fromLatin1("vaultSub"));
	sub->setWordWrap(true);
	layout->addWidget(sub);

	auto *rememberCheck = new QCheckBox(
		Tr("Remember unlock on this PC (Windows DPAPI)",
			"Запомнить на этом ПК (Windows DPAPI)"),
		&dialog);
	rememberCheck->setChecked(clover_vault_get_remember_local() != 0);
	layout->addWidget(rememberCheck);

	auto *errLabel = new QLabel(&dialog);
	errLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errLabel->setWordWrap(true);
	errLabel->hide();
	layout->addWidget(errLabel);

	QObject::connect(
		rememberCheck,
		&QCheckBox::toggled,
		&dialog,
		[&](bool checked) {
			const auto status = clover_vault_set_remember_local(checked ? 1 : 0);
			if (status != CLOVER_OK) {
				errLabel->setText(Tr(
					"Failed to update setting (%1).",
					"Не удалось сохранить настройку (%1).")
					.arg(static_cast<int>(status)));
				errLabel->show();
			} else {
				errLabel->hide();
			}
		});

	auto *changeBtn = new QPushButton(
		Tr("Change code / password", "Сменить код / пароль"),
		&dialog);
	layout->addWidget(changeBtn);
	QObject::connect(changeBtn, &QPushButton::clicked, &dialog, [&] {
		RunChangeCodeDialog(&dialog);
	});

	auto *lockBtn = new QPushButton(
		Tr("Lock and restart now", "Заблокировать и перезапустить"),
		&dialog);
	lockBtn->setObjectName(QString::fromLatin1("vaultPrimary"));
	layout->addWidget(lockBtn);
	QObject::connect(lockBtn, &QPushButton::clicked, &dialog, [&] {
		clover_vault_lock();
		dialog.accept();
		if (onRestart) {
			onRestart();
		}
	});

	auto *closeBtn = new QPushButton(Tr("Close", "Закрыть"), &dialog);
	layout->addWidget(closeBtn);
	QObject::connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::reject);

	dialog.exec();
}

} // namespace HoursGram::Vault
