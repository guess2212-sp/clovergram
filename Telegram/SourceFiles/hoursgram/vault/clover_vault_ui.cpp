/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/vault/clover_vault_ui.h"

#include "clover_filters.h"
#include "settings.h"
#include "settings/settings_common.h"
#include "ui/layers/generic_box.h"
#include "ui/layers/show.h"
#include "ui/vertical_list.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/input_field.h"
#include "ui/widgets/fields/password_input.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"

#include "styles/style_layers.h"
#include "styles/style_settings.h"
#include "styles/style_widgets.h"

#include <QtCore/QFile>
#include <QtCore/QString>
#include <QtCore/QTimer>
#include <QtGui/QColor>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QDialog>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QVBoxLayout>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>

namespace HoursGram::Vault {
namespace {

constexpr auto kMinCodeLength = 4;
constexpr auto kClvOverhead = size_t(12 + 16);

void ApplyDarkStyle(QDialog &dialog) {
	dialog.setStyleSheet(QString::fromLatin1(
		"QDialog { background-color: #1c1c1e; color: #e5e5e7; }"
		"QLabel { color: #e5e5e7; font-size: 13px; }"
		"QLabel#vaultTitle { font-size: 16px; font-weight: 600; color: #f2f2f4; }"
		"QLabel#vaultSub { color: #8e8e93; font-size: 12px; }"
		"QLabel#vaultErr { color: #ff6b6b; font-size: 12px; }"
		"QLineEdit { background-color: #242426; color: #f2f2f4; "
		"border: 1px solid #343438; border-radius: 6px; padding: 8px 10px; "
		"font-size: 13px; }"
		"QLineEdit:focus { border: 1px solid #5a5a60; }"
		"QCheckBox { color: #c7c7cc; font-size: 12px; spacing: 8px; }"
		"QCheckBox::indicator { width: 14px; height: 14px; border-radius: 3px; "
		"border: 1px solid #48484e; background-color: #242426; }"
		"QCheckBox::indicator:checked { background-color: #8e8e93; "
		"border: 1px solid #a1a1a6; }"
		"QPushButton { background-color: #2c2c2e; color: #e5e5e7; "
		"border: 1px solid #3a3a3e; border-radius: 6px; padding: 8px 14px; "
		"font-size: 13px; }"
		"QPushButton:hover { background-color: #36363a; }"
		"QPushButton:pressed { background-color: #242426; }"
		"QPushButton:disabled { color: #6c6c72; background-color: #222224; "
		"border: 1px solid #2e2e32; }"));
	dialog.setMinimumWidth(340);
	dialog.setModal(true);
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

[[nodiscard]] bool ReadKeyfileBytes(
		const QString &path,
		QByteArray &outBytes,
		QString &outError) {
	outBytes.clear();
	const auto trimmed = path.trimmed();
	if (trimmed.isEmpty()) {
		return true;
	}
	QFile f(trimmed);
	if (!f.open(QIODevice::ReadOnly)) {
		outError = u"Cannot read keyfile."_q;
		return false;
	}
	if (f.size() <= 0 || f.size() > 16 * 1024 * 1024) {
		outError = u"Invalid keyfile size."_q;
		return false;
	}
	outBytes = f.readAll();
	return !outBytes.isEmpty();
}

[[nodiscard]] QString GenerateNewKeyfile(QWidget *parent) {
	const auto path = QFileDialog::getSaveFileName(
		parent,
		u"Save keyfile"_q,
		u"clovergram.ckey"_q,
		u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
	if (path.isEmpty()) {
		return QString();
	}
	QByteArray randomData(64, Qt::Uninitialized);
	const auto st = clover_vault_generate_keyfile(
		reinterpret_cast<uint8_t*>(randomData.data()),
		static_cast<size_t>(randomData.size()));
	if (st != CLOVER_OK) {
		WipeByteArray(randomData);
		return QString();
	}
	QFile f(path);
	const auto ok = f.open(QIODevice::WriteOnly | QIODevice::Truncate)
		&& (f.write(randomData) == randomData.size());
	WipeByteArray(randomData);
	return ok ? path : QString();
}

[[nodiscard]] bool RunUnlockDialog() {
	QDialog dialog;
	dialog.setWindowTitle(u"CloverGram"_q);
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"Enter password to decrypt tdata"_q, &dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *codeEdit = new QLineEdit(&dialog);
	codeEdit->setEchoMode(QLineEdit::Password);
	codeEdit->setPlaceholderText(u"Password"_q);
	layout->addWidget(codeEdit);

	const auto needsKeyfile = (clover_vault_requires_keyfile() != 0);
	QLineEdit *keyfileEdit = nullptr;
	if (needsKeyfile) {
		auto *kfRow = new QHBoxLayout();
		kfRow->setSpacing(6);
		keyfileEdit = new QLineEdit(&dialog);
		keyfileEdit->setPlaceholderText(u"Keyfile path"_q);
		auto *browseBtn = new QPushButton(u"Browse"_q, &dialog);
		kfRow->addWidget(keyfileEdit);
		kfRow->addWidget(browseBtn);
		layout->addLayout(kfRow);
		QObject::connect(browseBtn, &QPushButton::clicked, &dialog, [&] {
			const auto picked = QFileDialog::getOpenFileName(
				&dialog,
				u"Select keyfile"_q,
				QString(),
				u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
			if (!picked.isEmpty()) {
				keyfileEdit->setText(picked);
			}
		});
	}

	auto *showCheck = new QCheckBox(u"Show password"_q, &dialog);
	layout->addWidget(showCheck);

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *exitBtn = new QPushButton(u"Exit"_q, &dialog);
	auto *unlockBtn = new QPushButton(u"Unlock"_q, &dialog);
	unlockBtn->setDefault(true);
	btnRow->addWidget(exitBtn);
	btnRow->addStretch();
	btnRow->addWidget(unlockBtn);
	layout->addLayout(btnRow);

	auto cooldownLeft = static_cast<int>(clover_vault_lockout_remaining_secs());
	auto *timer = new QTimer(&dialog);
	timer->setInterval(1000);

	const auto updateCooldownUi = [&] {
		if (cooldownLeft > 0) {
			unlockBtn->setEnabled(false);
			unlockBtn->setText(u"Wait %1s"_q.arg(cooldownLeft));
		} else {
			unlockBtn->setEnabled(true);
			unlockBtn->setText(u"Unlock"_q);
		}
	};

	QObject::connect(timer, &QTimer::timeout, &dialog, [&] {
		cooldownLeft = static_cast<int>(clover_vault_lockout_remaining_secs());
		if (cooldownLeft <= 0) {
			timer->stop();
		}
		updateCooldownUi();
	});

	if (cooldownLeft > 0) {
		updateCooldownUi();
		timer->start();
	}

	QObject::connect(showCheck, &QCheckBox::toggled, &dialog, [=](bool shown) {
		codeEdit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
	});

	QObject::connect(exitBtn, &QPushButton::clicked, &dialog, &QDialog::reject);

	QObject::connect(unlockBtn, &QPushButton::clicked, &dialog, [&] {
		cooldownLeft = static_cast<int>(clover_vault_lockout_remaining_secs());
		if (cooldownLeft > 0) {
			updateCooldownUi();
			timer->start();
			return;
		}
		auto utf8 = codeEdit->text().toUtf8();
		if (utf8.isEmpty()) {
			errorLabel->setText(u"Enter password."_q);
			errorLabel->show();
			return;
		}
		QByteArray kfBytes;
		if (needsKeyfile) {
			QString kfErr;
			if (!keyfileEdit || keyfileEdit->text().trimmed().isEmpty()) {
				WipeByteArray(utf8);
				errorLabel->setText(u"Keyfile required."_q);
				errorLabel->show();
				return;
			}
			if (!ReadKeyfileBytes(keyfileEdit->text(), kfBytes, kfErr)) {
				WipeByteArray(utf8);
				errorLabel->setText(kfErr);
				errorLabel->show();
				return;
			}
		}
		const auto status = clover_vault_unlock_v2(
			reinterpret_cast<const uint8_t*>(utf8.constData()),
			static_cast<size_t>(utf8.size()),
			kfBytes.isEmpty()
				? nullptr
				: reinterpret_cast<const uint8_t*>(kfBytes.constData()),
			static_cast<size_t>(kfBytes.size()));
		WipeByteArray(utf8);
		WipeByteArray(kfBytes);
		if (status == CLOVER_OK) {
			codeEdit->clear();
			dialog.accept();
			return;
		}
		if (status == CLOVER_ERR_KEYFILE_REQUIRED) {
			errorLabel->setText(u"Keyfile required."_q);
			errorLabel->show();
			return;
		}
		codeEdit->selectAll();
		if (status == CLOVER_ERR_WRONG_CODE) {
			errorLabel->setText(needsKeyfile
				? u"Wrong password or keyfile."_q
				: u"Wrong password."_q);
		} else if (status == CLOVER_ERR_RATE_LIMITED) {
			errorLabel->setText(u"Too many attempts."_q);
		} else {
			errorLabel->setText(
				u"Vault error (%1)."_q.arg(static_cast<int>(status)));
		}
		errorLabel->show();
		cooldownLeft = static_cast<int>(clover_vault_lockout_remaining_secs());
		if (cooldownLeft > 0) {
			updateCooldownUi();
			timer->start();
		}
	});

	codeEdit->setFocus();
	return dialog.exec() == QDialog::Accepted;
}

[[nodiscard]] bool RunSetupDialog(QWidget *parent, bool startupPrompt) {
	QDialog dialog(parent);
	dialog.setWindowTitle(u"CloverGram"_q);
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"Set password for tdata"_q, &dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *codeEdit = new QLineEdit(&dialog);
	codeEdit->setEchoMode(QLineEdit::Password);
	codeEdit->setPlaceholderText(u"Password"_q);
	layout->addWidget(codeEdit);

	auto *confirmEdit = new QLineEdit(&dialog);
	confirmEdit->setEchoMode(QLineEdit::Password);
	confirmEdit->setPlaceholderText(u"Repeat password"_q);
	layout->addWidget(confirmEdit);

	auto *kfRow = new QHBoxLayout();
	kfRow->setSpacing(6);
	auto *keyfileEdit = new QLineEdit(&dialog);
	keyfileEdit->setPlaceholderText(u"Optional keyfile"_q);
	auto *newKfBtn = new QPushButton(u"New"_q, &dialog);
	auto *browseKfBtn = new QPushButton(u"Browse"_q, &dialog);
	kfRow->addWidget(keyfileEdit);
	kfRow->addWidget(newKfBtn);
	kfRow->addWidget(browseKfBtn);
	layout->addLayout(kfRow);

	auto *rememberCheck = new QCheckBox(u"Remember on this PC"_q, &dialog);
	rememberCheck->setChecked(false);
	layout->addWidget(rememberCheck);

	QObject::connect(newKfBtn, &QPushButton::clicked, &dialog, [&] {
		const auto created = GenerateNewKeyfile(&dialog);
		if (!created.isEmpty()) {
			keyfileEdit->setText(created);
			rememberCheck->setChecked(false);
			rememberCheck->setEnabled(false);
		}
	});
	QObject::connect(browseKfBtn, &QPushButton::clicked, &dialog, [&] {
		const auto picked = QFileDialog::getOpenFileName(
			&dialog,
			u"Select keyfile"_q,
			QString(),
			u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
		if (!picked.isEmpty()) {
			keyfileEdit->setText(picked);
			rememberCheck->setChecked(false);
			rememberCheck->setEnabled(false);
		}
	});
	QObject::connect(keyfileEdit, &QLineEdit::textChanged, &dialog, [&](const QString &t) {
		const auto hasKf = !t.trimmed().isEmpty();
		if (hasKf) {
			rememberCheck->setChecked(false);
		}
		rememberCheck->setEnabled(!hasKf);
	});

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *cancelBtn = new QPushButton(
		startupPrompt ? u"Later"_q : u"Cancel"_q,
		&dialog);
	auto *enableBtn = new QPushButton(u"Encrypt"_q, &dialog);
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
			errorLabel->setText(u"Min 4 characters."_q);
			errorLabel->show();
			return;
		}
		if (c1 != c2) {
			errorLabel->setText(u"Passwords do not match."_q);
			errorLabel->show();
			return;
		}
		QByteArray kfBytes;
		QString kfErr;
		if (!ReadKeyfileBytes(keyfileEdit->text(), kfBytes, kfErr)) {
			errorLabel->setText(kfErr);
			errorLabel->show();
			return;
		}
		auto utf8 = c1.toUtf8();
		auto migrated = size_t(0);
		const auto status = clover_vault_create_v2(
			reinterpret_cast<const uint8_t*>(utf8.constData()),
			static_cast<size_t>(utf8.size()),
			kfBytes.isEmpty()
				? nullptr
				: reinterpret_cast<const uint8_t*>(kfBytes.constData()),
			static_cast<size_t>(kfBytes.size()),
			rememberCheck->isChecked() ? 1 : 0,
			&migrated);
		WipeByteArray(utf8);
		WipeByteArray(kfBytes);
		if (status != CLOVER_OK) {
			errorLabel->setText(
				u"Failed (%1)."_q.arg(static_cast<int>(status)));
			errorLabel->show();
			return;
		}
		codeEdit->clear();
		confirmEdit->clear();
		dialog.accept();
	});

	codeEdit->setFocus();
	return dialog.exec() == QDialog::Accepted;
}

void RunChangeCodeDialog(QWidget *parent) {
	QDialog dialog(parent);
	dialog.setWindowTitle(u"CloverGram"_q);
	ApplyDarkStyle(dialog);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"Change password / keyfile"_q, &dialog);
	title->setObjectName(QString::fromLatin1("vaultTitle"));
	layout->addWidget(title);

	auto *oldEdit = new QLineEdit(&dialog);
	oldEdit->setEchoMode(QLineEdit::Password);
	oldEdit->setPlaceholderText(u"Current password"_q);
	layout->addWidget(oldEdit);

	const auto hadKeyfile = (clover_vault_requires_keyfile() != 0);
	QLineEdit *oldKfEdit = nullptr;
	if (hadKeyfile) {
		auto *oldKfRow = new QHBoxLayout();
		oldKfRow->setSpacing(6);
		oldKfEdit = new QLineEdit(&dialog);
		oldKfEdit->setPlaceholderText(u"Current keyfile"_q);
		auto *browseOldBtn = new QPushButton(u"Browse"_q, &dialog);
		oldKfRow->addWidget(oldKfEdit);
		oldKfRow->addWidget(browseOldBtn);
		layout->addLayout(oldKfRow);
		QObject::connect(browseOldBtn, &QPushButton::clicked, &dialog, [&] {
			const auto picked = QFileDialog::getOpenFileName(
				&dialog,
				u"Select current keyfile"_q,
				QString(),
				u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
			if (!picked.isEmpty()) {
				oldKfEdit->setText(picked);
			}
		});
	}

	auto *newEdit = new QLineEdit(&dialog);
	newEdit->setEchoMode(QLineEdit::Password);
	newEdit->setPlaceholderText(u"New password"_q);
	layout->addWidget(newEdit);

	auto *confirmEdit = new QLineEdit(&dialog);
	confirmEdit->setEchoMode(QLineEdit::Password);
	confirmEdit->setPlaceholderText(u"Repeat new password"_q);
	layout->addWidget(confirmEdit);

	auto *newKfRow = new QHBoxLayout();
	newKfRow->setSpacing(6);
	auto *newKfEdit = new QLineEdit(&dialog);
	newKfEdit->setPlaceholderText(u"New keyfile (optional)"_q);
	auto *genKfBtn = new QPushButton(u"New"_q, &dialog);
	auto *browseNewBtn = new QPushButton(u"Browse"_q, &dialog);
	newKfRow->addWidget(newKfEdit);
	newKfRow->addWidget(genKfBtn);
	newKfRow->addWidget(browseNewBtn);
	layout->addLayout(newKfRow);
	QObject::connect(genKfBtn, &QPushButton::clicked, &dialog, [&] {
		const auto created = GenerateNewKeyfile(&dialog);
		if (!created.isEmpty()) {
			newKfEdit->setText(created);
		}
	});
	QObject::connect(browseNewBtn, &QPushButton::clicked, &dialog, [&] {
		const auto picked = QFileDialog::getOpenFileName(
			&dialog,
			u"Select new keyfile"_q,
			QString(),
			u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
		if (!picked.isEmpty()) {
			newKfEdit->setText(picked);
		}
	});

	auto *errorLabel = new QLabel(&dialog);
	errorLabel->setObjectName(QString::fromLatin1("vaultErr"));
	errorLabel->setWordWrap(true);
	errorLabel->hide();
	layout->addWidget(errorLabel);

	auto *btnRow = new QHBoxLayout();
	auto *cancelBtn = new QPushButton(u"Cancel"_q, &dialog);
	auto *saveBtn = new QPushButton(u"Save"_q, &dialog);
	saveBtn->setDefault(true);
	btnRow->addWidget(cancelBtn);
	btnRow->addStretch();
	btnRow->addWidget(saveBtn);
	layout->addLayout(btnRow);

	QObject::connect(cancelBtn, &QPushButton::clicked, &dialog, &QDialog::reject);
	QObject::connect(saveBtn, &QPushButton::clicked, &dialog, [&] {
		if (newEdit->text().size() < kMinCodeLength) {
			errorLabel->setText(u"Min 4 characters."_q);
			errorLabel->show();
			return;
		}
		if (newEdit->text() != confirmEdit->text()) {
			errorLabel->setText(u"Passwords do not match."_q);
			errorLabel->show();
			return;
		}
		QByteArray oldKfBytes;
		QByteArray newKfBytes;
		QString kfErr;
		if (hadKeyfile) {
			if (!oldKfEdit || oldKfEdit->text().trimmed().isEmpty()) {
				errorLabel->setText(u"Current keyfile required."_q);
				errorLabel->show();
				return;
			}
			if (!ReadKeyfileBytes(oldKfEdit->text(), oldKfBytes, kfErr)) {
				errorLabel->setText(kfErr);
				errorLabel->show();
				return;
			}
		}
		if (!ReadKeyfileBytes(newKfEdit->text(), newKfBytes, kfErr)) {
			WipeByteArray(oldKfBytes);
			errorLabel->setText(kfErr);
			errorLabel->show();
			return;
		}
		auto oldBytes = oldEdit->text().toUtf8();
		auto newBytes = newEdit->text().toUtf8();
		const auto status = clover_vault_change_code_v2(
			reinterpret_cast<const uint8_t*>(oldBytes.constData()),
			static_cast<size_t>(oldBytes.size()),
			oldKfBytes.isEmpty()
				? nullptr
				: reinterpret_cast<const uint8_t*>(oldKfBytes.constData()),
			static_cast<size_t>(oldKfBytes.size()),
			reinterpret_cast<const uint8_t*>(newBytes.constData()),
			static_cast<size_t>(newBytes.size()),
			newKfBytes.isEmpty()
				? nullptr
				: reinterpret_cast<const uint8_t*>(newKfBytes.constData()),
			static_cast<size_t>(newKfBytes.size()));
		WipeByteArray(oldBytes);
		WipeByteArray(newBytes);
		WipeByteArray(oldKfBytes);
		WipeByteArray(newKfBytes);
		if (status == CLOVER_OK) {
			dialog.accept();
			return;
		}
		if (status == CLOVER_ERR_KEYFILE_REQUIRED) {
			errorLabel->setText(u"Current keyfile required."_q);
		} else if (status == CLOVER_ERR_RATE_LIMITED) {
			errorLabel->setText(u"Too many attempts."_q);
		} else {
			errorLabel->setText(status == CLOVER_ERR_WRONG_CODE
				? u"Wrong password or keyfile."_q
				: u"Failed (%1)."_q.arg(static_cast<int>(status)));
		}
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

void ShowErrorLabel(not_null<Ui::FlatLabel*> label, const QString &text) {
	label->setTextColorOverride(QColor(0xff, 0x6b, 0x6b));
	label->setText(text);
	label->show();
}

[[nodiscard]] not_null<Ui::PasswordInput*> AddPasswordRow(
		not_null<Ui::VerticalLayout*> content,
		rpl::producer<QString> placeholder,
		const QString &value = QString()) {
	const auto wrap = content->add(
		object_ptr<Ui::RpWidget>(content),
		st::boxRowPadding);
	auto *field = new Ui::PasswordInput(
		wrap,
		st::defaultInputField,
		std::move(placeholder),
		value);
	const auto initialWidth = std::max(
		120,
		st::boxWidth - st::boxRowPadding.left() - st::boxRowPadding.right());
	field->resizeToWidth(initialWidth);
	wrap->resize(initialWidth, field->height());
	wrap->widthValue(
	) | rpl::on_next([=](int width) {
		if (width > 0) {
			field->resizeToWidth(width);
			field->moveToLeft(0, 0);
		}
	}, field->lifetime());
	field->heightValue(
	) | rpl::on_next([=](int h) {
		if (wrap->height() != h) {
			wrap->resize(wrap->width(), h);
		}
	}, wrap->lifetime());
	return field;
}

void ShowSetupBox(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box([](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Set password for tdata"_q));
		const auto content = box->verticalLayout();

		const auto codeEdit = AddPasswordRow(
			content,
			rpl::single(u"Password"_q));
		const auto confirmEdit = AddPasswordRow(
			content,
			rpl::single(u"Repeat password"_q));
		const auto keyfileEdit = content->add(
			object_ptr<Ui::InputField>(
				content,
				st::defaultInputField,
				rpl::single(u"Optional keyfile path"_q)),
			st::boxRowPadding);

		Ui::AddSkip(content);
		const auto newKfBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"New keyfile..."_q),
			st::settingsButtonNoIcon);
		const auto browseKfBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Browse keyfile..."_q),
			st::settingsButtonNoIcon);

		const auto rememberStream = std::make_shared<rpl::event_stream<bool>>();
		const auto rememberToggle = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Remember on this PC"_q),
			st::settingsButtonNoIcon
		)->toggleOn(
			rpl::single(false) | rpl::then(rememberStream->events()));

		const auto syncRememberState = [=] {
			const auto hasKf = !keyfileEdit->getLastText().trimmed().isEmpty();
			if (hasKf) {
				rememberStream->fire(false);
			}
			rememberToggle->setDisabled(hasKf);
		};

		newKfBtn->setClickedCallback([=] {
			const auto created = GenerateNewKeyfile(box.get());
			if (!created.isEmpty()) {
				keyfileEdit->setText(created);
				syncRememberState();
			}
		});
		browseKfBtn->setClickedCallback([=] {
			const auto picked = QFileDialog::getOpenFileName(
				box.get(),
				u"Select keyfile"_q,
				QString(),
				u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
			if (!picked.isEmpty()) {
				keyfileEdit->setText(picked);
				syncRememberState();
			}
		});
		keyfileEdit->changes(
		) | rpl::on_next(syncRememberState, keyfileEdit->lifetime());

		const auto errorLabel = content->add(
			object_ptr<Ui::FlatLabel>(content, QString(), st::boxLabel),
			st::boxRowPadding);
		errorLabel->hide();

		box->setFocusCallback([=] { codeEdit->setFocusFast(); });
		box->addLeftButton(rpl::single(u"Cancel"_q), [=] {
			box->closeBox();
		});
		box->addButton(rpl::single(u"Encrypt"_q), [=] {
			const auto c1 = codeEdit->getLastText();
			const auto c2 = confirmEdit->getLastText();
			if (c1.size() < kMinCodeLength) {
				ShowErrorLabel(errorLabel, u"Min 4 characters."_q);
				return;
			}
			if (c1 != c2) {
				ShowErrorLabel(errorLabel, u"Passwords do not match."_q);
				return;
			}
			QByteArray kfBytes;
			QString kfErr;
			if (!ReadKeyfileBytes(keyfileEdit->getLastText(), kfBytes, kfErr)) {
				ShowErrorLabel(errorLabel, kfErr);
				return;
			}
			auto utf8 = c1.toUtf8();
			auto migrated = size_t(0);
			const auto status = clover_vault_create_v2(
				reinterpret_cast<const uint8_t*>(utf8.constData()),
				static_cast<size_t>(utf8.size()),
				kfBytes.isEmpty()
					? nullptr
					: reinterpret_cast<const uint8_t*>(kfBytes.constData()),
				static_cast<size_t>(kfBytes.size()),
				rememberToggle->toggled() ? 1 : 0,
				&migrated);
			WipeByteArray(utf8);
			WipeByteArray(kfBytes);
			if (status != CLOVER_OK) {
				ShowErrorLabel(
					errorLabel,
					u"Failed (%1)."_q.arg(static_cast<int>(status)));
				return;
			}
			codeEdit->clear();
			confirmEdit->clear();
			box->closeBox();
		});
	}));
}

void ShowChangeCodeBox(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box([](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Change password / keyfile"_q));
		const auto content = box->verticalLayout();

		const auto oldEdit = AddPasswordRow(
			content,
			rpl::single(u"Current password"_q));

		const auto hadKeyfile = (clover_vault_requires_keyfile() != 0);
		Ui::InputField *oldKfEdit = nullptr;
		if (hadKeyfile) {
			oldKfEdit = content->add(
				object_ptr<Ui::InputField>(
					content,
					st::defaultInputField,
					rpl::single(u"Current keyfile path"_q)),
				st::boxRowPadding);
			const auto browseOldBtn = Settings::AddButtonWithIcon(
				content,
				rpl::single(u"Browse current keyfile..."_q),
				st::settingsButtonNoIcon);
			browseOldBtn->setClickedCallback([=] {
				const auto picked = QFileDialog::getOpenFileName(
					box.get(),
					u"Select current keyfile"_q,
					QString(),
					u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
				if (!picked.isEmpty()) {
					oldKfEdit->setText(picked);
				}
			});
		}

		const auto newEdit = AddPasswordRow(
			content,
			rpl::single(u"New password"_q));
		const auto confirmEdit = AddPasswordRow(
			content,
			rpl::single(u"Repeat new password"_q));
		const auto newKfEdit = content->add(
			object_ptr<Ui::InputField>(
				content,
				st::defaultInputField,
				rpl::single(u"New keyfile (optional)"_q)),
			st::boxRowPadding);

		Ui::AddSkip(content);
		const auto genKfBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"New keyfile..."_q),
			st::settingsButtonNoIcon);
		const auto browseNewBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Browse keyfile..."_q),
			st::settingsButtonNoIcon);

		genKfBtn->setClickedCallback([=] {
			const auto created = GenerateNewKeyfile(box.get());
			if (!created.isEmpty()) {
				newKfEdit->setText(created);
			}
		});
		browseNewBtn->setClickedCallback([=] {
			const auto picked = QFileDialog::getOpenFileName(
				box.get(),
				u"Select new keyfile"_q,
				QString(),
				u"CloverGram Keyfile (*.ckey);;All Files (*)"_q);
			if (!picked.isEmpty()) {
				newKfEdit->setText(picked);
			}
		});

		const auto errorLabel = content->add(
			object_ptr<Ui::FlatLabel>(content, QString(), st::boxLabel),
			st::boxRowPadding);
		errorLabel->hide();

		box->setFocusCallback([=] { oldEdit->setFocusFast(); });
		box->addLeftButton(rpl::single(u"Cancel"_q), [=] {
			box->closeBox();
		});
		box->addButton(rpl::single(u"Save"_q), [=] {
			if (newEdit->getLastText().size() < kMinCodeLength) {
				ShowErrorLabel(errorLabel, u"Min 4 characters."_q);
				return;
			}
			if (newEdit->getLastText() != confirmEdit->getLastText()) {
				ShowErrorLabel(errorLabel, u"Passwords do not match."_q);
				return;
			}
			QByteArray oldKfBytes;
			QByteArray newKfBytes;
			QString kfErr;
			if (hadKeyfile) {
				if (!oldKfEdit || oldKfEdit->getLastText().trimmed().isEmpty()) {
					ShowErrorLabel(errorLabel, u"Current keyfile required."_q);
					return;
				}
				if (!ReadKeyfileBytes(oldKfEdit->getLastText(), oldKfBytes, kfErr)) {
					ShowErrorLabel(errorLabel, kfErr);
					return;
				}
			}
			if (!ReadKeyfileBytes(newKfEdit->getLastText(), newKfBytes, kfErr)) {
				WipeByteArray(oldKfBytes);
				ShowErrorLabel(errorLabel, kfErr);
				return;
			}
			auto oldBytes = oldEdit->getLastText().toUtf8();
			auto newBytes = newEdit->getLastText().toUtf8();
			const auto status = clover_vault_change_code_v2(
				reinterpret_cast<const uint8_t*>(oldBytes.constData()),
				static_cast<size_t>(oldBytes.size()),
				oldKfBytes.isEmpty()
					? nullptr
					: reinterpret_cast<const uint8_t*>(oldKfBytes.constData()),
				static_cast<size_t>(oldKfBytes.size()),
				reinterpret_cast<const uint8_t*>(newBytes.constData()),
				static_cast<size_t>(newBytes.size()),
				newKfBytes.isEmpty()
					? nullptr
					: reinterpret_cast<const uint8_t*>(newKfBytes.constData()),
				static_cast<size_t>(newKfBytes.size()));
			WipeByteArray(oldBytes);
			WipeByteArray(newBytes);
			WipeByteArray(oldKfBytes);
			WipeByteArray(newKfBytes);
			if (status == CLOVER_OK) {
				box->closeBox();
				return;
			}
			if (status == CLOVER_ERR_KEYFILE_REQUIRED) {
				ShowErrorLabel(errorLabel, u"Current keyfile required."_q);
			} else if (status == CLOVER_ERR_RATE_LIMITED) {
				ShowErrorLabel(errorLabel, u"Too many attempts."_q);
			} else {
				ShowErrorLabel(
					errorLabel,
					status == CLOVER_ERR_WRONG_CODE
						? u"Wrong password or keyfile."_q
						: u"Failed (%1)."_q.arg(static_cast<int>(status)));
			}
		});
	}));
}

void ShowVaultSettingsDialog(
		std::shared_ptr<Ui::Show> show,
		const std::function<void()> &onRestart) {
	EnsureInitialized();
	if (!show || !show->valid()) {
		return;
	}
	if (clover_vault_exists() == 0) {
		ShowSetupBox(show);
		return;
	}

	show->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"tdata Vault"_q));
		const auto content = box->verticalLayout();

		const auto hasKf = (clover_vault_requires_keyfile() != 0);
		const auto rememberToggle = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Remember on this PC"_q),
			st::settingsButtonNoIcon
		)->toggleOn(rpl::single(clover_vault_get_remember_local() != 0));
		rememberToggle->setDisabled(hasKf);

		const auto changeBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Change password / keyfile"_q),
			st::settingsButtonNoIcon);

		const auto errLabel = content->add(
			object_ptr<Ui::FlatLabel>(content, QString(), st::boxLabel),
			st::boxRowPadding);
		errLabel->hide();

		rememberToggle->toggledChanges(
		) | rpl::on_next([=](bool checked) {
			if (hasKf) {
				return;
			}
			const auto status = clover_vault_set_remember_local(checked ? 1 : 0);
			if (status != CLOVER_OK) {
				ShowErrorLabel(
					errLabel,
					u"Failed (%1)."_q.arg(static_cast<int>(status)));
			} else {
				errLabel->hide();
			}
		}, rememberToggle->lifetime());

		changeBtn->setClickedCallback([=] {
			ShowChangeCodeBox(show);
		});

		Ui::AddSkip(content);

		box->addLeftButton(rpl::single(u"Restart & lock"_q), [=] {
			clover_vault_lock();
			box->closeBox();
			if (onRestart) {
				onRestart();
			}
		});
		box->addButton(rpl::single(u"Close"_q), [=] {
			box->closeBox();
		});
	}));
}

} // namespace HoursGram::Vault
