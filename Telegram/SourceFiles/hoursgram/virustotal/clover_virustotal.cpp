/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/virustotal/clover_virustotal.h"

#include "settings.h"

#include <QtCore/QBuffer>
#include <QtCore/QCryptographicHash>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QPointer>
#include <QtCore/QSaveFile>
#include <QtCore/QStringList>
#include <QtCore/QTimer>
#include <QtCore/QUrl>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>
#include <QtNetwork/QHttpMultiPart>
#include <QtNetwork/QHttpPart>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QDialog>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPlainTextEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStyle>
#include <QtWidgets/QVBoxLayout>

#include <algorithm>
#include <functional>
#include <memory>

namespace HoursGram::VirusTotal {
namespace {

constexpr auto kVtApiBase = "https://www.virustotal.com/api/v3";
constexpr auto kDirectUploadLimit = qint64(32) * 1024 * 1024;
constexpr auto kMaxUploadLimit = qint64(650) * 1024 * 1024;
constexpr auto kPollIntervalMs = 4000;
constexpr auto kMaxPollAttempts = 30;
constexpr auto kHashChunkBytes = qint64(64) * 1024;

void ApplyMonochromeStyle(QDialog &dialog, bool modal) {
	dialog.setStyleSheet(QString::fromLatin1(
		"QDialog { background-color: #1c1c1e; color: #e5e5e7; }"
		"QLabel { color: #e5e5e7; font-size: 13px; }"
		"QLabel#vtTitle { font-size: 16px; font-weight: 600; color: #f2f2f4; }"
		"QLabel#vtSub { color: #8e8e93; font-size: 12px; }"
		"QLabel#vtErr { color: #ff6b6b; font-size: 12px; }"
		"QLineEdit { background-color: #242426; color: #f2f2f4; "
		"border: 1px solid #343438; border-radius: 6px; padding: 8px 10px; "
		"font-size: 13px; }"
		"QLineEdit:focus { border: 1px solid #5a5a60; }"
		"QPlainTextEdit { background-color: #242426; color: #d1d1d6; "
		"border: 1px solid #343438; border-radius: 6px; padding: 8px; "
		"font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px; }"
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
	dialog.setMinimumWidth(400);
	dialog.setModal(modal);
}

[[nodiscard]] QString ConfigPath() {
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return QString();
	}
	return working + u"tdata/clover_vt.json"_q;
}

[[nodiscard]] QString FormatSize(qint64 bytes) {
	if (bytes < 1024) {
		return u"%1 B"_q.arg(bytes);
	}
	if (bytes < 1024 * 1024) {
		return u"%1 KiB"_q.arg(QString::number(bytes / 1024.0, 'f', 1));
	}
	return u"%1 MiB"_q.arg(
		QString::number(bytes / (1024.0 * 1024.0), 'f', 2));
}

[[nodiscard]] QString SanitizeUploadFilename(const QString &name) {
	auto out = name.trimmed();
	if (out.isEmpty()) {
		out = u"file.bin"_q;
	}
	out.replace(QLatin1Char('"'), QLatin1Char('_'));
	out.replace(QLatin1Char('\r'), QLatin1Char('_'));
	out.replace(QLatin1Char('\n'), QLatin1Char('_'));
	out.replace(QLatin1Char('/'), QLatin1Char('_'));
	out.replace(QLatin1Char('\\'), QLatin1Char('_'));
	return out;
}

[[nodiscard]] QString ComputeFileSha256(const QString &path, qint64 &outSize) {
	outSize = -1;
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly)) {
		return QString();
	}
	outSize = f.size();
	QCryptographicHash hasher(QCryptographicHash::Sha256);
	QByteArray chunk;
	chunk.resize(kHashChunkBytes);
	while (!f.atEnd()) {
		const auto read = f.read(chunk.data(), kHashChunkBytes);
		if (read < 0) {
			return QString();
		}
		if (read > 0) {
			hasher.addData(QByteArrayView(chunk.constData(), read));
		}
	}
	return QString::fromLatin1(hasher.result().toHex());
}

[[nodiscard]] QString ComputeBytesSha256(const QByteArray &bytes) {
	return QString::fromLatin1(
		QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

[[nodiscard]] QNetworkRequest MakeVtRequest(
		const QString &url,
		const QString &apiKey) {
	QNetworkRequest req{ QUrl(url) };
	req.setRawHeader("x-apikey", apiKey.toUtf8());
	req.setRawHeader("Accept", "application/json");
	req.setHeader(QNetworkRequest::UserAgentHeader, u"CloverGram"_q);
	return req;
}

struct ScanSummary {
	int malicious = 0;
	int suspicious = 0;
	int undetected = 0;
	int harmless = 0;
	int total = 0;
	QStringList flagged;
};

[[nodiscard]] ScanSummary ParseReport(
		const QJsonObject &stats,
		const QJsonObject &results) {
	ScanSummary out;
	out.malicious = stats.value(u"malicious"_q).toInt();
	out.suspicious = stats.value(u"suspicious"_q).toInt();
	out.undetected = stats.value(u"undetected"_q).toInt();
	out.harmless = stats.value(u"harmless"_q).toInt();
	out.total = out.malicious + out.suspicious + out.undetected + out.harmless;

	for (auto it = results.constBegin(); it != results.constEnd(); ++it) {
		const auto obj = it.value().toObject();
		const auto cat = obj.value(u"category"_q).toString();
		if (cat == u"malicious"_q || cat == u"suspicious"_q) {
			const auto label = obj.value(u"result"_q).toString();
			const auto line = label.isEmpty()
				? u"%1: %2"_q.arg(it.key(), cat)
				: u"%1: %2"_q.arg(it.key(), label);
			out.flagged.push_back(line);
		}
	}
	std::sort(out.flagged.begin(), out.flagged.end(), [](const QString &a, const QString &b) {
		return a.compare(b, Qt::CaseInsensitive) < 0;
	});
	return out;
}

[[nodiscard]] QString DescribeHttpError(
		int statusCode,
		const QNetworkReply *reply,
		const QByteArray &body) {
	if (statusCode == 401 || statusCode == 403) {
		return u"Invalid API key."_q;
	}
	if (statusCode == 429) {
		return u"Rate limit reached."_q;
	}
	const auto doc = QJsonDocument::fromJson(body);
	const auto msg = doc.object()
		.value(u"error"_q)
		.toObject()
		.value(u"message"_q)
		.toString();
	if (!msg.isEmpty()) {
		return msg;
	}
	if (reply && reply->error() != QNetworkReply::NoError) {
		return reply->errorString();
	}
	return u"HTTP %1"_q.arg(statusCode);
}

struct ScanPayload {
	QString filePath;
	QByteArray bytes;
	QString displayName;
	QString sha256;
	qint64 size = 0;
};

void StartScanDialog(ScanPayload payload, QWidget *parent) {
	const auto apiKey = LoadApiKey();
	if (apiKey.isEmpty()) {
		ShowSettingsDialog(parent);
		return;
	}

	auto *dialog = new QDialog(parent);
	dialog->setAttribute(Qt::WA_DeleteOnClose);
	dialog->setWindowTitle(u"CloverGram"_q);
	ApplyMonochromeStyle(*dialog, false);
	dialog->setMinimumWidth(440);

	auto *layout = new QVBoxLayout(dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"VirusTotal"_q, dialog);
	title->setObjectName(QString::fromLatin1("vtTitle"));
	layout->addWidget(title);

	const auto shownName = payload.displayName.isEmpty()
		? QFileInfo(payload.filePath).fileName()
		: payload.displayName;
	auto *metaLabel = new QLabel(
		u"%1 · %2"_q.arg(shownName, FormatSize(payload.size)),
		dialog);
	metaLabel->setObjectName(QString::fromLatin1("vtSub"));
	metaLabel->setWordWrap(true);
	layout->addWidget(metaLabel);

	auto *hashEdit = new QLineEdit(payload.sha256, dialog);
	hashEdit->setReadOnly(true);
	hashEdit->setCursorPosition(0);
	layout->addWidget(hashEdit);

	auto *statusLabel = new QLabel(u"Checking hash..."_q, dialog);
	statusLabel->setWordWrap(true);
	layout->addWidget(statusLabel);

	auto *detailsBox = new QPlainTextEdit(dialog);
	detailsBox->setReadOnly(true);
	detailsBox->setMaximumHeight(180);
	detailsBox->hide();
	layout->addWidget(detailsBox);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *uploadBtn = new QPushButton(u"Upload"_q, dialog);
	uploadBtn->hide();
	auto *copyBtn = new QPushButton(u"Copy hash"_q, dialog);
	auto *copyLinkBtn = new QPushButton(u"Copy link"_q, dialog);
	copyLinkBtn->hide();
	auto *closeBtn = new QPushButton(u"Close"_q, dialog);
	btnRow->addWidget(uploadBtn);
	btnRow->addWidget(copyBtn);
	btnRow->addWidget(copyLinkBtn);
	btnRow->addStretch();
	btnRow->addWidget(closeBtn);
	layout->addLayout(btnRow);

	auto *net = new QNetworkAccessManager(dialog);
	auto *pollTimer = new QTimer(dialog);
	pollTimer->setSingleShot(true);

	struct RuntimeState {
		QPointer<QNetworkReply> activeReply;
		QString analysisId;
		int pollCount = 0;
		bool closed = false;
	};
	auto state = std::make_shared<RuntimeState>();
	const auto sharedPayload = std::make_shared<ScanPayload>(std::move(payload));

	QObject::connect(dialog, &QObject::destroyed, [state] {
		state->closed = true;
		if (state->activeReply) {
			state->activeReply->abort();
		}
	});
	QObject::connect(closeBtn, &QPushButton::clicked, dialog, &QDialog::close);
	QObject::connect(copyBtn, &QPushButton::clicked, dialog, [sharedPayload] {
		if (auto *cb = QGuiApplication::clipboard()) {
			cb->setText(sharedPayload->sha256);
		}
	});
	QObject::connect(copyLinkBtn, &QPushButton::clicked, dialog, [sharedPayload] {
		if (auto *cb = QGuiApplication::clipboard()) {
			cb->setText(
				u"https://www.virustotal.com/gui/file/%1"_q.arg(
					sharedPayload->sha256));
		}
	});

	const auto setError = [statusLabel, uploadBtn](const QString &text) {
		statusLabel->setObjectName(QString::fromLatin1("vtErr"));
		statusLabel->style()->unpolish(statusLabel);
		statusLabel->style()->polish(statusLabel);
		statusLabel->setText(text);
		uploadBtn->setEnabled(true);
	};

	const auto setNormal = [statusLabel](const QString &text) {
		statusLabel->setObjectName(QString());
		statusLabel->style()->unpolish(statusLabel);
		statusLabel->style()->polish(statusLabel);
		statusLabel->setText(text);
	};

	const auto showSummary = [
		statusLabel,
		detailsBox,
		uploadBtn,
		copyLinkBtn,
		setNormal,
		setError,
		dialog
	](const ScanSummary &s) {
		uploadBtn->hide();
		copyLinkBtn->show();
		const auto line = (s.suspicious > 0)
			? u"%1 / %2 malicious · %3 suspicious"_q
				.arg(s.malicious)
				.arg(s.total)
				.arg(s.suspicious)
			: u"%1 / %2 malicious"_q.arg(s.malicious).arg(s.total);
		if (s.malicious > 0) {
			setError(line);
		} else {
			setNormal(line);
		}
		if (!s.flagged.isEmpty()) {
			detailsBox->setPlainText(s.flagged.join(QLatin1Char('\n')));
			detailsBox->show();
		} else {
			detailsBox->hide();
		}
		dialog->adjustSize();
	};

	const auto pollAnalysis = std::make_shared<std::function<void()>>();
	*pollAnalysis = [
		dialog,
		net,
		pollTimer,
		state,
		apiKey,
		setNormal,
		setError,
		showSummary,
		pollAnalysis
	] {
		if (state->closed || state->analysisId.isEmpty()) {
			return;
		}
		++state->pollCount;
		if (state->pollCount > kMaxPollAttempts) {
			setError(u"Timed out waiting for analysis."_q);
			return;
		}
		setNormal(u"Analyzing... (%1s)"_q.arg(
			(state->pollCount - 1) * (kPollIntervalMs / 1000)));
		const auto url = QString::fromLatin1(kVtApiBase)
			+ u"/analyses/"_q
			+ QString::fromLatin1(QUrl::toPercentEncoding(state->analysisId));
		auto *reply = net->get(MakeVtRequest(url, apiKey));
		state->activeReply = reply;
		QObject::connect(reply, &QNetworkReply::finished, dialog, [
			reply,
			pollTimer,
			state,
			setError,
			showSummary,
			pollAnalysis
		] {
			reply->deleteLater();
			if (state->closed) {
				return;
			}
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const auto body = reply->readAll();
			if (reply->error() != QNetworkReply::NoError || code != 200) {
				setError(DescribeHttpError(code, reply, body));
				return;
			}
			const auto attrs = QJsonDocument::fromJson(body)
				.object()
				.value(u"data"_q)
				.toObject()
				.value(u"attributes"_q)
				.toObject();
			const auto status = attrs.value(u"status"_q).toString();
			if (status == u"completed"_q) {
				const auto summary = ParseReport(
					attrs.value(u"stats"_q).toObject(),
					attrs.value(u"results"_q).toObject());
				showSummary(summary);
				return;
			}
			pollTimer->start(kPollIntervalMs);
		});
	};

	QObject::connect(pollTimer, &QTimer::timeout, dialog, [pollAnalysis] {
		(*pollAnalysis)();
	});

	const auto postMultipart = [
		dialog,
		net,
		state,
		sharedPayload,
		apiKey,
		shownName,
		setNormal,
		setError,
		pollAnalysis
	](const QString &uploadUrl) {
		auto *multi = new QHttpMultiPart(QHttpMultiPart::FormDataType);
		QHttpPart filePart;
		const auto safeName = SanitizeUploadFilename(shownName);
		filePart.setRawHeader(
			"Content-Disposition",
			u"form-data; name=\"file\"; filename=\"%1\""_q.arg(safeName).toUtf8());
		filePart.setHeader(
			QNetworkRequest::ContentTypeHeader,
			u"application/octet-stream"_q);

		if (!sharedPayload->filePath.isEmpty()) {
			auto *file = new QFile(sharedPayload->filePath, multi);
			if (!file->open(QIODevice::ReadOnly)) {
				delete multi;
				setError(u"Cannot read file."_q);
				return;
			}
			filePart.setBodyDevice(file);
		} else {
			auto *buf = new QBuffer(&sharedPayload->bytes, multi);
			buf->open(QIODevice::ReadOnly);
			filePart.setBodyDevice(buf);
		}
		multi->append(filePart);

		setNormal(u"Uploading..."_q);
		auto *reply = net->post(MakeVtRequest(uploadUrl, apiKey), multi);
		multi->setParent(reply);
		state->activeReply = reply;
		QObject::connect(reply, &QNetworkReply::finished, dialog, [
			reply,
			state,
			setError,
			pollAnalysis
		] {
			reply->deleteLater();
			if (state->closed) {
				return;
			}
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const auto body = reply->readAll();
			if (reply->error() != QNetworkReply::NoError || code != 200) {
				setError(DescribeHttpError(code, reply, body));
				return;
			}
			const auto id = QJsonDocument::fromJson(body)
				.object()
				.value(u"data"_q)
				.toObject()
				.value(u"id"_q)
				.toString();
			if (id.isEmpty()) {
				setError(u"Unexpected VirusTotal response."_q);
				return;
			}
			state->analysisId = id;
			state->pollCount = 0;
			(*pollAnalysis)();
		});
	};

	QObject::connect(uploadBtn, &QPushButton::clicked, dialog, [
		dialog,
		net,
		state,
		sharedPayload,
		apiKey,
		uploadBtn,
		setNormal,
		setError,
		postMultipart
	] {
		if (sharedPayload->size <= 0 || sharedPayload->size > kMaxUploadLimit) {
			setError(u"File exceeds 650 MiB limit."_q);
			return;
		}
		uploadBtn->setEnabled(false);
		if (sharedPayload->size <= kDirectUploadLimit) {
			postMultipart(QString::fromLatin1(kVtApiBase) + u"/files"_q);
			return;
		}
		setNormal(u"Requesting upload URL..."_q);
		const auto url = QString::fromLatin1(kVtApiBase) + u"/files/upload_url"_q;
		auto *reply = net->get(MakeVtRequest(url, apiKey));
		state->activeReply = reply;
		QObject::connect(reply, &QNetworkReply::finished, dialog, [
			reply,
			state,
			setError,
			postMultipart
		] {
			reply->deleteLater();
			if (state->closed) {
				return;
			}
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const auto body = reply->readAll();
			if (reply->error() != QNetworkReply::NoError || code != 200) {
				setError(DescribeHttpError(code, reply, body));
				return;
			}
			const auto uploadUrl = QJsonDocument::fromJson(body)
				.object()
				.value(u"data"_q)
				.toString();
			if (uploadUrl.isEmpty()) {
				setError(u"Missing upload URL."_q);
				return;
			}
			postMultipart(uploadUrl);
		});
	});

	dialog->show();

	// Start with private SHA-256 lookup before any file upload.
	const auto lookupUrl = QString::fromLatin1(kVtApiBase)
		+ u"/files/"_q
		+ sharedPayload->sha256;
	auto *reply = net->get(MakeVtRequest(lookupUrl, apiKey));
	state->activeReply = reply;
	QObject::connect(reply, &QNetworkReply::finished, dialog, [
		reply,
		state,
		uploadBtn,
		setNormal,
		setError,
		showSummary,
		dialog
	] {
		reply->deleteLater();
		if (state->closed) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (code == 404) {
			setNormal(u"Not found on VirusTotal."_q);
			uploadBtn->show();
			dialog->adjustSize();
			return;
		}
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			setError(DescribeHttpError(code, reply, body));
			return;
		}
		const auto attrs = QJsonDocument::fromJson(body)
			.object()
			.value(u"data"_q)
			.toObject()
			.value(u"attributes"_q)
			.toObject();
		const auto summary = ParseReport(
			attrs.value(u"last_analysis_stats"_q).toObject(),
			attrs.value(u"last_analysis_results"_q).toObject());
		showSummary(summary);
	});
}

} // namespace

QString LoadApiKey() {
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return QString();
	}
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly)) {
		return QString();
	}
	const auto doc = QJsonDocument::fromJson(f.readAll());
	if (!doc.isObject()) {
		return QString();
	}
	return doc.object().value(u"api_key"_q).toString().trimmed();
}

bool HasApiKey() {
	return !LoadApiKey().isEmpty();
}

bool SaveApiKey(const QString &apiKey) {
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return false;
	}
	const auto trimmed = apiKey.trimmed();
	if (trimmed.isEmpty()) {
		if (!QFile::exists(path)) {
			return true;
		}
		return QFile::remove(path);
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return false;
	}
	QJsonObject obj;
	obj.insert(u"api_key"_q, trimmed);
	const auto bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
	return (f.write(bytes) == bytes.size()) && f.commit();
}

void ShowSettingsDialog(QWidget *parent) {
	QDialog dialog(parent);
	dialog.setWindowTitle(u"CloverGram"_q);
	ApplyMonochromeStyle(dialog, true);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"VirusTotal"_q, &dialog);
	title->setObjectName(QString::fromLatin1("vtTitle"));
	layout->addWidget(title);

	auto *keyEdit = new QLineEdit(&dialog);
	keyEdit->setEchoMode(QLineEdit::Password);
	keyEdit->setPlaceholderText(u"API key"_q);
	keyEdit->setText(LoadApiKey());
	layout->addWidget(keyEdit);

	auto *showCheck = new QCheckBox(u"Show key"_q, &dialog);
	layout->addWidget(showCheck);
	QObject::connect(showCheck, &QCheckBox::toggled, &dialog, [keyEdit](bool on) {
		keyEdit->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
	});

	auto *scanFileBtn = new QPushButton(u"Scan file..."_q, &dialog);
	layout->addWidget(scanFileBtn);

	auto *errLabel = new QLabel(&dialog);
	errLabel->setObjectName(QString::fromLatin1("vtErr"));
	errLabel->hide();
	layout->addWidget(errLabel);

	auto *btnRow = new QHBoxLayout();
	btnRow->setSpacing(8);
	auto *clearBtn = new QPushButton(u"Clear"_q, &dialog);
	auto *saveBtn = new QPushButton(u"Save"_q, &dialog);
	auto *closeBtn = new QPushButton(u"Close"_q, &dialog);
	btnRow->addWidget(clearBtn);
	btnRow->addStretch();
	btnRow->addWidget(saveBtn);
	btnRow->addWidget(closeBtn);
	layout->addLayout(btnRow);

	QObject::connect(clearBtn, &QPushButton::clicked, &dialog, [&] {
		keyEdit->clear();
		if (!SaveApiKey(QString())) {
			errLabel->setText(u"Failed to clear key."_q);
			errLabel->show();
			return;
		}
		errLabel->hide();
	});

	QObject::connect(saveBtn, &QPushButton::clicked, &dialog, [&] {
		if (!SaveApiKey(keyEdit->text())) {
			errLabel->setText(u"Failed to save key."_q);
			errLabel->show();
			return;
		}
		dialog.accept();
	});

	QObject::connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::reject);

	QObject::connect(scanFileBtn, &QPushButton::clicked, &dialog, [&] {
		const auto trimmed = keyEdit->text().trimmed();
		if (trimmed.isEmpty()) {
			errLabel->setText(u"Enter API key first."_q);
			errLabel->show();
			return;
		}
		if (!SaveApiKey(trimmed)) {
			errLabel->setText(u"Failed to save key."_q);
			errLabel->show();
			return;
		}
		const auto picked = QFileDialog::getOpenFileName(
			&dialog,
			u"Select file to scan"_q);
		if (picked.isEmpty()) {
			return;
		}
		dialog.accept();
		ScanLocalFile(picked, QFileInfo(picked).fileName(), parent);
	});

	keyEdit->setFocus();
	dialog.exec();
}

void ScanLocalFile(
		const QString &filePath,
		const QString &displayName,
		QWidget *parent) {
	if (!HasApiKey()) {
		ShowSettingsDialog(parent);
		return;
	}
	qint64 size = -1;
	const auto sha256 = ComputeFileSha256(filePath, size);
	if (sha256.isEmpty() || size < 0) {
		ShowNotDownloadedDialog(
			displayName.isEmpty() ? QFileInfo(filePath).fileName() : displayName,
			parent);
		return;
	}
	ScanPayload payload;
	payload.filePath = filePath;
	payload.displayName = displayName;
	payload.sha256 = sha256;
	payload.size = size;
	StartScanDialog(std::move(payload), parent);
}

void ScanBytes(
		const QByteArray &data,
		const QString &displayName,
		QWidget *parent) {
	if (!HasApiKey()) {
		ShowSettingsDialog(parent);
		return;
	}
	if (data.isEmpty()) {
		ShowNotDownloadedDialog(displayName, parent);
		return;
	}
	ScanPayload payload;
	payload.bytes = data;
	payload.displayName = displayName;
	payload.sha256 = ComputeBytesSha256(data);
	payload.size = data.size();
	StartScanDialog(std::move(payload), parent);
}

void ShowNotDownloadedDialog(const QString &displayName, QWidget *parent) {
	QDialog dialog(parent);
	dialog.setWindowTitle(u"CloverGram"_q);
	ApplyMonochromeStyle(dialog, true);

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(20, 18, 20, 18);
	layout->setSpacing(10);

	auto *title = new QLabel(u"VirusTotal"_q, &dialog);
	title->setObjectName(QString::fromLatin1("vtTitle"));
	layout->addWidget(title);

	auto *msg = new QLabel(
		displayName.isEmpty()
			? u"Download the file first."_q
			: u"Download \"%1\" first."_q.arg(displayName),
		&dialog);
	msg->setWordWrap(true);
	layout->addWidget(msg);

	auto *btnRow = new QHBoxLayout();
	auto *closeBtn = new QPushButton(u"Close"_q, &dialog);
	btnRow->addStretch();
	btnRow->addWidget(closeBtn);
	layout->addLayout(btnRow);

	QObject::connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::reject);
	dialog.exec();
}

} // namespace HoursGram::VirusTotal
