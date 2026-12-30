/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/virustotal/clover_virustotal.h"

#include "settings.h"
#include "settings/settings_common.h"
#include "ui/layers/generic_box.h"
#include "ui/layers/show.h"
#include "ui/vertical_list.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/password_input.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"

#include "styles/style_layers.h"
#include "styles/style_settings.h"
#include "styles/style_widgets.h"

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
#include <QtGui/QColor>
#include <QtGui/QGuiApplication>
#include <QtNetwork/QHttpMultiPart>
#include <QtNetwork/QHttpPart>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QLineEdit>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>

namespace HoursGram::VirusTotal {
namespace {

constexpr auto kVtApiBase = "https://www.virustotal.com/api/v3";
constexpr auto kDirectUploadLimit = qint64(32) * 1024 * 1024;
constexpr auto kMaxUploadLimit = qint64(650) * 1024 * 1024;
constexpr auto kPollIntervalMs = 4000;
constexpr auto kMaxPollAttempts = 30;
constexpr auto kHashChunkBytes = qint64(64) * 1024;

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
	std::sort(
		out.flagged.begin(),
		out.flagged.end(),
		[](const QString &a, const QString &b) {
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

void StartScanBox(std::shared_ptr<Ui::Show> show, ScanPayload payload) {
	if (!show || !show->valid()) {
		return;
	}
	const auto apiKey = LoadApiKey();
	if (apiKey.isEmpty()) {
		ShowSettingsDialog(show);
		return;
	}

	const auto sharedPayload = std::make_shared<ScanPayload>(std::move(payload));
	show->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"VirusTotal"_q));
		const auto content = box->verticalLayout();

		const auto shownName = sharedPayload->displayName.isEmpty()
			? QFileInfo(sharedPayload->filePath).fileName()
			: sharedPayload->displayName;
		content->add(
			object_ptr<Ui::FlatLabel>(
				content,
				u"%1 · %2"_q.arg(shownName, FormatSize(sharedPayload->size)),
				st::boxLabel),
			st::boxRowPadding);

		Ui::AddSkip(content, st::boxRowPadding.top());

		const auto hashLabel = content->add(
			object_ptr<Ui::FlatLabel>(
				content,
				sharedPayload->sha256,
				st::boxLabel),
			st::boxRowPadding);
		hashLabel->setSelectable(true);
		hashLabel->setBreakEverywhere(true);

		Ui::AddSkip(content);

		const auto statusLabel = content->add(
			object_ptr<Ui::FlatLabel>(
				content,
				u"Checking hash..."_q,
				st::boxLabel),
			st::boxRowPadding);

		const auto detailsLabel = content->add(
			object_ptr<Ui::FlatLabel>(content, QString(), st::boxLabel),
			st::boxRowPadding);
		detailsLabel->setSelectable(true);
		detailsLabel->setBreakEverywhere(true);
		detailsLabel->hide();

		Ui::AddSkip(content);

		const auto uploadBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Upload file"_q),
			st::settingsButtonNoIcon);
		uploadBtn->hide();

		const auto copyHashBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Copy hash"_q),
			st::settingsButtonNoIcon);
		copyHashBtn->setClickedCallback([=] {
			if (auto *cb = QGuiApplication::clipboard()) {
				cb->setText(sharedPayload->sha256);
			}
		});

		const auto copyLinkBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Copy report link"_q),
			st::settingsButtonNoIcon);
		copyLinkBtn->hide();
		copyLinkBtn->setClickedCallback([=] {
			if (auto *cb = QGuiApplication::clipboard()) {
				cb->setText(
					u"https://www.virustotal.com/gui/file/%1"_q.arg(
						sharedPayload->sha256));
			}
		});

		box->addButton(rpl::single(u"Close"_q), [=] {
			box->closeBox();
		});

		auto *net = new QNetworkAccessManager(box.get());
		auto *pollTimer = new QTimer(box.get());
		pollTimer->setSingleShot(true);

		struct RuntimeState {
			QPointer<QNetworkReply> activeReply;
			QString analysisId;
			int pollCount = 0;
			bool closed = false;
		};
		auto state = std::make_shared<RuntimeState>();
		box->lifetime().add([state] {
			state->closed = true;
			if (state->activeReply) {
				state->activeReply->abort();
			}
		});

		const auto setError = [=](const QString &text) {
			statusLabel->setTextColorOverride(QColor(0xff, 0x6b, 0x6b));
			statusLabel->setText(text);
			uploadBtn->setDisabled(false);
		};
		const auto setNormal = [=](const QString &text) {
			statusLabel->setTextColorOverride(std::nullopt);
			statusLabel->setText(text);
		};
		const auto showSummary = [=](const ScanSummary &s) {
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
				detailsLabel->setText(s.flagged.join(QLatin1Char('\n')));
				detailsLabel->show();
			} else {
				detailsLabel->hide();
			}
		};

		const auto pollAnalysis = std::make_shared<std::function<void()>>();
		*pollAnalysis = [=] {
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
			QObject::connect(reply, &QNetworkReply::finished, box.get(), [=] {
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
				if (attrs.value(u"status"_q).toString() == u"completed"_q) {
					showSummary(ParseReport(
						attrs.value(u"stats"_q).toObject(),
						attrs.value(u"results"_q).toObject()));
					return;
				}
				pollTimer->start(kPollIntervalMs);
			});
		};

		QObject::connect(pollTimer, &QTimer::timeout, box.get(), [=] {
			(*pollAnalysis)();
		});

		const auto postMultipart = [=](const QString &uploadUrl) {
			auto *multi = new QHttpMultiPart(QHttpMultiPart::FormDataType);
			QHttpPart filePart;
			const auto safeName = SanitizeUploadFilename(shownName);
			filePart.setRawHeader(
				"Content-Disposition",
				u"form-data; name=\"file\"; filename=\"%1\""_q
					.arg(safeName)
					.toUtf8());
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
			QObject::connect(reply, &QNetworkReply::finished, box.get(), [=] {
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

		uploadBtn->setClickedCallback([=] {
			if (sharedPayload->size <= 0 || sharedPayload->size > kMaxUploadLimit) {
				setError(u"File exceeds 650 MiB limit."_q);
				return;
			}
			uploadBtn->setDisabled(true);
			if (sharedPayload->size <= kDirectUploadLimit) {
				postMultipart(QString::fromLatin1(kVtApiBase) + u"/files"_q);
				return;
			}
			setNormal(u"Requesting upload URL..."_q);
			const auto url = QString::fromLatin1(kVtApiBase)
				+ u"/files/upload_url"_q;
			auto *reply = net->get(MakeVtRequest(url, apiKey));
			state->activeReply = reply;
			QObject::connect(reply, &QNetworkReply::finished, box.get(), [=] {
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

		const auto lookupUrl = QString::fromLatin1(kVtApiBase)
			+ u"/files/"_q
			+ sharedPayload->sha256;
		auto *reply = net->get(MakeVtRequest(lookupUrl, apiKey));
		state->activeReply = reply;
		QObject::connect(reply, &QNetworkReply::finished, box.get(), [=] {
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
			showSummary(ParseReport(
				attrs.value(u"last_analysis_stats"_q).toObject(),
				attrs.value(u"last_analysis_results"_q).toObject()));
		});
	}));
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

void ShowSettingsDialog(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"VirusTotal"_q));
		const auto content = box->verticalLayout();

		const auto keyEdit = AddPasswordRow(
			content,
			rpl::single(u"API key"_q),
			LoadApiKey());

		Ui::AddSkip(content);

		const auto showKeyToggle = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Show key"_q),
			st::settingsButtonNoIcon
		)->toggleOn(rpl::single(false));
		showKeyToggle->toggledChanges(
		) | rpl::on_next([=](bool shown) {
			keyEdit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
		}, showKeyToggle->lifetime());

		const auto scanFileBtn = Settings::AddButtonWithIcon(
			content,
			rpl::single(u"Scan file..."_q),
			st::settingsButtonNoIcon);

		const auto errLabel = content->add(
			object_ptr<Ui::FlatLabel>(content, QString(), st::boxLabel),
			st::boxRowPadding);
		errLabel->setTextColorOverride(QColor(0xff, 0x6b, 0x6b));
		errLabel->hide();

		scanFileBtn->setClickedCallback([=] {
			const auto trimmed = keyEdit->getLastText().trimmed();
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
				box.get(),
				u"Select file to scan"_q);
			if (picked.isEmpty()) {
				return;
			}
			box->closeBox();
			ScanLocalFile(show, picked, QFileInfo(picked).fileName());
		});

		Ui::AddSkip(content);

		box->setFocusCallback([=] { keyEdit->setFocusFast(); });
		box->addLeftButton(rpl::single(u"Clear"_q), [=] {
			keyEdit->clear();
			if (!SaveApiKey(QString())) {
				errLabel->setText(u"Failed to clear key."_q);
				errLabel->show();
				return;
			}
			errLabel->hide();
		});
		box->addButton(rpl::single(u"Save"_q), [=] {
			if (!SaveApiKey(keyEdit->getLastText())) {
				errLabel->setText(u"Failed to save key."_q);
				errLabel->show();
				return;
			}
			box->closeBox();
		});
		box->addButton(rpl::single(u"Close"_q), [=] {
			box->closeBox();
		});
	}));
}

void ScanLocalFile(
		std::shared_ptr<Ui::Show> show,
		const QString &filePath,
		const QString &displayName) {
	if (!show || !show->valid()) {
		return;
	}
	if (!HasApiKey()) {
		ShowSettingsDialog(show);
		return;
	}
	qint64 size = -1;
	const auto sha256 = ComputeFileSha256(filePath, size);
	if (sha256.isEmpty() || size < 0) {
		ShowNotDownloadedDialog(
			show,
			displayName.isEmpty() ? QFileInfo(filePath).fileName() : displayName);
		return;
	}
	ScanPayload payload;
	payload.filePath = filePath;
	payload.displayName = displayName;
	payload.sha256 = sha256;
	payload.size = size;
	StartScanBox(show, std::move(payload));
}

void ScanBytes(
		std::shared_ptr<Ui::Show> show,
		const QByteArray &data,
		const QString &displayName) {
	if (!show || !show->valid()) {
		return;
	}
	if (!HasApiKey()) {
		ShowSettingsDialog(show);
		return;
	}
	if (data.isEmpty()) {
		ShowNotDownloadedDialog(show, displayName);
		return;
	}
	ScanPayload payload;
	payload.bytes = data;
	payload.displayName = displayName;
	payload.sha256 = ComputeBytesSha256(data);
	payload.size = data.size();
	StartScanBox(show, std::move(payload));
}

void ShowNotDownloadedDialog(
		std::shared_ptr<Ui::Show> show,
		const QString &displayName) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"VirusTotal"_q));
		const auto content = box->verticalLayout();
		content->add(
			object_ptr<Ui::FlatLabel>(
				content,
				displayName.isEmpty()
					? u"Download the file first."_q
					: u"Download \"%1\" first."_q.arg(displayName),
				st::boxLabel),
			st::boxRowPadding);
		Ui::AddSkip(content);
		box->addButton(rpl::single(u"Close"_q), [=] {
			box->closeBox();
		});
	}));
}

} // namespace HoursGram::VirusTotal
