/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/updater/clover_updater.h"

#include "core/application.h"
#include "settings.h"
#include "ui/layers/box_content.h"
#include "ui/layers/show.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QPointer>
#include <QtCore/QProcess>
#include <QtCore/QSaveFile>
#include <QtCore/QUrl>
#include <QtGui/QResizeEvent>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStyle>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <functional>
#include <memory>

namespace HoursGram::Updater {
namespace {

constexpr auto kRepo = "guess2212-sp/clovergram";
constexpr auto kAssetName = "CloverGram-Windows-x64-Release";

[[nodiscard]] QString ConfigPath() {
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return QString();
	}
	return working + u"tdata/clover_updater.json"_q;
}

[[nodiscard]] QString LoadToken() {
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
	return doc.object().value(u"token"_q).toString().trimmed();
}

[[nodiscard]] bool SaveToken(const QString &token) {
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return false;
	}
	const auto trimmed = token.trimmed();
	if (trimmed.isEmpty()) {
		return !QFile::exists(path) || QFile::remove(path);
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return false;
	}
	QJsonObject obj;
	obj.insert(u"token"_q, trimmed);
	const auto bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
	return (f.write(bytes) == bytes.size()) && f.commit();
}

[[nodiscard]] QString FormatSize(qint64 bytes) {
	return u"%1 MiB"_q.arg(
		QString::number(bytes / (1024.0 * 1024.0), 'f', 1));
}

[[nodiscard]] QNetworkRequest MakeGithubRequest(
		const QString &url,
		const QString &token,
		bool octet = false) {
	QNetworkRequest req{ QUrl(url) };
	req.setAttribute(
		QNetworkRequest::RedirectPolicyAttribute,
		QNetworkRequest::NoLessSafeRedirectPolicy);
	req.setRawHeader(
		"Accept",
		octet ? "application/octet-stream" : "application/vnd.github+json");
	req.setRawHeader("X-GitHub-Api-Version", "2022-11-28");
	req.setHeader(QNetworkRequest::UserAgentHeader, u"CloverGram-Updater"_q);
	if (!token.isEmpty()) {
		req.setRawHeader("Authorization", ("Bearer " + token).toUtf8());
	}
	return req;
}

class UpdaterBox final : public Ui::BoxContent {
public:
	UpdaterBox(QWidget *) {
	}

	~UpdaterBox() override {
		if (_reply) {
			_reply->abort();
			_reply->deleteLater();
		}
	}

protected:
	void prepare() override {
		setNoContentMargin(true);
		auto *panel = new QWidget(this);
		panel->setObjectName(QString::fromLatin1("updPanel"));
		panel->setStyleSheet(QString::fromLatin1(
			"#updPanel { background-color: #1c1c1e; color: #e5e5e7; }"
			"QLabel { color: #e5e5e7; font-size: 13px; }"
			"QLabel#updTitle { font-size: 16px; font-weight: 600; color: #f2f2f4; }"
			"QLabel#updMuted { color: #8e8e93; font-size: 12px; }"
			"QLabel#updErr { color: #ff6b6b; font-size: 12px; }"
			"QLineEdit { background-color: #242426; color: #f2f2f4; "
			"border: 1px solid #343438; border-radius: 6px; padding: 7px 10px; "
			"font-size: 12px; }"
			"QLineEdit:focus { border: 1px solid #5a5a60; }"
			"QCheckBox { color: #a1a1a6; font-size: 12px; spacing: 6px; }"
			"QCheckBox::indicator { width: 13px; height: 13px; border-radius: 3px; "
			"border: 1px solid #48484f; background-color: #242426; }"
			"QCheckBox::indicator:checked { background-color: #8e8e93; "
			"border: 1px solid #a1a1a6; }"
			"QPushButton { background-color: #2c2c2e; color: #e5e5e7; "
			"border: 1px solid #3a3a3e; border-radius: 6px; padding: 7px 14px; "
			"font-size: 13px; }"
			"QPushButton:hover { background-color: #36363a; }"
			"QPushButton:disabled { color: #6c6c72; background-color: #222224; "
			"border: 1px solid #2e2e32; }"
			"QProgressBar { background-color: #232328; border: 1px solid #2f2f36; "
			"border-radius: 4px; height: 6px; color: transparent; }"
			"QProgressBar::chunk { background-color: #8e8e98; border-radius: 3px; }"));

		auto *layout = new QVBoxLayout(panel);
		layout->setContentsMargins(20, 18, 20, 18);
		layout->setSpacing(10);

		auto *title = new QLabel(u"Updates"_q, panel);
		title->setObjectName(QString::fromLatin1("updTitle"));
		layout->addWidget(title);

		auto *tokenRow = new QHBoxLayout();
		tokenRow->setSpacing(6);
		_tokenEdit = new QLineEdit(panel);
		_tokenEdit->setEchoMode(QLineEdit::Password);
		_tokenEdit->setPlaceholderText(u"GitHub token (private repo)"_q);
		_tokenEdit->setText(LoadToken());
		auto *showCheck = new QCheckBox(u"Show"_q, panel);
		auto *saveBtn = new QPushButton(u"Save"_q, panel);
		tokenRow->addWidget(_tokenEdit, 1);
		tokenRow->addWidget(showCheck);
		tokenRow->addWidget(saveBtn);
		layout->addLayout(tokenRow);

		_status = new QLabel(u"Ready."_q, panel);
		_status->setObjectName(QString::fromLatin1("updMuted"));
		_status->setWordWrap(true);
		layout->addWidget(_status);

		_progress = new QProgressBar(panel);
		_progress->setRange(0, 100);
		_progress->setValue(0);
		_progress->setFixedHeight(6);
		_progress->hide();
		layout->addWidget(_progress);

		auto *btnRow = new QHBoxLayout();
		btnRow->setSpacing(8);
		_checkBtn = new QPushButton(u"Check"_q, panel);
		_installBtn = new QPushButton(u"Install"_q, panel);
		_installBtn->hide();
		auto *closeBtn = new QPushButton(u"Close"_q, panel);
		btnRow->addWidget(_checkBtn);
		btnRow->addWidget(_installBtn);
		btnRow->addStretch();
		btnRow->addWidget(closeBtn);
		layout->addLayout(btnRow);

		_net = new QNetworkAccessManager(this);

		_syncHeight = [this, panel, layout] {
			layout->activate();
			setDimensions(440, std::max(175, layout->sizeHint().height()), true);
			panel->setGeometry(rect());
		};

		connect(showCheck, &QCheckBox::toggled, this, [this](bool shown) {
			_tokenEdit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
		});
		connect(saveBtn, &QPushButton::clicked, this, [this] {
			setStatus(
				SaveToken(_tokenEdit->text()) ? u"Token saved."_q : u"Save failed."_q,
				false);
		});
		connect(_checkBtn, &QPushButton::clicked, this, [this] {
			SaveToken(_tokenEdit->text());
			checkLatest();
		});
		connect(_installBtn, &QPushButton::clicked, this, [this] {
			downloadAndApply();
		});
		connect(closeBtn, &QPushButton::clicked, this, [this] {
			closeBox();
		});

		_panel = panel;
		_syncHeight();
		panel->show();
	}

	void resizeEvent(QResizeEvent *e) override {
		Ui::BoxContent::resizeEvent(e);
		if (_panel) {
			_panel->setGeometry(rect());
		}
	}

private:
	void setStatus(const QString &text, bool error) {
		_status->setObjectName(QString::fromLatin1(error ? "updErr" : "updMuted"));
		_status->style()->unpolish(_status);
		_status->style()->polish(_status);
		_status->setText(text);
		if (_syncHeight) {
			_syncHeight();
		}
	}

	void checkLatest() {
		if (_reply) {
			_reply->abort();
			_reply->deleteLater();
		}
		_installBtn->hide();
		_downloadUrl.clear();
		_downloadOctet = false;
		_checkBtn->setEnabled(false);
		_progress->hide();
		setStatus(u"Checking GitHub..."_q, false);

		const auto token = _tokenEdit->text().trimmed();
		const auto url = u"https://api.github.com/repos/%1/releases/latest"_q.arg(
			QString::fromLatin1(kRepo));
		auto *reply = _net->get(MakeGithubRequest(url, token));
		_reply = reply;
		connect(reply, &QNetworkReply::finished, this, [this, reply, token] {
			reply->deleteLater();
			if (_reply == reply) {
				_reply = nullptr;
			}
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const auto body = reply->readAll();
			if (code == 404) {
				checkLatestCiArtifact(token);
				return;
			}
			_checkBtn->setEnabled(true);
			if (code == 401 || code == 403) {
				setStatus(u"GitHub auth failed (token required for private repo)."_q, true);
				return;
			}
			if (reply->error() != QNetworkReply::NoError || code != 200) {
				setStatus(reply->errorString(), true);
				return;
			}
			const auto obj = QJsonDocument::fromJson(body).object();
			const auto tag = obj.value(u"tag_name"_q).toString();
			const auto assets = obj.value(u"assets"_q).toArray();
			QString assetUrl;
			qint64 assetSize = 0;
			for (const auto &v : assets) {
				const auto a = v.toObject();
				const auto name = a.value(u"name"_q).toString();
				if (name.endsWith(u".zip"_q, Qt::CaseInsensitive)) {
					assetUrl = a.value(u"url"_q).toString();
					assetSize = a.value(u"size"_q).toInteger();
					break;
				}
			}
			if (assetUrl.isEmpty()) {
				checkLatestCiArtifact(token);
				return;
			}
			_downloadUrl = assetUrl;
			_downloadOctet = true;
			_label = tag;
			_installBtn->show();
			setStatus(
				u"Release %1 (%2) ready."_q.arg(tag, FormatSize(assetSize)),
				false);
		});
	}

	void checkLatestCiArtifact(const QString &token) {
		const auto url = u"https://api.github.com/repos/%1/actions/runs?status=success&per_page=1"_q.arg(
			QString::fromLatin1(kRepo));
		auto *reply = _net->get(MakeGithubRequest(url, token));
		_reply = reply;
		connect(reply, &QNetworkReply::finished, this, [this, reply, token] {
			reply->deleteLater();
			if (_reply == reply) {
				_reply = nullptr;
			}
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const auto body = reply->readAll();
			if (code == 401 || code == 403) {
				_checkBtn->setEnabled(true);
				setStatus(u"GitHub token required for private repo."_q, true);
				return;
			}
			if (reply->error() != QNetworkReply::NoError || code != 200) {
				_checkBtn->setEnabled(true);
				setStatus(reply->errorString(), true);
				return;
			}
			const auto runs = QJsonDocument::fromJson(body)
				.object()
				.value(u"workflow_runs"_q)
				.toArray();
			if (runs.isEmpty()) {
				_checkBtn->setEnabled(true);
				setStatus(u"No successful builds found."_q, true);
				return;
			}
			const auto run = runs[0].toObject();
			const auto runId = run.value(u"id"_q).toInteger();
			const auto sha = run.value(u"head_sha"_q).toString().left(7);
			const auto artifactsUrl = u"https://api.github.com/repos/%1/actions/runs/%2/artifacts"_q
				.arg(QString::fromLatin1(kRepo))
				.arg(runId);
			auto *artReply = _net->get(MakeGithubRequest(artifactsUrl, token));
			_reply = artReply;
			connect(artReply, &QNetworkReply::finished, this, [this, artReply, sha] {
				artReply->deleteLater();
				if (_reply == artReply) {
					_reply = nullptr;
				}
				_checkBtn->setEnabled(true);
				const auto code = artReply->attribute(
					QNetworkRequest::HttpStatusCodeAttribute).toInt();
				const auto body = artReply->readAll();
				if (artReply->error() != QNetworkReply::NoError || code != 200) {
					setStatus(artReply->errorString(), true);
					return;
				}
				const auto arts = QJsonDocument::fromJson(body)
					.object()
					.value(u"artifacts"_q)
					.toArray();
				for (const auto &v : arts) {
					const auto a = v.toObject();
					if (a.value(u"name"_q).toString() == QString::fromLatin1(kAssetName)) {
						_downloadUrl = a.value(u"archive_download_url"_q).toString();
						_downloadOctet = false;
						_label = sha;
						const auto sz = a.value(u"size_in_bytes"_q).toInteger();
						_installBtn->show();
						setStatus(
							u"Build %1 (%2) ready."_q.arg(sha, FormatSize(sz)),
							false);
						return;
					}
				}
				setStatus(u"No release artifact in latest build."_q, true);
			});
		});
	}

	void downloadAndApply() {
		if (_downloadUrl.isEmpty()) {
			return;
		}
		_installBtn->setEnabled(false);
		_checkBtn->setEnabled(false);
		_progress->setRange(0, 100);
		_progress->setValue(0);
		_progress->show();
		setStatus(u"Downloading %1..."_q.arg(_label), false);

		const auto appDir = QCoreApplication::applicationDirPath();
		const auto zipPath = appDir + u"/_clover_update.zip"_q;
		auto file = std::make_shared<QSaveFile>(zipPath);
		if (!file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
			_installBtn->setEnabled(true);
			_checkBtn->setEnabled(true);
			setStatus(u"Cannot write update archive."_q, true);
			return;
		}

		const auto token = _tokenEdit->text().trimmed();
		auto *reply = _net->get(MakeGithubRequest(_downloadUrl, token, _downloadOctet));
		_reply = reply;
		connect(reply, &QNetworkReply::readyRead, this, [reply, file] {
			file->write(reply->readAll());
		});
		connect(reply, &QNetworkReply::downloadProgress, this, [this](qint64 got, qint64 total) {
			if (total > 0) {
				const auto pct = int(std::min<qint64>(100, (got * 100) / total));
				_progress->setValue(pct);
				setStatus(
					u"Downloading %1 / %2 (%3%)"_q.arg(
						FormatSize(got),
						FormatSize(total),
						QString::number(pct)),
					false);
			}
		});
		connect(reply, &QNetworkReply::finished, this, [this, reply, file, appDir, zipPath] {
			reply->deleteLater();
			if (_reply == reply) {
				_reply = nullptr;
			}
			file->write(reply->readAll());
			const auto code = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			if (reply->error() != QNetworkReply::NoError || (code != 200 && code != 0)) {
				file->cancelWriting();
				_installBtn->setEnabled(true);
				_checkBtn->setEnabled(true);
				setStatus(reply->errorString(), true);
				return;
			}
			if (!file->commit()) {
				_installBtn->setEnabled(true);
				_checkBtn->setEnabled(true);
				setStatus(u"Failed to finalize archive."_q, true);
				return;
			}
			setStatus(u"Extracting..."_q, false);
			const auto stageDir = appDir + u"/_update_staging"_q;
			QDir(stageDir).removeRecursively();
			const auto psCmd = u"Expand-Archive -LiteralPath '%1' -DestinationPath '%2' -Force"_q
				.arg(QString(zipPath).replace(QLatin1Char('\''), u"''"_q))
				.arg(QString(stageDir).replace(QLatin1Char('\''), u"''"_q));
			const auto ec = QProcess::execute(
				u"powershell.exe"_q,
				{ u"-NoProfile"_q, u"-Command"_q, psCmd });
			QFile::remove(zipPath);
			if (ec != 0 || !QFile::exists(stageDir + u"/CloverGram.exe"_q)) {
				QDir(stageDir).removeRecursively();
				_installBtn->setEnabled(true);
				_checkBtn->setEnabled(true);
				setStatus(u"Extract failed (archive invalid)."_q, true);
				return;
			}

			// Swap only binaries & modules — never touch tdata\ or *.ckey.
			const auto pid = QCoreApplication::applicationPid();
			const auto scriptPath = appDir + u"/_apply_update.cmd"_q;
			QFile script(scriptPath);
			if (!script.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
				_installBtn->setEnabled(true);
				_checkBtn->setEnabled(true);
				setStatus(u"Cannot write update script."_q, true);
				return;
			}
			const auto cmdBody = u"@echo off\r\n"
				"setlocal\r\n"
				"set \"DIR=%~dp0\"\r\n"
				":wait\r\n"
				"tasklist /FI \"PID eq %1\" 2>NUL | find \"%1\" >NUL && (timeout /t 1 /nobreak >NUL & goto wait)\r\n"
				"if exist \"%DIR%_update_staging\\CloverGram.exe\" copy /Y \"%DIR%_update_staging\\CloverGram.exe\" \"%DIR%CloverGram.exe\" >NUL\r\n"
				"if exist \"%DIR%_update_staging\\TgWsProxy_windows.exe\" copy /Y \"%DIR%_update_staging\\TgWsProxy_windows.exe\" \"%DIR%TgWsProxy_windows.exe\" >NUL\r\n"
				"if exist \"%DIR%_update_staging\\modules\" xcopy /E /I /Y \"%DIR%_update_staging\\modules\" \"%DIR%modules\" >NUL\r\n"
				"rmdir /S /Q \"%DIR%_update_staging\" >NUL 2>&1\r\n"
				"start \"\" \"%DIR%CloverGram.exe\"\r\n"
				"del \"%~f0\" >NUL 2>&1\r\n"_q.arg(pid);
			script.write(cmdBody.toUtf8());
			script.close();

			QProcess::startDetached(u"cmd.exe"_q, { u"/C"_q, scriptPath });
			closeBox();
			Core::Quit();
		});
	}

	QWidget *_panel = nullptr;
	QLineEdit *_tokenEdit = nullptr;
	QLabel *_status = nullptr;
	QProgressBar *_progress = nullptr;
	QPushButton *_checkBtn = nullptr;
	QPushButton *_installBtn = nullptr;
	QNetworkAccessManager *_net = nullptr;
	QPointer<QNetworkReply> _reply;
	QString _downloadUrl;
	bool _downloadOctet = false;
	QString _label;
	std::function<void()> _syncHeight;
};

} // namespace

void ShowUpdaterDialog(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box<UpdaterBox>());
}

} // namespace HoursGram::Updater
