/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/updater/clover_updater.h"

#include "core/application.h"
#include "hoursgram/proxy/ws_proxy.h"
#include "ui/layers/box_content.h"
#include "ui/layers/show.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QCryptographicHash>
#include <QtCore/QDir>
#include <QtCore/QDirIterator>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QMetaObject>
#include <QtCore/QPointer>
#include <QtCore/QProcess>
#include <QtCore/QSaveFile>
#include <QtCore/QTimer>
#include <QtCore/QUrl>
#include <QtGui/QDesktopServices>
#include <QtGui/QResizeEvent>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStyle>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <thread>

#include "settings.h"

namespace HoursGram::Updater {
namespace {

constexpr auto kRepo = "guess2212-sp/clovergram";
constexpr auto kManifestName = "latest.json";
constexpr auto kZipName = "CloverGram-Windows-x64.zip";
constexpr auto kLegacyArtifactName = "CloverGram-Windows-x64-Release";
constexpr auto kInitialCheckDelayMs = 15 * 1000;
constexpr auto kCheckIntervalMs = 6 * 60 * 60 * 1000;

struct UpdaterConfig {
	QString token;
	bool autoCheck = true;
	bool autoInstall = false;
};

struct ReleaseInfo {
	QString tag;
	QString commit;
	QString shortSha;
	QString exeSha256;
	QString zipSha256;
	QString builtAt;
	QString zipUrl;
	qint64 zipSize = 0;
	bool zipOctet = true;
};

[[nodiscard]] QString ConfigPath() {
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return QString();
	}
	return working + u"tdata/clover_updater.json"_q;
}

[[nodiscard]] UpdaterConfig LoadConfig() {
	UpdaterConfig cfg;
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return cfg;
	}
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly)) {
		return cfg;
	}
	const auto doc = QJsonDocument::fromJson(f.readAll());
	if (!doc.isObject()) {
		return cfg;
	}
	const auto obj = doc.object();
	cfg.token = obj.value(u"token"_q).toString().trimmed();
	cfg.autoCheck = obj.value(u"autoCheck"_q).toBool(true);
	cfg.autoInstall = obj.value(u"autoInstall"_q).toBool(false);
	return cfg;
}

[[nodiscard]] bool SaveConfig(const UpdaterConfig &cfg) {
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return false;
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return false;
	}
	QJsonObject obj;
	if (!cfg.token.trimmed().isEmpty()) {
		obj.insert(u"token"_q, cfg.token.trimmed());
	}
	obj.insert(u"autoCheck"_q, cfg.autoCheck);
	obj.insert(u"autoInstall"_q, cfg.autoInstall);
	const auto bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
	return (f.write(bytes) == bytes.size()) && f.commit();
}

[[nodiscard]] QString FormatSize(qint64 bytes) {
	return u"%1 MiB"_q.arg(
		QString::number(bytes / (1024.0 * 1024.0), 'f', 1));
}

[[nodiscard]] QString ShortHash(const QString &hex) {
	return hex.size() >= 10 ? hex.left(10) : hex;
}

[[nodiscard]] QString ComputeFileSha256(const QString &filePath) {
	QFile f(filePath);
	if (!f.open(QIODevice::ReadOnly)) {
		return QString();
	}
	QCryptographicHash hash(QCryptographicHash::Sha256);
	if (!hash.addData(&f)) {
		return QString();
	}
	return QString::fromLatin1(hash.result().toHex()).toLower();
}

void ComputeFileSha256Async(
		const QString &filePath,
		std::function<void(QString)> done) {
	std::thread([filePath, done = std::move(done)]() mutable {
		auto hex = ComputeFileSha256(filePath);
		if (auto *app = QCoreApplication::instance()) {
			QMetaObject::invokeMethod(
				app,
				[hex = std::move(hex), done = std::move(done)]() mutable {
					done(std::move(hex));
				},
				Qt::QueuedConnection);
		}
	}).detach();
}

[[nodiscard]] bool ReplaceFileAtomic(
		const QString &src,
		const QString &dst,
		QString *backupOut = nullptr) {
	if (!QFile::exists(src)) {
		return true;
	}
	QDir().mkpath(QFileInfo(dst).absolutePath());
	if (QFile::exists(dst)) {
		auto backupPath = dst + u".old"_q;
		QFile::remove(backupPath);
		if (QFile::exists(backupPath)) {
			backupPath = dst + u".old."_q + QString::number(QCoreApplication::applicationPid());
		}
		if (!QFile::rename(dst, backupPath)) {
			return false;
		}
		if (backupOut) {
			*backupOut = backupPath;
		}
	}
	if (!QFile::rename(src, dst)) {
		if (backupOut && !backupOut->isEmpty()) {
			QFile::rename(*backupOut, dst);
		}
		return false;
	}
	return true;
}

void CleanupLegacyUpdateFiles() {
	const auto appDir = QCoreApplication::applicationDirPath();
	QFile::remove(appDir + u"/_apply_update.cmd"_q);
	QFile::remove(appDir + u"/_clover_update.zip"_q);
	QDir(appDir + u"/_update_staging"_q).removeRecursively();

	// Only sweep *.old / *.old.* in appDir and appDir/modules — never tdata\.
	auto cleanDir = [](const QString &dirPath) {
		QDir dir(dirPath);
		if (!dir.exists()) {
			return;
		}
		QDirIterator it(
			dirPath,
			{ u"*.old"_q, u"*.old.*"_q },
			QDir::Files,
			QDirIterator::Subdirectories);
		while (it.hasNext()) {
			QFile::remove(it.next());
		}
	};
	for (const auto &info : QDir(appDir).entryInfoList(QDir::Files)) {
		const auto name = info.fileName();
		if (name.endsWith(u".old"_q, Qt::CaseInsensitive)
			|| name.contains(u".old."_q, Qt::CaseInsensitive)) {
			QFile::remove(info.absoluteFilePath());
		}
	}
	cleanDir(appDir + u"/modules"_q);
}

[[nodiscard]] bool SwapStagedRelease(const QString &appDir, const QString &stageDir) {
	HoursGram::Proxy::StopWsProxy();

	const auto stagedExe = stageDir + u"/CloverGram.exe"_q;
	const auto liveExe = appDir + u"/CloverGram.exe"_q;
	QString exeBackup;
	if (!ReplaceFileAtomic(stagedExe, liveExe, &exeBackup)) {
		return false;
	}

	const auto stagedProxy = stageDir + u"/TgWsProxy_windows.exe"_q;
	if (QFile::exists(stagedProxy)) {
		ReplaceFileAtomic(stagedProxy, appDir + u"/TgWsProxy_windows.exe"_q);
	}

	const auto stagedModules = stageDir + u"/modules"_q;
	if (QDir(stagedModules).exists()) {
		const auto baseLen = stagedModules.size();
		QDirIterator it(
			stagedModules,
			QDir::Files,
			QDirIterator::Subdirectories);
		while (it.hasNext()) {
			const auto srcFile = it.next();
			const auto rel = srcFile.mid(baseLen);
			ReplaceFileAtomic(srcFile, appDir + u"/modules"_q + rel);
		}
	}
	QDir(stageDir).removeRecursively();
	return true;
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

[[nodiscard]] QString &SkippedHash() {
	static QString value;
	return value;
}

void ParseReleaseJson(
		const QJsonObject &releaseObj,
		QString *outManifestUrl,
		ReleaseInfo *outInfo) {
	outInfo->tag = releaseObj.value(u"tag_name"_q).toString();
	const auto assets = releaseObj.value(u"assets"_q).toArray();
	for (const auto &v : assets) {
		const auto a = v.toObject();
		const auto name = a.value(u"name"_q).toString();
		if (name == QString::fromLatin1(kManifestName)) {
			*outManifestUrl = a.value(u"url"_q).toString();
		} else if (name == QString::fromLatin1(kZipName)
				|| (outInfo->zipUrl.isEmpty()
					&& name.endsWith(u".zip"_q, Qt::CaseInsensitive))) {
			outInfo->zipUrl = a.value(u"url"_q).toString();
			outInfo->zipSize = a.value(u"size"_q).toInteger();
			outInfo->zipOctet = true;
			const auto digest = a.value(u"digest"_q).toString();
			if (digest.startsWith(u"sha256:"_q, Qt::CaseInsensitive)) {
				outInfo->zipSha256 = digest.mid(7).trimmed().toLower();
			}
		}
	}
}

void ApplyManifest(const QByteArray &data, ReleaseInfo *info) {
	const auto doc = QJsonDocument::fromJson(data);
	if (!doc.isObject()) {
		return;
	}
	const auto obj = doc.object();
	if (const auto c = obj.value(u"commit"_q).toString(); !c.isEmpty()) {
		info->commit = c;
	}
	if (const auto s = obj.value(u"short"_q).toString(); !s.isEmpty()) {
		info->shortSha = s;
	} else if (!info->commit.isEmpty()) {
		info->shortSha = info->commit.left(7);
	}
	if (const auto e = obj.value(u"exe_sha256"_q).toString(); !e.isEmpty()) {
		info->exeSha256 = e.trimmed().toLower();
	}
	if (const auto z = obj.value(u"zip_sha256"_q).toString(); !z.isEmpty()) {
		info->zipSha256 = z.trimmed().toLower();
	}
	if (const auto sz = obj.value(u"zip_size"_q).toInteger(); sz > 0) {
		info->zipSize = sz;
	}
	info->builtAt = obj.value(u"built_at"_q).toString();
}

void FetchLatestReleaseInfo(
		QNetworkAccessManager *net,
		const QString &token,
		std::function<void(ReleaseInfo, QString, int)> done) {
	const auto url = u"https://api.github.com/repos/%1/releases/latest"_q.arg(
		QString::fromLatin1(kRepo));
	auto *reply = net->get(MakeGithubRequest(url, token));
	QObject::connect(reply, &QNetworkReply::finished, net, [net, reply, token, done = std::move(done)]() mutable {
		reply->deleteLater();
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (code == 401 || code == 403) {
			done({}, u"GitHub token required for private repo."_q, code);
			return;
		}
		if (code == 404) {
			done({}, u"No release published yet."_q, code);
			return;
		}
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			done({}, code > 0 ? u"GitHub error (HTTP %1)."_q.arg(code) : reply->errorString(), code);
			return;
		}
		const auto obj = QJsonDocument::fromJson(body).object();
		QString manifestUrl;
		ReleaseInfo info;
		ParseReleaseJson(obj, &manifestUrl, &info);
		if (info.zipUrl.isEmpty()) {
			done({}, u"No Windows zip asset in latest release."_q, 404);
			return;
		}
		if (manifestUrl.isEmpty()) {
			done(std::move(info), QString(), 200);
			return;
		}
		auto *mReply = net->get(MakeGithubRequest(manifestUrl, token, true));
		QObject::connect(mReply, &QNetworkReply::finished, net, [mReply, info, done = std::move(done)]() mutable {
			mReply->deleteLater();
			const auto mCode = mReply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			if (mReply->error() == QNetworkReply::NoError && mCode == 200) {
				ApplyManifest(mReply->readAll(), &info);
			}
			done(std::move(info), QString(), 200);
		});
	});
}

class UpdaterBox final : public Ui::BoxContent {
public:
	UpdaterBox(
		QWidget *,
		std::optional<ReleaseInfo> prefetched = std::nullopt,
		QString localExeHash = QString(),
		bool startImmediately = false,
		bool compactPrompt = false)
	: _prefetched(std::move(prefetched))
	, _localExeHash(std::move(localExeHash))
	, _startImmediately(startImmediately)
	, _compactPrompt(compactPrompt) {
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
			"QLabel#updHash { color: #a1a1a6; font-size: 11px; font-family: Consolas, monospace; }"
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

		auto *title = new QLabel(
			_compactPrompt ? u"Update CloverGram"_q : u"Updates"_q,
			panel);
		title->setObjectName(QString::fromLatin1("updTitle"));
		layout->addWidget(title);

		_status = new QLabel(u"Ready."_q, panel);
		_status->setObjectName(QString::fromLatin1("updMuted"));
		_status->setWordWrap(true);
		layout->addWidget(_status);

		_hashLabel = new QLabel(panel);
		_hashLabel->setObjectName(QString::fromLatin1("updHash"));
		_hashLabel->setWordWrap(true);
		_hashLabel->hide();
		layout->addWidget(_hashLabel);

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
		auto *releasesBtn = new QPushButton(u"GitHub"_q, panel);
		if (_compactPrompt) {
			_checkBtn->hide();
		}
		auto *closeBtn = new QPushButton(
			_compactPrompt ? u"Later"_q : u"Close"_q,
			panel);
		btnRow->addWidget(_checkBtn);
		btnRow->addWidget(_installBtn);
		btnRow->addWidget(releasesBtn);
		btnRow->addStretch();
		btnRow->addWidget(closeBtn);
		layout->addLayout(btnRow);

		_net = new QNetworkAccessManager(this);

		_syncHeight = [this, panel, layout] {
			layout->activate();
			setDimensions(420, std::max(125, layout->sizeHint().height()), true);
			panel->setGeometry(rect());
		};

		connect(releasesBtn, &QPushButton::clicked, this, [] {
			QDesktopServices::openUrl(
				QUrl(u"https://github.com/%1/releases"_q.arg(
					QString::fromLatin1(kRepo))));
		});
		connect(_checkBtn, &QPushButton::clicked, this, [this] {
			checkLatest();
		});
		connect(_installBtn, &QPushButton::clicked, this, [this] {
			downloadAndApply();
		});
		connect(closeBtn, &QPushButton::clicked, this, [this] {
			if (_compactPrompt && !_release.exeSha256.isEmpty()) {
				SkippedHash() = _release.exeSha256;
			}
			closeBox();
		});

		_panel = panel;
		_syncHeight();
		panel->show();

		if (_prefetched.has_value()) {
			_release = *_prefetched;
			showUpdateAvailable();
			if (_startImmediately) {
				QTimer::singleShot(150, this, [this] {
					downloadAndApply();
				});
			}
		} else {
			checkLatest();
		}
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

	void showHashLine(const QString &text) {
		_hashLabel->setText(text);
		_hashLabel->setVisible(!text.isEmpty());
		if (_syncHeight) {
			_syncHeight();
		}
	}

	void showUpdateAvailable() {
		const auto label = !_release.shortSha.isEmpty()
			? _release.shortSha
			: _release.tag;
		_installBtn->show();
		_installBtn->setEnabled(true);
		setStatus(
			u"New build %1 (%2) ready."_q.arg(label, FormatSize(_release.zipSize)),
			false);
		if (!_release.exeSha256.isEmpty() && !_localExeHash.isEmpty()) {
			showHashLine(
				u"SHA-256: %1 -> %2"_q.arg(
					ShortHash(_localExeHash),
					ShortHash(_release.exeSha256)));
		} else if (!_release.exeSha256.isEmpty()) {
			showHashLine(u"SHA-256: %1"_q.arg(ShortHash(_release.exeSha256)));
		} else if (!_release.zipSha256.isEmpty()) {
			showHashLine(u"ZIP SHA-256: %1"_q.arg(ShortHash(_release.zipSha256)));
		}
	}

	void checkLatest() {
		if (_reply) {
			_reply->abort();
			_reply->deleteLater();
		}
		_installBtn->hide();
		_checkBtn->setEnabled(false);
		_progress->hide();
		showHashLine(QString());
		setStatus(u"Checking GitHub..."_q, false);

		const auto token = LoadConfig().token;
		const auto exePath = QCoreApplication::applicationFilePath();
		QPointer<UpdaterBox> self(this);
		ComputeFileSha256Async(exePath, [self, token](QString localHash) {
			if (!self) {
				return;
			}
			self->_localExeHash = std::move(localHash);
			FetchLatestReleaseInfo(
				self->_net,
				token,
				[self, token](ReleaseInfo info, QString err, int code) {
					if (!self) {
						return;
					}
					if (!err.isEmpty()) {
						self->_checkBtn->setEnabled(true);
						self->setStatus(err, true);
						return;
					}
					self->_checkBtn->setEnabled(true);
					self->_release = std::move(info);
					if (!self->_release.exeSha256.isEmpty()
						&& !self->_localExeHash.isEmpty()
						&& self->_release.exeSha256 == self->_localExeHash) {
						const auto label = !self->_release.shortSha.isEmpty()
							? self->_release.shortSha
							: self->_release.tag;
						self->setStatus(u"Up to date (%1)."_q.arg(label), false);
						self->showHashLine(
							u"SHA-256: %1"_q.arg(ShortHash(self->_localExeHash)));
						return;
					}
					self->showUpdateAvailable();
				});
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
				setStatus(u"No releases or successful builds found."_q, true);
				return;
			}
			const auto run = runs[0].toObject();
			const auto runId = run.value(u"id"_q).toInteger();
			const auto sha = run.value(u"head_sha"_q).toString();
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
					if (a.value(u"name"_q).toString()
							== QString::fromLatin1(kLegacyArtifactName)) {
						_release = ReleaseInfo{
							.tag = u"ci"_q,
							.commit = sha,
							.shortSha = sha.left(7),
							.zipUrl = a.value(u"archive_download_url"_q).toString(),
							.zipSize = a.value(u"size_in_bytes"_q).toInteger(),
							.zipOctet = false,
						};
						showUpdateAvailable();
						return;
					}
				}
				setStatus(u"No release artifact in latest build."_q, true);
			});
		});
	}

	void downloadAndApply() {
		if (_release.zipUrl.isEmpty()) {
			return;
		}
		_installBtn->setEnabled(false);
		_checkBtn->setEnabled(false);
		_progress->setRange(0, 100);
		_progress->setValue(0);
		_progress->show();
		const auto label = !_release.shortSha.isEmpty()
			? _release.shortSha
			: _release.tag;
		setStatus(u"Downloading %1..."_q.arg(label), false);

		const auto appDir = QCoreApplication::applicationDirPath();
		const auto zipPath = appDir + u"/_clover_update.zip"_q;
		auto file = std::make_shared<QSaveFile>(zipPath);
		if (!file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
			_installBtn->setEnabled(true);
			_checkBtn->setEnabled(true);
			setStatus(u"Cannot write update archive."_q, true);
			return;
		}

		const auto token = LoadConfig().token;
		auto *reply = _net->get(MakeGithubRequest(_release.zipUrl, token, _release.zipOctet));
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

			setStatus(u"Verifying SHA-256..."_q, false);
			const auto expectedZip = _release.zipSha256;
			const auto expectedExe = _release.exeSha256;
			QPointer<UpdaterBox> self(this);
			ComputeFileSha256Async(zipPath, [self, appDir, zipPath, expectedZip, expectedExe](QString actualZip) {
				if (!self) {
					QFile::remove(zipPath);
					return;
				}
				if (expectedZip.isEmpty() || expectedExe.isEmpty()) {
					QFile::remove(zipPath);
					self->_installBtn->setEnabled(true);
					self->_checkBtn->setEnabled(true);
					self->setStatus(u"Missing SHA-256 manifest. Aborted."_q, true);
					return;
				}
				if (actualZip != expectedZip) {
					QFile::remove(zipPath);
					self->_installBtn->setEnabled(true);
					self->_checkBtn->setEnabled(true);
					self->setStatus(u"SHA-256 mismatch (archive). Aborted."_q, true);
					self->showHashLine(
						u"Expected %1, got %2"_q.arg(
							ShortHash(expectedZip),
							ShortHash(actualZip)));
					return;
				}

				self->setStatus(u"Extracting..."_q, false);
				const auto stageDir = appDir + u"/_update_staging"_q;
				QDir(stageDir).removeRecursively();
				const auto qZip = QString(zipPath).replace(QLatin1Char('\''), u"''"_q);
				const auto qStage = QString(stageDir).replace(QLatin1Char('\''), u"''"_q);
				const auto psCmd = u"$ErrorActionPreference='Stop';"
					"Add-Type -AssemblyName System.IO.Compression.FileSystem;"
					"$dst=[IO.Path]::GetFullPath('%2').TrimEnd('\\')+'\\';"
					"$z=[IO.Compression.ZipFile]::OpenRead('%1');"
					"try{"
					"foreach($e in $z.Entries){"
					"$n=$e.FullName.Replace('/','\\');"
					"if([IO.Path]::IsPathRooted($n) -or $n.Contains('..')){throw 'Unsafe zip entry'};"
					"$t=[IO.Path]::GetFullPath((Join-Path $dst $n));"
					"if(-not $t.StartsWith($dst,[StringComparison]::OrdinalIgnoreCase)){throw 'Zip slip'};"
					"if($e.Name -eq ''){[void][IO.Directory]::CreateDirectory($t)}"
					"else{[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($t));"
					"[IO.Compression.ZipFileExtensions]::ExtractToFile($e,$t,$true)}}"
					"}finally{$z.Dispose()}"_q
					.arg(qZip, qStage);
				const auto ec = QProcess::execute(
					u"powershell.exe"_q,
					{ u"-NoProfile"_q, u"-Command"_q, psCmd });
				QFile::remove(zipPath);
				const auto stagedExe = stageDir + u"/CloverGram.exe"_q;
				if (ec != 0 || !QFile::exists(stagedExe)) {
					QDir(stageDir).removeRecursively();
					self->_installBtn->setEnabled(true);
					self->_checkBtn->setEnabled(true);
					self->setStatus(u"Extract failed (archive invalid)."_q, true);
					return;
				}

				if (!expectedExe.isEmpty()) {
					const auto actualExe = ComputeFileSha256(stagedExe);
					if (actualExe != expectedExe) {
						QDir(stageDir).removeRecursively();
						self->_installBtn->setEnabled(true);
						self->_checkBtn->setEnabled(true);
						self->setStatus(u"SHA-256 mismatch (CloverGram.exe). Aborted."_q, true);
						self->showHashLine(
							u"Expected %1, got %2"_q.arg(
								ShortHash(expectedExe),
								ShortHash(actualExe)));
						return;
					}
				}

				// Swap binaries & modules in-process (Windows allows renaming running exes/DLLs).
				// Zero cmd.exe, zero _apply_update.cmd, zero TOCTOU window, never touches tdata\ or *.ckey.
				if (!SwapStagedRelease(appDir, stageDir)) {
					QDir(stageDir).removeRecursively();
					self->_installBtn->setEnabled(true);
					self->_checkBtn->setEnabled(true);
					self->setStatus(u"Failed to replace CloverGram.exe."_q, true);
					return;
				}
				const auto liveExe = appDir + u"/CloverGram.exe"_q;
				QProcess::startDetached(liveExe, {});
				self->closeBox();
				Core::Quit();
			});
		});
	}

	QWidget *_panel = nullptr;
	QLabel *_status = nullptr;
	QLabel *_hashLabel = nullptr;
	QProgressBar *_progress = nullptr;
	QPushButton *_checkBtn = nullptr;
	QPushButton *_installBtn = nullptr;
	QNetworkAccessManager *_net = nullptr;
	QPointer<QNetworkReply> _reply;
	ReleaseInfo _release;
	std::optional<ReleaseInfo> _prefetched;
	QString _localExeHash;
	bool _startImmediately = false;
	bool _compactPrompt = false;
	std::function<void()> _syncHeight;
};

struct AutoCheckState {
	std::weak_ptr<Ui::Show> show;
	QNetworkAccessManager *net = nullptr;
	QTimer *timer = nullptr;
	bool checking = false;
};

[[nodiscard]] AutoCheckState &GetAutoState() {
	static AutoCheckState state;
	return state;
}

void RunSilentCheck() {
	auto &state = GetAutoState();
	if (state.checking || !state.net) {
		return;
	}
	const auto cfg = LoadConfig();
	if (!cfg.autoCheck) {
		return;
	}
	const auto show = state.show.lock();
	if (!show || !show->valid()) {
		return;
	}
	state.checking = true;
	const auto token = cfg.token;
	const auto autoInstall = cfg.autoInstall;
	const auto exePath = QCoreApplication::applicationFilePath();

	ComputeFileSha256Async(exePath, [token, autoInstall](QString localHash) {
		auto &st = GetAutoState();
		if (!st.net || localHash.isEmpty()) {
			st.checking = false;
			return;
		}
		FetchLatestReleaseInfo(
			st.net,
			token,
			[localHash, autoInstall](ReleaseInfo info, QString err, int) {
				auto &s = GetAutoState();
				s.checking = false;
				if (!err.isEmpty() || info.exeSha256.isEmpty()) {
					return;
				}
				if (info.exeSha256 == localHash) {
					return;
				}
				if (info.exeSha256 == SkippedHash()) {
					return;
				}
				const auto currentShow = s.show.lock();
				if (!currentShow || !currentShow->valid()) {
					return;
				}
				currentShow->show(Box<UpdaterBox>(
					std::move(info),
					std::move(localHash),
					autoInstall,
					!autoInstall));
			});
	});
}

} // namespace

void ShowUpdaterDialog(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return;
	}
	show->show(Box<UpdaterBox>());
}

void StartAutoCheck(std::shared_ptr<Ui::Show> show) {
	CleanupLegacyUpdateFiles();
	if (!show || !show->valid()) {
		return;
	}
	auto &state = GetAutoState();
	state.show = show;
	if (!state.net) {
		if (auto *app = QCoreApplication::instance()) {
			state.net = new QNetworkAccessManager(app);
		}
	}
	if (!state.timer) {
		if (auto *app = QCoreApplication::instance()) {
			state.timer = new QTimer(app);
			state.timer->setInterval(kCheckIntervalMs);
			QObject::connect(state.timer, &QTimer::timeout, app, [] {
				RunSilentCheck();
			});
			state.timer->start();
			QTimer::singleShot(kInitialCheckDelayMs, app, [] {
				RunSilentCheck();
			});
		}
	}
}

} // namespace HoursGram::Updater
