/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/virustotal/clover_virustotal.h"

#include "settings.h"
#include "ui/layers/box_content.h"
#include "ui/layers/show.h"

#include <QtCore/QBuffer>
#include <QtCore/QCryptographicHash>
#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QElapsedTimer>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QHash>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QMimeData>
#include <QtCore/QPointer>
#include <QtCore/QSaveFile>
#include <QtCore/QStringList>
#include <QtCore/QTimer>
#include <QtCore/QUrl>
#include <QtGui/QClipboard>
#include <QtGui/QDragEnterEvent>
#include <QtGui/QDropEvent>
#include <QtGui/QGuiApplication>
#include <QtGui/QPaintEvent>
#include <QtGui/QPainter>
#include <QtGui/QPen>
#include <QtGui/QResizeEvent>
#include <QtNetwork/QHttpMultiPart>
#include <QtNetwork/QHttpPart>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtWidgets/QAbstractItemView>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QFrame>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStyle>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QTableWidgetItem>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <functional>
#include <memory>
#include <vector>

namespace HoursGram::VirusTotal {
namespace {

constexpr auto kVtApiBase = "https://www.virustotal.com/api/v3";
constexpr auto kDirectUploadLimit = qint64(32) * 1024 * 1024;
constexpr auto kMaxUploadLimit = qint64(650) * 1024 * 1024;
constexpr auto kPollIntervalMs = 3500;
constexpr auto kMaxPollAttempts = 40;
constexpr auto kHashChunkBytes = qint64(4) * 1024 * 1024;
constexpr auto kCacheTtlSecs = qint64(7) * 24 * 60 * 60;
constexpr auto kPanelWidth = 920;
constexpr auto kPanelHeight = 620;

[[nodiscard]] QString CachePath() {
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return QString();
	}
	return working + u"tdata/clover_vt_cache.json"_q;
}

[[nodiscard]] QString VtUrlId(const QString &url) {
	return QString::fromLatin1(
		url.trimmed().toUtf8().toBase64(
			QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

[[nodiscard]] QString PathFingerprint(const QString &path) {
	const QFileInfo fi(path);
	if (!fi.exists() || !fi.isFile()) {
		return QString();
	}
	return u"%1|%2|%3"_q
		.arg(fi.absoluteFilePath())
		.arg(fi.size())
		.arg(fi.lastModified().toMSecsSinceEpoch());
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

[[nodiscard]] QNetworkRequest MakeVtRequest(
		const QString &url,
		const QString &apiKey) {
	QNetworkRequest req{ QUrl(url) };
	req.setRawHeader("x-apikey", apiKey.toUtf8());
	req.setRawHeader("Accept", "application/json");
	req.setHeader(QNetworkRequest::UserAgentHeader, u"CloverGram"_q);
	return req;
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

enum class Stage {
	Idle,
	Hashing,
	Lookup,
	NotFound,
	Uploading,
	Analyzing,
	Done,
	Error,
};

struct EngineRow {
	QString vendor;
	QString category;
	QString result;
	int sortRank = 3;
};

struct ScanReport {
	int malicious = 0;
	int suspicious = 0;
	int undetected = 0;
	int harmless = 0;
	int timeout = 0;
	int total = 0;
	QString fileType;
	QString md5;
	QString sha1;
	QString sha256;
	qint64 analysisDate = 0;
	std::vector<EngineRow> engines;
};

[[nodiscard]] int CategorySortRank(const QString &category) {
	if (category == u"malicious"_q) {
		return 0;
	}
	if (category == u"suspicious"_q) {
		return 1;
	}
	if (category == u"undetected"_q) {
		return 2;
	}
	if (category == u"harmless"_q) {
		return 3;
	}
	return 4;
}

[[nodiscard]] ScanReport ParseReport(
		const QJsonObject &stats,
		const QJsonObject &results,
		const QJsonObject &attrs = {},
		const QJsonObject &metaFileInfo = {}) {
	ScanReport out;
	out.malicious = stats.value(u"malicious"_q).toInt();
	out.suspicious = stats.value(u"suspicious"_q).toInt();
	out.undetected = stats.value(u"undetected"_q).toInt();
	out.harmless = stats.value(u"harmless"_q).toInt();
	out.timeout = stats.value(u"timeout"_q).toInt()
		+ stats.value(u"confirmed-timeout"_q).toInt()
		+ stats.value(u"failure"_q).toInt();
	out.total = out.malicious + out.suspicious + out.undetected + out.harmless;

	out.fileType = attrs.value(u"type_description"_q).toString();
	if (out.fileType.isEmpty()) {
		out.fileType = attrs.value(u"type_tag"_q).toString();
	}
	out.md5 = attrs.value(u"md5"_q).toString();
	if (out.md5.isEmpty()) {
		out.md5 = metaFileInfo.value(u"md5"_q).toString();
	}
	out.sha1 = attrs.value(u"sha1"_q).toString();
	if (out.sha1.isEmpty()) {
		out.sha1 = metaFileInfo.value(u"sha1"_q).toString();
	}
	out.sha256 = attrs.value(u"sha256"_q).toString();
	if (out.sha256.isEmpty()) {
		out.sha256 = metaFileInfo.value(u"sha256"_q).toString();
	}
	out.analysisDate = attrs.value(u"last_analysis_date"_q).toInteger();
	if (out.analysisDate <= 0) {
		out.analysisDate = attrs.value(u"date"_q).toInteger();
	}

	out.engines.reserve(static_cast<size_t>(results.size()));
	for (auto it = results.constBegin(); it != results.constEnd(); ++it) {
		const auto obj = it.value().toObject();
		const auto cat = obj.value(u"category"_q).toString();
		auto res = obj.value(u"result"_q).toString();
		if (res.isEmpty()) {
			res = (cat == u"undetected"_q)
				? u"Undetected"_q
				: (cat == u"harmless"_q ? u"Clean"_q : cat);
		}
		out.engines.push_back({
			.vendor = it.key(),
			.category = cat,
			.result = std::move(res),
			.sortRank = CategorySortRank(cat),
		});
	}
	std::sort(
		out.engines.begin(),
		out.engines.end(),
		[](const EngineRow &a, const EngineRow &b) {
			if (a.sortRank != b.sortRank) {
				return a.sortRank < b.sortRank;
			}
			return a.vendor.compare(b.vendor, Qt::CaseInsensitive) < 0;
		});
	return out;
}

class ScoreRing final : public QWidget {
public:
	explicit ScoreRing(QWidget *parent) : QWidget(parent) {
		setFixedSize(88, 88);
	}

	void setScore(int flagged, int total, bool busy) {
		_flagged = flagged;
		_total = total;
		_busy = busy;
		update();
	}

protected:
	void paintEvent(QPaintEvent *) override {
		QPainter p(this);
		p.setRenderHint(QPainter::Antialiasing);

		const auto rect = QRectF(8, 8, width() - 16, height() - 16);
		QPen trackPen(QColor(0x2e, 0x2e, 0x34), 6.0);
		trackPen.setCapStyle(Qt::RoundCap);
		p.setPen(trackPen);
		p.drawEllipse(rect);

		const auto accent = (_flagged > 0)
			? QColor(0xff, 0x5c, 0x5c)
			: (_busy ? QColor(0x8e, 0x8e, 0x98) : QColor(0xc7, 0xc7, 0xcc));
		if (_total > 0) {
			const auto span = (_flagged > 0)
				? -int(qRound(360.0 * 16.0 * std::min(1.0, double(_flagged) / _total)))
				: -360 * 16;
			QPen arcPen(accent, 6.0);
			arcPen.setCapStyle(Qt::RoundCap);
			p.setPen(arcPen);
			p.drawArc(rect, 90 * 16, span);
		}

		p.setPen(accent);
		auto f = font();
		f.setPointSize(19);
		f.setBold(true);
		p.setFont(f);
		p.drawText(
			QRectF(0, 16, width(), 34),
			Qt::AlignCenter,
			(_total > 0 || _busy) ? QString::number(_flagged) : u"–"_q);

		p.setPen(QColor(0x8e, 0x8e, 0x93));
		f.setPointSize(9);
		f.setBold(false);
		p.setFont(f);
		p.drawText(
			QRectF(0, 48, width(), 20),
			Qt::AlignCenter,
			(_total > 0) ? u"/ %1"_q.arg(_total) : (_busy ? u"..."_q : u"VT"_q));
	}

private:
	int _flagged = 0;
	int _total = 0;
	bool _busy = false;
};

class ScannerPanel final : public QWidget {
public:
	explicit ScannerPanel(QWidget *parent, std::function<void()> onClose);
	~ScannerPanel() override;

	void startFileScan(const QString &filePath, const QString &displayName);
	void startBytesScan(const QByteArray &data, const QString &displayName);
	void startUrlScan(const QString &url);
	void focusApiKey();

protected:
	void dragEnterEvent(QDragEnterEvent *event) override;
	void dropEvent(QDropEvent *event) override;

private:
	void buildUi();
	void applyStyle();
	void abortActive();
	void setStage(Stage stage, const QString &message);
	void beginIncrementalHash(const QString &filePath, const QString &displayName);
	void stepIncrementalHash();
	void startHashLookup();
	void startUrlLookup();
	void beginUpload();
	void beginUrlSubmit();
	void postMultipart(const QString &uploadUrl);
	void startAnalysisPolling();
	void pollAnalysisOnce();
	void triggerReanalyze();
	void renderReport(const ScanReport &report, bool finalState);
	void cacheCurrentReport(const ScanReport &report);
	[[nodiscard]] bool tryShowCached(const QString &cacheKey);
	void applyEngineFilter();
	void updateStatsUi(const ScanReport &r);
	[[nodiscard]] QString currentApiKey() const;
	[[nodiscard]] bool ensureKeySaved();

	std::function<void()> _onClose;
	QNetworkAccessManager *_net = nullptr;
	QTimer *_hashTimer = nullptr;
	QTimer *_pollTimer = nullptr;
	QTimer *_elapsedTimer = nullptr;
	QElapsedTimer _clock;

	QPointer<QNetworkReply> _activeReply;
	std::unique_ptr<QFile> _hashFile;
	std::unique_ptr<QCryptographicHash> _hasher;
	QByteArray _hashBuffer;
	qint64 _hashDone = 0;

	QString _filePath;
	QByteArray _bytes;
	QString _displayName;
	qint64 _fileSize = 0;
	QString _sha256;
	QString _scanUrl;
	QString _urlId;
	bool _isUrlScan = false;
	QString _analysisId;
	int _pollCount = 0;
	Stage _stage = Stage::Idle;
	ScanReport _lastReport;
	bool _hasReport = false;

	QLineEdit *_keyEdit = nullptr;
	QLabel *_keyStatus = nullptr;
	QWidget *_progressRow = nullptr;
	QProgressBar *_progress = nullptr;
	QLabel *_statusLabel = nullptr;

	QFrame *_emptyPane = nullptr;
	QFrame *_reportPane = nullptr;
	ScoreRing *_ring = nullptr;
	QLabel *_verdictLabel = nullptr;
	QLabel *_fileMetaLabel = nullptr;
	QLabel *_hashesLabel = nullptr;
	QPushButton *_uploadBtn = nullptr;
	QPushButton *_reanalyzeBtn = nullptr;
	QPushButton *_copyHashBtn = nullptr;
	QPushButton *_copyLinkBtn = nullptr;

	QLabel *_statMal = nullptr;
	QLabel *_statSus = nullptr;
	QLabel *_statUnd = nullptr;
	QLabel *_statHrm = nullptr;

	QLineEdit *_filterEdit = nullptr;
	QTableWidget *_table = nullptr;
};

ScannerPanel::ScannerPanel(QWidget *parent, std::function<void()> onClose)
: QWidget(parent)
, _onClose(std::move(onClose))
, _net(new QNetworkAccessManager(this))
, _hashTimer(new QTimer(this))
, _pollTimer(new QTimer(this))
, _elapsedTimer(new QTimer(this)) {
	setAcceptDrops(true);
	_hashTimer->setInterval(0);
	_pollTimer->setSingleShot(true);
	_elapsedTimer->setInterval(1000);

	connect(_hashTimer, &QTimer::timeout, this, [this] {
		stepIncrementalHash();
	});
	connect(_pollTimer, &QTimer::timeout, this, [this] {
		pollAnalysisOnce();
	});
	connect(_elapsedTimer, &QTimer::timeout, this, [this] {
		if (_stage == Stage::Analyzing) {
			const auto secs = _clock.elapsed() / 1000;
			const auto suffix = (_hasReport && _lastReport.total > 0)
				? u" · %1 engines"_q.arg(_lastReport.total)
				: QString();
			_statusLabel->setText(u"Analyzing %1s%2"_q.arg(secs).arg(suffix));
		}
	});

	applyStyle();
	buildUi();
	setStage(Stage::Idle, QString());
}

ScannerPanel::~ScannerPanel() {
	abortActive();
}

void ScannerPanel::applyStyle() {
	setObjectName(QString::fromLatin1("vtRoot"));
	setStyleSheet(QString::fromLatin1(
		"#vtRoot { background-color: #18181b; color: #e5e5e7; }"
		"QLabel { color: #e5e5e7; font-size: 13px; }"
		"QLabel#vtTitle { font-size: 17px; font-weight: 600; color: #f2f2f4; }"
		"QLabel#vtMuted { color: #8e8e93; font-size: 12px; }"
		"QLabel#vtMono { color: #b8b8be; font-size: 11px; "
		"font-family: Consolas, 'Cascadia Mono', monospace; }"
		"QLabel#vtVerdict { font-size: 15px; font-weight: 600; color: #f2f2f4; }"
		"QLabel#vtVerdictBad { font-size: 15px; font-weight: 600; color: #ff5c5c; }"
		"QLabel#vtStat { color: #c7c7cc; font-size: 12px; padding: 4px 10px; "
		"background-color: #202024; border: 1px solid #2e2e34; border-radius: 5px; }"
		"QLabel#vtStatBad { color: #ff5c5c; font-size: 12px; padding: 4px 10px; "
		"background-color: #281c1e; border: 1px solid #492a2e; border-radius: 5px; }"
		"QLabel#vtStatWarn { color: #e0a84b; font-size: 12px; padding: 4px 10px; "
		"background-color: #272219; border: 1px solid #473a25; border-radius: 5px; }"
		"QFrame#vtCard { background-color: #1f1f23; border: 1px solid #2d2d33; "
		"border-radius: 8px; }"
		"QFrame#vtDrop { background-color: #1b1b1f; border: 1px dashed #383840; "
		"border-radius: 8px; }"
		"QLineEdit { background-color: #232328; color: #f2f2f4; "
		"border: 1px solid #33333a; border-radius: 6px; padding: 6px 10px; "
		"font-size: 12px; }"
		"QLineEdit:focus { border: 1px solid #585860; }"
		"QCheckBox { color: #a1a1a6; font-size: 12px; spacing: 6px; }"
		"QCheckBox::indicator { width: 13px; height: 13px; border-radius: 3px; "
		"border: 1px solid #48484f; background-color: #232328; }"
		"QCheckBox::indicator:checked { background-color: #8e8e93; "
		"border: 1px solid #a1a1a6; }"
		"QPushButton { background-color: #28282d; color: #e5e5e7; "
		"border: 1px solid #3a3a41; border-radius: 6px; padding: 6px 12px; "
		"font-size: 12px; }"
		"QPushButton:hover { background-color: #323239; }"
		"QPushButton:pressed { background-color: #222227; }"
		"QPushButton:disabled { color: #6c6c72; background-color: #202024; "
		"border: 1px solid #2b2b30; }"
		"QPushButton#vtClose { padding: 4px 10px; font-size: 14px; }"
		"QProgressBar { background-color: #232328; border: 1px solid #2f2f36; "
		"border-radius: 4px; height: 6px; text-align: center; color: transparent; }"
		"QProgressBar::chunk { background-color: #8e8e98; border-radius: 3px; }"
		"QTableWidget { background-color: #1b1b1f; color: #d8d8dc; "
		"alternate-background-color: #1f1f24; border: 1px solid #2d2d33; "
		"border-radius: 6px; gridline-color: #25252b; font-size: 12px; }"
		"QTableWidget::item { padding: 5px 8px; border-bottom: 1px solid #24242a; }"
		"QHeaderView::section { background-color: #222227; color: #9a9aa0; "
		"border: none; border-bottom: 1px solid #2f2f36; padding: 6px 8px; "
		"font-size: 11px; font-weight: 600; }"
		"QScrollBar:vertical { background: #1a1a1e; width: 10px; margin: 0; }"
		"QScrollBar::handle:vertical { background: #36363e; min-height: 24px; "
		"border-radius: 5px; }"
		"QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"));
}

void ScannerPanel::buildUi() {
	auto *root = new QVBoxLayout(this);
	root->setContentsMargins(18, 14, 18, 16);
	root->setSpacing(12);

	// Top bar
	auto *header = new QHBoxLayout();
	header->setSpacing(8);
	auto *title = new QLabel(u"VirusTotal"_q, this);
	title->setObjectName(QString::fromLatin1("vtTitle"));
	header->addWidget(title);

	auto *chooseBtn = new QPushButton(u"Choose file"_q, this);
	header->addWidget(chooseBtn);
	header->addStretch();

	_keyEdit = new QLineEdit(this);
	_keyEdit->setEchoMode(QLineEdit::Password);
	_keyEdit->setPlaceholderText(u"API key"_q);
	_keyEdit->setText(LoadApiKey());
	_keyEdit->setMinimumWidth(210);
	header->addWidget(_keyEdit);

	auto *showKey = new QCheckBox(u"Show"_q, this);
	header->addWidget(showKey);

	auto *saveKeyBtn = new QPushButton(u"Save"_q, this);
	header->addWidget(saveKeyBtn);

	_keyStatus = new QLabel(this);
	_keyStatus->setObjectName(QString::fromLatin1("vtMuted"));
	header->addWidget(_keyStatus);

	auto *closeBtn = new QPushButton(u"×"_q, this);
	closeBtn->setObjectName(QString::fromLatin1("vtClose"));
	header->addWidget(closeBtn);
	root->addLayout(header);

	connect(showKey, &QCheckBox::toggled, this, [this](bool shown) {
		_keyEdit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
	});
	connect(saveKeyBtn, &QPushButton::clicked, this, [this] {
		if (SaveApiKey(_keyEdit->text())) {
			_keyStatus->setText(
				_keyEdit->text().trimmed().isEmpty() ? u"Cleared"_q : u"Saved"_q);
		} else {
			_keyStatus->setText(u"Error"_q);
		}
	});
	connect(chooseBtn, &QPushButton::clicked, this, [this] {
		const auto picked = QFileDialog::getOpenFileName(
			this,
			u"Select file"_q);
		if (!picked.isEmpty()) {
			startFileScan(picked, QFileInfo(picked).fileName());
		}
	});
	connect(closeBtn, &QPushButton::clicked, this, [this] {
		if (_onClose) {
			_onClose();
		}
	});

	// Minimal live progress row (hidden when idle)
	_progressRow = new QWidget(this);
	auto *progLayout = new QVBoxLayout(_progressRow);
	progLayout->setContentsMargins(0, 0, 0, 0);
	progLayout->setSpacing(5);
	_statusLabel = new QLabel(_progressRow);
	_statusLabel->setObjectName(QString::fromLatin1("vtMuted"));
	_progress = new QProgressBar(_progressRow);
	_progress->setRange(0, 100);
	_progress->setValue(0);
	_progress->setFixedHeight(6);
	progLayout->addWidget(_statusLabel);
	progLayout->addWidget(_progress);
	_progressRow->hide();
	root->addWidget(_progressRow);

	// Minimal empty dropzone
	_emptyPane = new QFrame(this);
	_emptyPane->setObjectName(QString::fromLatin1("vtDrop"));
	auto *emptyLayout = new QVBoxLayout(_emptyPane);
	emptyLayout->addStretch();
	auto *dropTitle = new QLabel(u"Drop file"_q, _emptyPane);
	dropTitle->setAlignment(Qt::AlignCenter);
	dropTitle->setObjectName(QString::fromLatin1("vtVerdict"));
	emptyLayout->addWidget(dropTitle);
	emptyLayout->addStretch();
	root->addWidget(_emptyPane, 1);

	// Report pane
	_reportPane = new QFrame(this);
	_reportPane->hide();
	auto *repLayout = new QVBoxLayout(_reportPane);
	repLayout->setContentsMargins(0, 0, 0, 0);
	repLayout->setSpacing(10);

	auto *summaryCard = new QFrame(_reportPane);
	summaryCard->setObjectName(QString::fromLatin1("vtCard"));
	auto *sumLayout = new QHBoxLayout(summaryCard);
	sumLayout->setContentsMargins(16, 14, 16, 14);
	sumLayout->setSpacing(16);

	_ring = new ScoreRing(summaryCard);
	sumLayout->addWidget(_ring, 0, Qt::AlignVCenter);

	auto *metaCol = new QVBoxLayout();
	metaCol->setSpacing(5);
	_verdictLabel = new QLabel(summaryCard);
	_verdictLabel->setObjectName(QString::fromLatin1("vtVerdict"));
	_verdictLabel->setWordWrap(true);
	metaCol->addWidget(_verdictLabel);

	_fileMetaLabel = new QLabel(summaryCard);
	_fileMetaLabel->setObjectName(QString::fromLatin1("vtMuted"));
	_fileMetaLabel->setWordWrap(true);
	metaCol->addWidget(_fileMetaLabel);

	_hashesLabel = new QLabel(summaryCard);
	_hashesLabel->setObjectName(QString::fromLatin1("vtMono"));
	_hashesLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
	_hashesLabel->setWordWrap(true);
	metaCol->addWidget(_hashesLabel);

	auto *actions = new QHBoxLayout();
	actions->setSpacing(8);
	_uploadBtn = new QPushButton(u"Upload"_q, summaryCard);
	_uploadBtn->hide();
	_reanalyzeBtn = new QPushButton(u"Reanalyze"_q, summaryCard);
	_reanalyzeBtn->hide();
	_copyHashBtn = new QPushButton(u"Copy SHA-256"_q, summaryCard);
	_copyLinkBtn = new QPushButton(u"Copy link"_q, summaryCard);
	_copyLinkBtn->hide();
	actions->addWidget(_uploadBtn);
	actions->addWidget(_reanalyzeBtn);
	actions->addWidget(_copyHashBtn);
	actions->addWidget(_copyLinkBtn);
	actions->addStretch();
	metaCol->addLayout(actions);
	sumLayout->addLayout(metaCol, 1);
	repLayout->addWidget(summaryCard);

	connect(_uploadBtn, &QPushButton::clicked, this, [this] {
		if (_isUrlScan) {
			beginUrlSubmit();
		} else {
			beginUpload();
		}
	});
	connect(_reanalyzeBtn, &QPushButton::clicked, this, [this] {
		triggerReanalyze();
	});
	connect(_copyHashBtn, &QPushButton::clicked, this, [this] {
		if (auto *cb = QGuiApplication::clipboard()) {
			const auto val = _isUrlScan ? _scanUrl : _sha256;
			if (!val.isEmpty()) {
				cb->setText(val);
			}
		}
	});
	connect(_copyLinkBtn, &QPushButton::clicked, this, [this] {
		if (auto *cb = QGuiApplication::clipboard()) {
			if (_isUrlScan && !_urlId.isEmpty()) {
				cb->setText(u"https://www.virustotal.com/gui/url/%1"_q.arg(_urlId));
			} else if (!_sha256.isEmpty()) {
				cb->setText(u"https://www.virustotal.com/gui/file/%1"_q.arg(_sha256));
			}
		}
	});

	auto *statsRow = new QHBoxLayout();
	statsRow->setSpacing(8);
	_statMal = new QLabel(u"Malicious: 0"_q, _reportPane);
	_statSus = new QLabel(u"Suspicious: 0"_q, _reportPane);
	_statUnd = new QLabel(u"Undetected: 0"_q, _reportPane);
	_statHrm = new QLabel(u"Harmless: 0"_q, _reportPane);
	for (auto *lbl : { _statMal, _statSus, _statUnd, _statHrm }) {
		lbl->setObjectName(QString::fromLatin1("vtStat"));
		statsRow->addWidget(lbl);
	}
	statsRow->addStretch();
	_filterEdit = new QLineEdit(_reportPane);
	_filterEdit->setPlaceholderText(u"Filter..."_q);
	_filterEdit->setFixedWidth(180);
	statsRow->addWidget(_filterEdit);
	repLayout->addLayout(statsRow);
	connect(_filterEdit, &QLineEdit::textChanged, this, [this] {
		applyEngineFilter();
	});

	_table = new QTableWidget(0, 3, _reportPane);
	_table->setHorizontalHeaderLabels({
		u"Vendor"_q,
		u"Category"_q,
		u"Result"_q,
	});
	_table->setAlternatingRowColors(true);
	_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	_table->setShowGrid(false);
	_table->verticalHeader()->hide();
	_table->verticalHeader()->setDefaultSectionSize(28);
	_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
	_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
	_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
	_table->setColumnWidth(0, 210);
	repLayout->addWidget(_table, 1);

	root->addWidget(_reportPane, 1);
}

void ScannerPanel::dragEnterEvent(QDragEnterEvent *event) {
	if (event->mimeData() && event->mimeData()->hasUrls()) {
		for (const auto &u : event->mimeData()->urls()) {
			if (u.isLocalFile() && QFileInfo(u.toLocalFile()).isFile()) {
				event->acceptProposedAction();
				return;
			}
		}
	}
}

void ScannerPanel::dropEvent(QDropEvent *event) {
	if (!event->mimeData() || !event->mimeData()->hasUrls()) {
		return;
	}
	for (const auto &u : event->mimeData()->urls()) {
		if (u.isLocalFile()) {
			const auto path = u.toLocalFile();
			if (QFileInfo(path).isFile()) {
				startFileScan(path, QFileInfo(path).fileName());
				event->acceptProposedAction();
				return;
			}
		}
	}
}

QString ScannerPanel::currentApiKey() const {
	return _keyEdit->text().trimmed();
}

bool ScannerPanel::ensureKeySaved() {
	const auto key = currentApiKey();
	if (key.isEmpty()) {
		_keyStatus->setText(u"Required"_q);
		_keyEdit->setFocus();
		setStage(Stage::Error, u"API key required."_q);
		return false;
	}
	SaveApiKey(key);
	_keyStatus->setText(QString());
	return true;
}

void ScannerPanel::focusApiKey() {
	_keyEdit->setFocus();
	_keyEdit->selectAll();
}

void ScannerPanel::abortActive() {
	_hashTimer->stop();
	_pollTimer->stop();
	_elapsedTimer->stop();
	_hashFile.reset();
	_hasher.reset();
	if (_activeReply) {
		_activeReply->abort();
		_activeReply->deleteLater();
		_activeReply = nullptr;
	}
}

void ScannerPanel::setStage(Stage stage, const QString &message) {
	_stage = stage;
	if (stage == Stage::Idle) {
		_progressRow->hide();
		return;
	}
	_progressRow->show();
	_statusLabel->setText(message);

	switch (stage) {
	case Stage::Idle:
		break;
	case Stage::Hashing:
	case Stage::Uploading:
		_progress->setRange(0, 100);
		break;
	case Stage::Lookup:
	case Stage::Analyzing:
		_progress->setRange(0, 0);
		break;
	case Stage::NotFound:
		_progress->setRange(0, 100);
		_progress->setValue(50);
		break;
	case Stage::Done:
		_progress->setRange(0, 100);
		_progress->setValue(100);
		break;
	case Stage::Error:
		_progress->setRange(0, 100);
		_progress->setValue(0);
		break;
	}
}

void ScannerPanel::startFileScan(
		const QString &filePath,
		const QString &displayName) {
	abortActive();
	_isUrlScan = false;
	_scanUrl.clear();
	_urlId.clear();
	_filePath = filePath;
	_bytes.clear();
	_displayName = displayName.isEmpty() ? QFileInfo(filePath).fileName() : displayName;
	_sha256.clear();
	_analysisId.clear();
	_hasReport = false;
	_lastReport = {};
	_table->setRowCount(0);
	_uploadBtn->setText(u"Upload"_q);
	_uploadBtn->hide();
	_reanalyzeBtn->hide();
	_copyLinkBtn->hide();
	_copyHashBtn->setText(u"Copy SHA-256"_q);

	_emptyPane->hide();
	_reportPane->show();
	_ring->setScore(0, 0, true);
	_verdictLabel->setObjectName(QString::fromLatin1("vtVerdict"));
	_verdictLabel->style()->unpolish(_verdictLabel);
	_verdictLabel->style()->polish(_verdictLabel);
	_verdictLabel->setText(u"Hashing..."_q);
	_fileMetaLabel->setText(_displayName);
	_hashesLabel->setText(QString());

	if (!ensureKeySaved()) {
		_verdictLabel->setText(u"API key required"_q);
		return;
	}
	beginIncrementalHash(filePath, _displayName);
}

void ScannerPanel::startBytesScan(
		const QByteArray &data,
		const QString &displayName) {
	abortActive();
	_isUrlScan = false;
	_scanUrl.clear();
	_urlId.clear();
	_filePath.clear();
	_bytes = data;
	_displayName = displayName.isEmpty() ? u"file.bin"_q : displayName;
	_fileSize = data.size();
	_sha256.clear();
	_analysisId.clear();
	_hasReport = false;
	_lastReport = {};
	_table->setRowCount(0);
	_uploadBtn->setText(u"Upload"_q);
	_uploadBtn->hide();
	_reanalyzeBtn->hide();
	_copyLinkBtn->hide();
	_copyHashBtn->setText(u"Copy SHA-256"_q);

	_emptyPane->hide();
	_reportPane->show();
	_ring->setScore(0, 0, true);
	_verdictLabel->setObjectName(QString::fromLatin1("vtVerdict"));
	_verdictLabel->style()->unpolish(_verdictLabel);
	_verdictLabel->style()->polish(_verdictLabel);
	_verdictLabel->setText(u"Checking..."_q);
	_fileMetaLabel->setText(u"%1 · %2"_q.arg(_displayName, FormatSize(_fileSize)));

	if (!ensureKeySaved()) {
		_verdictLabel->setText(u"API key required"_q);
		return;
	}
	_sha256 = QString::fromLatin1(
		QCryptographicHash::hash(_bytes, QCryptographicHash::Sha256).toHex());
	_hashesLabel->setText(u"SHA-256: %1"_q.arg(_sha256));
	if (tryShowCached(_sha256)) {
		return;
	}
	startHashLookup();
}

void ScannerPanel::startUrlScan(const QString &url) {
	abortActive();
	_isUrlScan = true;
	_scanUrl = url.trimmed();
	_urlId = VtUrlId(_scanUrl);
	_filePath.clear();
	_bytes.clear();
	_fileSize = 0;
	_displayName = _scanUrl;
	_sha256.clear();
	_analysisId.clear();
	_hasReport = false;
	_lastReport = {};
	_table->setRowCount(0);
	_uploadBtn->setText(u"Scan URL"_q);
	_uploadBtn->hide();
	_reanalyzeBtn->hide();
	_copyLinkBtn->hide();
	_copyHashBtn->setText(u"Copy URL"_q);

	_emptyPane->hide();
	_reportPane->show();
	_ring->setScore(0, 0, true);
	_verdictLabel->setObjectName(QString::fromLatin1("vtVerdict"));
	_verdictLabel->style()->unpolish(_verdictLabel);
	_verdictLabel->style()->polish(_verdictLabel);
	_verdictLabel->setText(u"Checking..."_q);
	_fileMetaLabel->setText(u"URL"_q);
	_hashesLabel->setText(_scanUrl);

	if (!ensureKeySaved()) {
		_verdictLabel->setText(u"API key required"_q);
		return;
	}
	if (tryShowCached(u"url:%1"_q.arg(_urlId))) {
		return;
	}
	startUrlLookup();
}

void ScannerPanel::beginIncrementalHash(
		const QString &filePath,
		const QString &displayName) {
	auto f = std::make_unique<QFile>(filePath);
	if (!f->open(QIODevice::ReadOnly)) {
		setStage(Stage::Error, u"Cannot open file."_q);
		_verdictLabel->setText(u"Cannot read file"_q);
		_ring->setScore(0, 0, false);
		return;
	}
	_fileSize = f->size();
	_fileMetaLabel->setText(u"%1 · %2"_q.arg(displayName, FormatSize(_fileSize)));
	_hashFile = std::move(f);
	_hasher = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256);
	_hashBuffer.resize(kHashChunkBytes);
	_hashDone = 0;
	setStage(Stage::Hashing, u"Hashing 0%"_q);
	_progress->setValue(0);
	_hashTimer->start();
}

void ScannerPanel::stepIncrementalHash() {
	if (!_hashFile || !_hasher) {
		_hashTimer->stop();
		return;
	}
	const auto read = _hashFile->read(_hashBuffer.data(), kHashChunkBytes);
	if (read < 0) {
		_hashTimer->stop();
		_hashFile.reset();
		_hasher.reset();
		setStage(Stage::Error, u"Read error."_q);
		_verdictLabel->setText(u"Read failed"_q);
		_ring->setScore(0, 0, false);
		return;
	}
	if (read > 0) {
		_hasher->addData(QByteArrayView(_hashBuffer.constData(), read));
		_hashDone += read;
	}
	const auto pct = (_fileSize > 0)
		? int(std::min<qint64>(100, (_hashDone * 100) / _fileSize))
		: 100;
	_progress->setValue(pct);
	_statusLabel->setText(u"Hashing %1%"_q.arg(pct));

	if (_hashFile->atEnd() || (_fileSize >= 0 && _hashDone >= _fileSize)) {
		_hashTimer->stop();
		_sha256 = QString::fromLatin1(_hasher->result().toHex());
		_hashFile.reset();
		_hasher.reset();
		_hashBuffer.clear();
		_hashesLabel->setText(u"SHA-256: %1"_q.arg(_sha256));
		if (!tryShowCached(_sha256)) {
			startHashLookup();
		}
	}
}

void ScannerPanel::startHashLookup() {
	setStage(Stage::Lookup, u"Checking..."_q);
	_verdictLabel->setText(u"Checking..."_q);
	_uploadBtn->hide();
	_reanalyzeBtn->hide();

	const auto url = QString::fromLatin1(kVtApiBase) + u"/files/"_q + _sha256;
	auto *reply = _net->get(MakeVtRequest(url, currentApiKey()));
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (code == 404) {
			setStage(Stage::NotFound, u"Not found."_q);
			_ring->setScore(0, 0, false);
			_verdictLabel->setText(u"Not found"_q);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_ring->setScore(0, 0, false);
			_verdictLabel->setText(msg);
			return;
		}
		const auto data = QJsonDocument::fromJson(body).object().value(u"data"_q).toObject();
		const auto attrs = data.value(u"attributes"_q).toObject();
		auto report = ParseReport(
			attrs.value(u"last_analysis_stats"_q).toObject(),
			attrs.value(u"last_analysis_results"_q).toObject(),
			attrs);
		cacheCurrentReport(report);
		renderReport(report, true);
		setStage(Stage::Done, u"Done"_q);
	});
}

void ScannerPanel::startUrlLookup() {
	setStage(Stage::Lookup, u"Checking URL..."_q);
	_verdictLabel->setText(u"Checking..."_q);
	_uploadBtn->hide();
	_reanalyzeBtn->hide();

	const auto url = QString::fromLatin1(kVtApiBase) + u"/urls/"_q + _urlId;
	auto *reply = _net->get(MakeVtRequest(url, currentApiKey()));
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (code == 404) {
			setStage(Stage::NotFound, u"Not found."_q);
			_ring->setScore(0, 0, false);
			_verdictLabel->setText(u"Not found"_q);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_ring->setScore(0, 0, false);
			_verdictLabel->setText(msg);
			return;
		}
		const auto data = QJsonDocument::fromJson(body).object().value(u"data"_q).toObject();
		const auto attrs = data.value(u"attributes"_q).toObject();
		auto report = ParseReport(
			attrs.value(u"last_analysis_stats"_q).toObject(),
			attrs.value(u"last_analysis_results"_q).toObject(),
			attrs);
		cacheCurrentReport(report);
		renderReport(report, true);
		setStage(Stage::Done, u"Done"_q);
	});
}

void ScannerPanel::beginUrlSubmit() {
	if (!ensureKeySaved()) {
		return;
	}
	_uploadBtn->setEnabled(false);
	_uploadBtn->hide();
	_ring->setScore(0, 0, true);
	setStage(Stage::Uploading, u"Submitting URL..."_q);
	auto req = MakeVtRequest(
		QString::fromLatin1(kVtApiBase) + u"/urls"_q,
		currentApiKey());
	req.setHeader(
		QNetworkRequest::ContentTypeHeader,
		u"application/x-www-form-urlencoded"_q);
	const auto form = QByteArray("url=") + QUrl::toPercentEncoding(_scanUrl);
	auto *reply = _net->post(req, form);
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		const auto id = QJsonDocument::fromJson(body)
			.object()
			.value(u"data"_q)
			.toObject()
			.value(u"id"_q)
			.toString();
		if (id.isEmpty()) {
			setStage(Stage::Error, u"Unexpected response."_q);
			return;
		}
		_analysisId = id;
		startAnalysisPolling();
	});
}

void ScannerPanel::beginUpload() {
	if (!ensureKeySaved()) {
		return;
	}
	if (_fileSize <= 0 || _fileSize > kMaxUploadLimit) {
		setStage(Stage::Error, u"Max 650 MiB."_q);
		return;
	}
	_uploadBtn->setEnabled(false);
	_uploadBtn->hide();
	_ring->setScore(0, 0, true);
	_verdictLabel->setText(u"Uploading..."_q);

	if (_fileSize <= kDirectUploadLimit) {
		postMultipart(QString::fromLatin1(kVtApiBase) + u"/files"_q);
		return;
	}
	setStage(Stage::Uploading, u"Requesting URL..."_q);
	const auto url = QString::fromLatin1(kVtApiBase) + u"/files/upload_url"_q;
	auto *reply = _net->get(MakeVtRequest(url, currentApiKey()));
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		const auto uploadUrl = QJsonDocument::fromJson(body)
			.object()
			.value(u"data"_q)
			.toString();
		if (uploadUrl.isEmpty()) {
			setStage(Stage::Error, u"Missing upload URL."_q);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		const auto parsed = QUrl(uploadUrl);
		const auto host = parsed.host().toLower();
		if (parsed.scheme().compare(u"https"_q, Qt::CaseInsensitive) != 0
			|| !(host == u"virustotal.com"_q
				|| host.endsWith(u".virustotal.com"_q))) {
			setStage(Stage::Error, u"Refused untrusted upload URL."_q);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		postMultipart(uploadUrl);
	});
}

void ScannerPanel::postMultipart(const QString &uploadUrl) {
	auto *multi = new QHttpMultiPart(QHttpMultiPart::FormDataType);
	QHttpPart filePart;
	const auto safeName = SanitizeUploadFilename(_displayName);
	filePart.setRawHeader(
		"Content-Disposition",
		u"form-data; name=\"file\"; filename=\"%1\""_q.arg(safeName).toUtf8());
	filePart.setHeader(
		QNetworkRequest::ContentTypeHeader,
		u"application/octet-stream"_q);

	if (!_filePath.isEmpty()) {
		auto *file = new QFile(_filePath, multi);
		if (!file->open(QIODevice::ReadOnly)) {
			delete multi;
			setStage(Stage::Error, u"Cannot read file."_q);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		filePart.setBodyDevice(file);
	} else {
		auto *buf = new QBuffer(&_bytes, multi);
		buf->open(QIODevice::ReadOnly);
		filePart.setBodyDevice(buf);
	}
	multi->append(filePart);

	setStage(Stage::Uploading, u"Uploading 0%"_q);
	_progress->setValue(0);

	auto *reply = _net->post(MakeVtRequest(uploadUrl, currentApiKey()), multi);
	multi->setParent(reply);
	_activeReply = reply;

	connect(
		reply,
		&QNetworkReply::uploadProgress,
		this,
		[this](qint64 sent, qint64 total) {
			if (total > 0) {
				const auto pct = int(std::min<qint64>(100, (sent * 100) / total));
				_progress->setValue(pct);
				_statusLabel->setText(
					u"Uploading %1 / %2 (%3%)"_q.arg(
						FormatSize(sent),
						FormatSize(total),
						QString::number(pct)));
			}
		});

	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_ring->setScore(0, 0, false);
			_verdictLabel->setText(msg);
			_uploadBtn->setEnabled(true);
			_uploadBtn->show();
			return;
		}
		const auto id = QJsonDocument::fromJson(body)
			.object()
			.value(u"data"_q)
			.toObject()
			.value(u"id"_q)
			.toString();
		if (id.isEmpty()) {
			setStage(Stage::Error, u"Unexpected response."_q);
			return;
		}
		_analysisId = id;
		startAnalysisPolling();
	});
}

void ScannerPanel::triggerReanalyze() {
	const auto id = _isUrlScan ? _urlId : _sha256;
	if (id.isEmpty() || !ensureKeySaved()) {
		return;
	}
	_reanalyzeBtn->setEnabled(false);
	setStage(Stage::Lookup, u"Reanalyzing..."_q);
	const auto url = QString::fromLatin1(kVtApiBase)
		+ (_isUrlScan ? u"/urls/"_q : u"/files/"_q)
		+ id
		+ u"/analyse"_q;
	auto *reply = _net->post(MakeVtRequest(url, currentApiKey()), QByteArray());
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		_reanalyzeBtn->setEnabled(true);
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			setStage(Stage::Error, DescribeHttpError(code, reply, body));
			return;
		}
		const auto id = QJsonDocument::fromJson(body)
			.object()
			.value(u"data"_q)
			.toObject()
			.value(u"id"_q)
			.toString();
		if (id.isEmpty()) {
			setStage(Stage::Error, u"Unexpected response."_q);
			return;
		}
		_analysisId = id;
		startAnalysisPolling();
	});
}

void ScannerPanel::startAnalysisPolling() {
	_pollCount = 0;
	_clock.restart();
	_elapsedTimer->start();
	_verdictLabel->setText(u"Analyzing..."_q);
	_ring->setScore(0, 0, true);
	setStage(Stage::Analyzing, u"Analyzing 0s"_q);
	pollAnalysisOnce();
}

void ScannerPanel::pollAnalysisOnce() {
	if (_analysisId.isEmpty()) {
		return;
	}
	++_pollCount;
	if (_pollCount > kMaxPollAttempts) {
		_elapsedTimer->stop();
		setStage(Stage::Error, u"Timeout."_q);
		_ring->setScore(_lastReport.malicious, _lastReport.total, false);
		return;
	}
	const auto url = QString::fromLatin1(kVtApiBase)
		+ u"/analyses/"_q
		+ QString::fromLatin1(QUrl::toPercentEncoding(_analysisId));
	auto *reply = _net->get(MakeVtRequest(url, currentApiKey()));
	_activeReply = reply;
	connect(reply, &QNetworkReply::finished, this, [this, reply] {
		reply->deleteLater();
		if (_activeReply == reply) {
			_activeReply = nullptr;
		}
		if (reply->error() == QNetworkReply::OperationCanceledError) {
			return;
		}
		const auto code = reply->attribute(
			QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto body = reply->readAll();
		if (reply->error() != QNetworkReply::NoError || code != 200) {
			_elapsedTimer->stop();
			const auto msg = DescribeHttpError(code, reply, body);
			setStage(Stage::Error, msg);
			_verdictLabel->setText(msg);
			return;
		}
		const auto doc = QJsonDocument::fromJson(body).object();
		const auto attrs = doc.value(u"data"_q).toObject().value(u"attributes"_q).toObject();
		const auto metaFileInfo = doc.value(u"meta"_q).toObject().value(u"file_info"_q).toObject();
		const auto status = attrs.value(u"status"_q).toString();
		const auto stats = attrs.value(u"stats"_q).toObject();
		const auto results = attrs.value(u"results"_q).toObject();

		auto report = ParseReport(stats, results, attrs, metaFileInfo);
		const auto completed = (status == u"completed"_q);
		if (!report.engines.empty() || completed) {
			renderReport(report, completed);
		}
		if (completed) {
			_elapsedTimer->stop();
			cacheCurrentReport(report);
			setStage(Stage::Done, u"Done (%1s)"_q.arg(_clock.elapsed() / 1000));
			return;
		}
		_pollTimer->start(kPollIntervalMs);
	});
}

void ScannerPanel::updateStatsUi(const ScanReport &r) {
	const auto setPill = [](QLabel *lbl, const QString &text, const char *name) {
		lbl->setText(text);
		lbl->setObjectName(QString::fromLatin1(name));
		lbl->style()->unpolish(lbl);
		lbl->style()->polish(lbl);
	};
	setPill(
		_statMal,
		u"Malicious: %1"_q.arg(r.malicious),
		r.malicious > 0 ? "vtStatBad" : "vtStat");
	setPill(
		_statSus,
		u"Suspicious: %1"_q.arg(r.suspicious),
		r.suspicious > 0 ? "vtStatWarn" : "vtStat");
	setPill(_statUnd, u"Undetected: %1"_q.arg(r.undetected), "vtStat");
	setPill(_statHrm, u"Harmless: %1"_q.arg(r.harmless), "vtStat");
}

void ScannerPanel::renderReport(const ScanReport &report, bool finalState) {
	_lastReport = report;
	_hasReport = true;
	_uploadBtn->hide();
	_reanalyzeBtn->setVisible(finalState);
	_copyLinkBtn->show();

	_ring->setScore(report.malicious, report.total, !finalState);
	updateStatsUi(report);

	const auto bad = (report.malicious > 0);
	_verdictLabel->setObjectName(
		QString::fromLatin1(bad ? "vtVerdictBad" : "vtVerdict"));
	_verdictLabel->style()->unpolish(_verdictLabel);
	_verdictLabel->style()->polish(_verdictLabel);
	if (!finalState) {
		_verdictLabel->setText(
			u"%1 / %2 flagged..."_q.arg(report.malicious).arg(report.total));
	} else if (bad) {
		_verdictLabel->setText(
			u"%1 / %2 malicious"_q.arg(report.malicious).arg(report.total));
	} else if (report.suspicious > 0) {
		_verdictLabel->setText(
			u"0 / %1 malicious · %2 suspicious"_q
				.arg(report.total)
				.arg(report.suspicious));
	} else {
		_verdictLabel->setText(u"0 / %1 malicious"_q.arg(report.total));
	}

	QStringList metaParts;
	metaParts << _displayName;
	if (_fileSize > 0) {
		metaParts << FormatSize(_fileSize);
	}
	if (!report.fileType.isEmpty()) {
		metaParts << report.fileType;
	}
	if (report.analysisDate > 0) {
		const auto dt = QDateTime::fromSecsSinceEpoch(report.analysisDate).toLocalTime();
		metaParts << dt.toString(u"yyyy-MM-dd HH:mm"_q);
	}
	_fileMetaLabel->setText(metaParts.join(u" · "_q));

	QStringList hashLines;
	hashLines << u"SHA-256: %1"_q.arg(_sha256);
	if (!report.sha1.isEmpty()) {
		hashLines << u"SHA-1:   %1"_q.arg(report.sha1);
	}
	if (!report.md5.isEmpty()) {
		hashLines << u"MD5:     %1"_q.arg(report.md5);
	}
	_hashesLabel->setText(hashLines.join(QLatin1Char('\n')));

	applyEngineFilter();
}

void ScannerPanel::applyEngineFilter() {
	const auto query = _filterEdit->text().trimmed();
	_table->setUpdatesEnabled(false);
	_table->setRowCount(0);

	for (const auto &row : _lastReport.engines) {
		if (!query.isEmpty()
			&& !row.vendor.contains(query, Qt::CaseInsensitive)
			&& !row.result.contains(query, Qt::CaseInsensitive)
			&& !row.category.contains(query, Qt::CaseInsensitive)) {
			continue;
		}
		const auto idx = _table->rowCount();
		_table->insertRow(idx);

		auto *vItem = new QTableWidgetItem(row.vendor);
		auto *cItem = new QTableWidgetItem(row.category);
		auto *rItem = new QTableWidgetItem(row.result);

		if (row.category == u"malicious"_q) {
			const auto red = QColor(0xff, 0x5c, 0x5c);
			vItem->setForeground(red);
			cItem->setForeground(red);
			rItem->setForeground(red);
		} else if (row.category == u"suspicious"_q) {
			const auto amber = QColor(0xe0, 0xa8, 0x4b);
			cItem->setForeground(amber);
			rItem->setForeground(amber);
		} else if (row.category == u"undetected"_q || row.category == u"harmless"_q) {
			const auto muted = QColor(0x9a, 0x9a, 0xa0);
			cItem->setForeground(muted);
			rItem->setForeground(muted);
		} else {
			const auto dim = QColor(0x6e, 0x6e, 0x74);
			cItem->setForeground(dim);
			rItem->setForeground(dim);
		}

		_table->setItem(idx, 0, vItem);
		_table->setItem(idx, 1, cItem);
		_table->setItem(idx, 2, rItem);
	}
	_table->setUpdatesEnabled(true);
}

class VirusTotalBox final : public Ui::BoxContent {
public:
	VirusTotalBox(QWidget *) {
	}

	ScannerPanel *panel() const {
		return _panel;
	}

protected:
	void prepare() override {
		setNoContentMargin(true);
		setDimensions(kPanelWidth, kPanelHeight, true);
		_panel = new ScannerPanel(this, [this] {
			closeBox();
		});
		_panel->setGeometry(rect());
		_panel->show();
	}

	void resizeEvent(QResizeEvent *e) override {
		Ui::BoxContent::resizeEvent(e);
		if (_panel) {
			_panel->setGeometry(rect());
		}
	}

private:
	ScannerPanel *_panel = nullptr;
};

class MessageCardBox final : public Ui::BoxContent {
public:
	MessageCardBox(QWidget *, QString message)
	: _message(std::move(message)) {
	}

protected:
	void prepare() override {
		setNoContentMargin(true);
		auto *panel = new QWidget(this);
		panel->setObjectName(QString::fromLatin1("vtMsg"));
		panel->setStyleSheet(QString::fromLatin1(
			"#vtMsg { background-color: #1c1c1e; color: #e5e5e7; }"
			"QLabel { color: #e5e5e7; font-size: 13px; }"
			"QLabel#vtMsgTitle { font-size: 16px; font-weight: 600; color: #f2f2f4; }"
			"QPushButton { background-color: #28282d; color: #e5e5e7; "
			"border: 1px solid #3a3a41; border-radius: 6px; padding: 7px 14px; "
			"font-size: 13px; }"
			"QPushButton:hover { background-color: #323239; }"));
		auto *layout = new QVBoxLayout(panel);
		layout->setContentsMargins(20, 18, 20, 18);
		layout->setSpacing(12);
		auto *title = new QLabel(u"VirusTotal"_q, panel);
		title->setObjectName(QString::fromLatin1("vtMsgTitle"));
		layout->addWidget(title);
		auto *msg = new QLabel(_message, panel);
		msg->setWordWrap(true);
		layout->addWidget(msg);
		auto *row = new QHBoxLayout();
		row->addStretch();
		auto *closeBtn = new QPushButton(u"Close"_q, panel);
		row->addWidget(closeBtn);
		layout->addLayout(row);
		connect(closeBtn, &QPushButton::clicked, this, [this] {
			closeBox();
		});
		layout->activate();
		const auto h = std::max(130, panel->sizeHint().height());
		setDimensions(340, h, true);
		_panel = panel;
		_panel->setGeometry(rect());
		_panel->show();
	}

	void resizeEvent(QResizeEvent *e) override {
		Ui::BoxContent::resizeEvent(e);
		if (_panel) {
			_panel->setGeometry(rect());
		}
	}

private:
	QString _message;
	QWidget *_panel = nullptr;
};

QPointer<VirusTotalBox> &GlobalBox() {
	static QPointer<VirusTotalBox> box;
	return box;
}

ScannerPanel *EnsureEmbeddedPanel(std::shared_ptr<Ui::Show> show) {
	if (!show || !show->valid()) {
		return nullptr;
	}
	if (auto *existing = GlobalBox().data(); existing && existing->panel()) {
		existing->raise();
		return existing->panel();
	}
	const auto weak = show->show(Box<VirusTotalBox>());
	GlobalBox() = weak.get();
	return weak ? weak->panel() : nullptr;
}

struct VtCacheStore {
	bool loaded = false;
	QString loadedDir;
	QJsonObject entries;
	QHash<QString, QString> pathToHash;
};

VtCacheStore &CacheStore() {
	static VtCacheStore store;
	return store;
}

void EnsureCacheLoaded() {
	auto &s = CacheStore();
	const auto dir = cWorkingDir();
	if (s.loaded && s.loadedDir == dir) {
		return;
	}
	s.loaded = true;
	s.loadedDir = dir;
	s.entries = {};
	s.pathToHash.clear();
	const auto path = CachePath();
	if (path.isEmpty()) {
		return;
	}
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly)) {
		return;
	}
	const auto doc = QJsonDocument::fromJson(f.readAll());
	if (doc.isObject()) {
		s.entries = doc.object();
	}
}

void SaveCacheStore() {
	const auto path = CachePath();
	if (path.isEmpty()) {
		return;
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return;
	}
	const auto bytes = QJsonDocument(CacheStore().entries).toJson(QJsonDocument::Compact);
	if (f.write(bytes) == bytes.size()) {
		f.commit();
	}
}

[[nodiscard]] QJsonObject SerializeReport(const ScanReport &r) {
	QJsonObject o;
	o.insert(u"malicious"_q, r.malicious);
	o.insert(u"suspicious"_q, r.suspicious);
	o.insert(u"undetected"_q, r.undetected);
	o.insert(u"harmless"_q, r.harmless);
	o.insert(u"timeout"_q, r.timeout);
	o.insert(u"total"_q, r.total);
	o.insert(u"file_type"_q, r.fileType);
	o.insert(u"md5"_q, r.md5);
	o.insert(u"sha1"_q, r.sha1);
	o.insert(u"sha256"_q, r.sha256);
	o.insert(u"date"_q, r.analysisDate);
	o.insert(u"cached_at"_q, QDateTime::currentSecsSinceEpoch());
	QJsonArray arr;
	for (const auto &e : r.engines) {
		arr.append(QJsonArray{ e.vendor, e.category, e.result });
	}
	o.insert(u"engines"_q, arr);
	return o;
}

[[nodiscard]] ScanReport DeserializeReport(const QJsonObject &o) {
	ScanReport r;
	r.malicious = o.value(u"malicious"_q).toInt();
	r.suspicious = o.value(u"suspicious"_q).toInt();
	r.undetected = o.value(u"undetected"_q).toInt();
	r.harmless = o.value(u"harmless"_q).toInt();
	r.timeout = o.value(u"timeout"_q).toInt();
	r.total = o.value(u"total"_q).toInt();
	r.fileType = o.value(u"file_type"_q).toString();
	r.md5 = o.value(u"md5"_q).toString();
	r.sha1 = o.value(u"sha1"_q).toString();
	r.sha256 = o.value(u"sha256"_q).toString();
	r.analysisDate = o.value(u"date"_q).toInteger();
	for (const auto &v : o.value(u"engines"_q).toArray()) {
		const auto a = v.toArray();
		if (a.size() == 3) {
			const auto cat = a[1].toString();
			r.engines.push_back({
				.vendor = a[0].toString(),
				.category = cat,
				.result = a[2].toString(),
				.sortRank = CategorySortRank(cat),
			});
		}
	}
	return r;
}

[[nodiscard]] QString VerdictBadgeForKey(const QString &key) {
	EnsureCacheLoaded();
	const auto obj = CacheStore().entries.value(key).toObject();
	if (obj.isEmpty()) {
		return QString();
	}
	const auto cachedAt = obj.value(u"cached_at"_q).toInteger();
	if (QDateTime::currentSecsSinceEpoch() - cachedAt > kCacheTtlSecs) {
		return QString();
	}
	const auto total = obj.value(u"total"_q).toInt();
	if (total <= 0) {
		return QString();
	}
	return u"%1/%2"_q.arg(obj.value(u"malicious"_q).toInt()).arg(total);
}

void ScannerPanel::cacheCurrentReport(const ScanReport &report) {
	EnsureCacheLoaded();
	const auto key = _isUrlScan ? u"url:%1"_q.arg(_urlId) : _sha256;
	if (key.isEmpty()) {
		return;
	}
	CacheStore().entries.insert(key, SerializeReport(report));
	if (!_isUrlScan && !_filePath.isEmpty() && !_sha256.isEmpty()) {
		const auto fp = PathFingerprint(_filePath);
		if (!fp.isEmpty()) {
			CacheStore().pathToHash.insert(fp, _sha256);
		}
	}
	SaveCacheStore();
}

bool ScannerPanel::tryShowCached(const QString &cacheKey) {
	EnsureCacheLoaded();
	const auto obj = CacheStore().entries.value(cacheKey).toObject();
	if (obj.isEmpty()) {
		return false;
	}
	const auto cachedAt = obj.value(u"cached_at"_q).toInteger();
	if (QDateTime::currentSecsSinceEpoch() - cachedAt > kCacheTtlSecs) {
		return false;
	}
	const auto report = DeserializeReport(obj);
	if (report.total <= 0) {
		return false;
	}
	if (!_isUrlScan && !_filePath.isEmpty() && !_sha256.isEmpty()) {
		const auto fp = PathFingerprint(_filePath);
		if (!fp.isEmpty()) {
			CacheStore().pathToHash.insert(fp, _sha256);
		}
	}
	renderReport(report, true);
	setStage(Stage::Done, u"Cached"_q);
	return true;
}

} // namespace

QString CachedVerdictForFile(const QString &filePath) {
	EnsureCacheLoaded();
	const auto fp = PathFingerprint(filePath);
	if (fp.isEmpty()) {
		return QString();
	}
	const auto hash = CacheStore().pathToHash.value(fp);
	return hash.isEmpty() ? QString() : VerdictBadgeForKey(hash);
}

QString CachedVerdictForUrl(const QString &url) {
	if (url.trimmed().isEmpty()) {
		return QString();
	}
	return VerdictBadgeForKey(u"url:%1"_q.arg(VtUrlId(url)));
}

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

void ShowSettingsDialog(std::shared_ptr<Ui::Show> show) {
	auto *panel = EnsureEmbeddedPanel(show);
	if (panel && !HasApiKey()) {
		panel->focusApiKey();
	}
}

void ScanLocalFile(
		std::shared_ptr<Ui::Show> show,
		const QString &filePath,
		const QString &displayName) {
	if (auto *panel = EnsureEmbeddedPanel(show)) {
		panel->startFileScan(filePath, displayName);
	}
}

void ScanBytes(
		std::shared_ptr<Ui::Show> show,
		const QByteArray &data,
		const QString &displayName) {
	if (auto *panel = EnsureEmbeddedPanel(show)) {
		panel->startBytesScan(data, displayName);
	}
}

void ScanUrl(std::shared_ptr<Ui::Show> show, const QString &url) {
	if (auto *panel = EnsureEmbeddedPanel(show)) {
		panel->startUrlScan(url);
	}
}

void ShowNotDownloadedDialog(
		std::shared_ptr<Ui::Show> show,
		const QString &displayName) {
	if (!show || !show->valid()) {
		return;
	}
	const auto msg = displayName.isEmpty()
		? u"Download the file first."_q
		: u"Download \"%1\" first."_q.arg(displayName);
	show->show(Box<MessageCardBox>(msg));
}

} // namespace HoursGram::VirusTotal
