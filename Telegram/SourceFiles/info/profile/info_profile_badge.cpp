/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "info/profile/info_profile_badge.h"

#include "data/stickers/data_custom_emoji.h"
#include "data/data_changes.h"
#include "data/data_emoji_statuses.h"
#include "data/data_peer.h"
#include "data/data_session.h"
#include "data/data_user.h"
#include "info/profile/info_profile_emoji_status_panel.h"
#include "info/profile/info_profile_values.h"
#include "lang/lang_keys.h"
#include "main/main_session.h"
#include "settings.h"
#include "ui/text/text_custom_emoji.h"
#include "ui/widgets/buttons.h"
#include "ui/emoji_config.h"
#include "ui/painter.h"
#include "ui/power_saving.h"

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtGui/QClipboard>
#include <QtGui/QFontMetrics>
#include <QtGui/QGuiApplication>
#include <QtWidgets/QDialog>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QVBoxLayout>

#include "styles/style_info.h"

// HorusGram includes
#include "styles/style_ayu_icons.h"


namespace Info::Profile {
namespace {

[[nodiscard]] bool HasPremiumClick(const Badge::Content &content) {
	return content.badge == BadgeType::Premium
		|| (content.badge == BadgeType::Verified && content.emojiStatusId)
		|| (content.badge == BadgeType::Extera)
		|| (content.badge == BadgeType::ExteraSupporter)
		|| (content.badge == BadgeType::ExteraCustom);
}

constexpr auto kMaxBadgeEmojiLen = 16;
constexpr auto kMaxBadgeTextLen = 24;

[[nodiscard]] QString DefaultBadgeEmoji() {
	return QString::fromUtf8("\xf0\x9f\x8d\x80");
}

[[nodiscard]] QString DefaultBadgeText() {
	return u"owner"_q;
}

[[nodiscard]] QString CloverBadgeConfigPath() {
	return cWorkingDir() + u"tdata/clover_badge.json"_q;
}

struct CloverBadgeState {
	CloverBadgeConfig config;
	QString loadedDir;
	bool loaded = false;
	rpl::event_stream<> changes;
};

[[nodiscard]] CloverBadgeState &BadgeState() {
	static CloverBadgeState state;
	return state;
}

[[nodiscard]] CloverBadgeConfig NormalizeBadgeConfig(
		const CloverBadgeConfig &raw) {
	auto out = CloverBadgeConfig{
		.emoji = raw.emoji.trimmed().left(kMaxBadgeEmojiLen),
		.text = raw.text.trimmed().left(kMaxBadgeTextLen),
	};
	if (out.emoji.isEmpty() && out.text.isEmpty()) {
		out.emoji = DefaultBadgeEmoji();
	}
	return out;
}

[[nodiscard]] QFont CloverOwnerFont(bool compact) {
	auto font = st::semiboldFont->f;
	font.setPixelSize(style::ConvertScale(compact ? 10 : 11));
	font.setWeight(QFont::DemiBold);
	return font;
}

[[nodiscard]] QImage RenderBadgeEmoji(const QString &text, int iconSize) {
	const auto trimmed = text.trimmed();
	const auto ratio = style::DevicePixelRatio();
	if (trimmed.isEmpty() || ratio <= 0 || iconSize <= 0) {
		return QImage();
	}
	static auto Cached = QImage();
	static auto CachedText = QString();
	static auto CachedIconSize = 0;
	static auto CachedRatio = 0;
	static auto CachedLarge = 0;
	const auto large = Ui::Emoji::GetSizeLarge();
	if (!Cached.isNull()
		&& CachedText == trimmed
		&& CachedIconSize == iconSize
		&& CachedRatio == ratio
		&& CachedLarge == large) {
		return Cached;
	}
	auto emoji = Ui::Emoji::Find(trimmed);
	if (!emoji && !trimmed.contains(QChar(0xFE0F))) {
		emoji = Ui::Emoji::Find(trimmed + QChar(0xFE0F));
	}
	if (emoji && large > 0) {
		auto frame = QImage(
			QSize(large, large),
			QImage::Format_ARGB32_Premultiplied);
		frame.setDevicePixelRatio(ratio);
		frame.fill(Qt::transparent);
		{
			auto ep = QPainter(&frame);
			Ui::Emoji::Draw(ep, emoji, large, 0, 0);
		}
		Cached = frame.scaled(
			QSize(iconSize, iconSize) * ratio,
			Qt::IgnoreAspectRatio,
			Qt::SmoothTransformation);
		Cached.setDevicePixelRatio(ratio);
	} else {
		auto frame = QImage(
			QSize(iconSize, iconSize) * ratio,
			QImage::Format_ARGB32_Premultiplied);
		frame.setDevicePixelRatio(ratio);
		frame.fill(Qt::transparent);
		{
			auto ep = QPainter(&frame);
			ep.setRenderHint(QPainter::Antialiasing, true);
			ep.setRenderHint(QPainter::TextAntialiasing, true);
			auto font = QFont(u"Segoe UI Emoji"_q);
			font.setPixelSize(std::max(1, iconSize - 1));
			ep.setFont(font);
			ep.setPen(st::windowFg->c);
			ep.drawText(QRect(0, 0, iconSize, iconSize), Qt::AlignCenter, trimmed);
		}
		Cached = std::move(frame);
	}
	CachedText = trimmed;
	CachedIconSize = iconSize;
	CachedRatio = ratio;
	CachedLarge = large;
	return Cached;
}

} // namespace

CloverBadgeConfig LoadCloverBadgeConfig() {
	auto &state = BadgeState();
	const auto dir = cWorkingDir();
	if (state.loaded && state.loadedDir == dir) {
		return state.config;
	}
	auto result = CloverBadgeConfig{
		.emoji = DefaultBadgeEmoji(),
		.text = DefaultBadgeText(),
	};
	auto f = QFile(CloverBadgeConfigPath());
	if (!dir.isEmpty() && f.open(QIODevice::ReadOnly)) {
		const auto doc = QJsonDocument::fromJson(f.readAll());
		if (doc.isObject()) {
			const auto obj = doc.object();
			if (obj.contains(u"emoji"_q)) {
				result.emoji = obj.value(u"emoji"_q).toString();
			}
			if (obj.contains(u"text"_q)) {
				result.text = obj.value(u"text"_q).toString();
			}
		}
	}
	state.config = NormalizeBadgeConfig(result);
	state.loadedDir = dir;
	state.loaded = true;
	return state.config;
}

void SaveCloverBadgeConfig(const CloverBadgeConfig &config) {
	auto &state = BadgeState();
	const auto normalized = NormalizeBadgeConfig(config);
	state.config = normalized;
	state.loadedDir = cWorkingDir();
	state.loaded = true;

	if (!cWorkingDir().isEmpty()) {
		QDir().mkpath(cWorkingDir() + u"tdata"_q);
		QJsonObject obj;
		obj.insert(u"emoji"_q, normalized.emoji);
		obj.insert(u"text"_q, normalized.text);
		auto f = QFile(CloverBadgeConfigPath());
		if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
			f.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
		}
	}
	state.changes.fire({});
}

rpl::producer<> CloverBadgeChanges() {
	return BadgeState().changes.events();
}

void ShowCloverBadgeEditor(QWidget *parent) {
	const auto current = LoadCloverBadgeConfig();
	QDialog dialog(parent);
	dialog.setWindowTitle(u"CloverGram"_q);
	dialog.setModal(true);
	dialog.setMinimumWidth(320);
	dialog.setStyleSheet(QString::fromLatin1(
		"QDialog { background-color: #17191c; color: #e6e8eb; }"
		"QLabel { color: #e6e8eb; font-size: 13px; }"
		"QLabel#badgeTitle { font-size: 16px; font-weight: 600; color: #f2f4f7; }"
		"QLabel#badgeLabel { color: #9aa0a6; font-size: 12px; }"
		"QLineEdit { background-color: #23262b; color: #f2f4f7; "
		"border: 1px solid #333842; border-radius: 8px; padding: 7px 10px; "
		"font-size: 13px; }"
		"QLineEdit:focus { border: 1px solid #34c759; }"
		"QPushButton { background-color: #262a31; color: #e6e8eb; "
		"border: 1px solid #363b45; border-radius: 8px; padding: 7px 12px; "
		"font-size: 13px; }"
		"QPushButton:hover { background-color: #30353e; }"
		"QPushButton#badgePrimary { background-color: #2ea44f; color: #ffffff; "
		"border: none; font-weight: 600; }"
		"QPushButton#badgePrimary:hover { background-color: #34b759; }"));

	auto *layout = new QVBoxLayout(&dialog);
	layout->setContentsMargins(18, 16, 18, 16);
	layout->setSpacing(8);

	auto *title = new QLabel(u"Badge"_q, &dialog);
	title->setObjectName(QString::fromLatin1("badgeTitle"));
	layout->addWidget(title);

	auto *emojiLabel = new QLabel(u"Emoji"_q, &dialog);
	emojiLabel->setObjectName(QString::fromLatin1("badgeLabel"));
	layout->addWidget(emojiLabel);

	auto *emojiEdit = new QLineEdit(&dialog);
	emojiEdit->setText(current.emoji);
	emojiEdit->setMaxLength(kMaxBadgeEmojiLen);
	emojiEdit->setPlaceholderText(DefaultBadgeEmoji());
	layout->addWidget(emojiEdit);

	auto *textLabel = new QLabel(u"Text"_q, &dialog);
	textLabel->setObjectName(QString::fromLatin1("badgeLabel"));
	layout->addWidget(textLabel);

	auto *textEdit = new QLineEdit(&dialog);
	textEdit->setText(current.text);
	textEdit->setMaxLength(kMaxBadgeTextLen);
	textEdit->setPlaceholderText(u"owner"_q);
	layout->addWidget(textEdit);

	auto *row = new QHBoxLayout();
	row->setSpacing(8);
	auto *resetBtn = new QPushButton(u"Reset"_q, &dialog);
	auto *copyBtn = new QPushButton(u"Copy JSON"_q, &dialog);
	auto *saveBtn = new QPushButton(u"Save"_q, &dialog);
	saveBtn->setObjectName(QString::fromLatin1("badgePrimary"));
	saveBtn->setDefault(true);
	row->addWidget(resetBtn);
	row->addWidget(copyBtn);
	row->addStretch();
	row->addWidget(saveBtn);
	layout->addLayout(row);

	QObject::connect(resetBtn, &QPushButton::clicked, &dialog, [&] {
		emojiEdit->setText(DefaultBadgeEmoji());
		textEdit->setText(DefaultBadgeText());
	});
	QObject::connect(copyBtn, &QPushButton::clicked, &dialog, [&] {
		const auto normalized = NormalizeBadgeConfig({
			.emoji = emojiEdit->text(),
			.text = textEdit->text(),
		});
		QJsonObject obj;
		obj.insert(u"emoji"_q, normalized.emoji);
		obj.insert(u"text"_q, normalized.text);
		if (auto *cb = QGuiApplication::clipboard()) {
			cb->setText(QString::fromUtf8(
				QJsonDocument(obj).toJson(QJsonDocument::Compact)));
		}
		copyBtn->setText(u"Copied"_q);
	});
	QObject::connect(saveBtn, &QPushButton::clicked, &dialog, [&] {
		SaveCloverBadgeConfig({
			.emoji = emojiEdit->text(),
			.text = textEdit->text(),
		});
		dialog.accept();
	});

	dialog.exec();
}

QSize CloverPillSize(const QString &emoji, const QString &text, bool compact) {
	const auto hasEmoji = !emoji.isEmpty();
	const auto hasText = !text.isEmpty();
	const auto iconSize = hasEmoji ? style::ConvertScale(compact ? 14 : 16) : 0;
	const auto gap = (hasEmoji && hasText)
		? style::ConvertScale(compact ? 3 : 4)
		: 0;
	auto pillW = 0;
	auto pillH = 0;
	if (hasText) {
		const auto metrics = QFontMetrics(CloverOwnerFont(compact));
		const auto padX = style::ConvertScale(compact ? 4 : 5);
		pillW = padX + metrics.horizontalAdvance(text) + padX;
		pillH = style::ConvertScale(compact ? 15 : 17);
	}
	return QSize(iconSize + gap + pillW, std::max(iconSize, pillH));
}

void DrawCloverPill(
		QPainter &p,
		QRect rect,
		const QString &emoji,
		const QString &text,
		bool compact,
		bool darkBg) {
	const auto hasEmoji = !emoji.isEmpty();
	const auto hasText = !text.isEmpty();
	if (!hasEmoji && !hasText) {
		return;
	}
	p.save();
	p.setRenderHint(QPainter::Antialiasing, true);
	p.setRenderHint(QPainter::SmoothPixmapTransform, true);

	const auto iconSize = hasEmoji ? style::ConvertScale(compact ? 14 : 16) : 0;
	const auto gap = (hasEmoji && hasText)
		? style::ConvertScale(compact ? 3 : 4)
		: 0;
	if (hasEmoji) {
		if (const auto img = RenderBadgeEmoji(emoji, iconSize); !img.isNull()) {
			const auto iconY = rect.y() + (rect.height() - iconSize) / 2;
			p.drawImage(rect.x(), iconY, img);
		}
	}

	if (hasText) {
		const auto padX = style::ConvertScale(compact ? 4 : 5);
		const auto pillH = style::ConvertScale(compact ? 15 : 17);
		const auto pillLeft = rect.x() + iconSize + gap;
		const auto pillTop = rect.y() + (rect.height() - pillH) / 2;
		const auto pillW = std::max(0, rect.right() + 1 - pillLeft);
		const auto pillRect = QRectF(pillLeft, pillTop, pillW, pillH);

		const auto fill = darkBg
			? QColor(0x2e, 0xa4, 0x4f, 0x38)
			: QColor(0x16, 0xa3, 0x4a, 0x24);
		const auto fg = darkBg
			? QColor(0x4a, 0xde, 0x80)
			: QColor(0x15, 0x80, 0x3d);

		p.setPen(Qt::NoPen);
		p.setBrush(fill);
		const auto radius = style::ConvertScale(compact ? 4 : 5);
		p.drawRoundedRect(pillRect, radius, radius);

		p.setFont(CloverOwnerFont(compact));
		p.setPen(fg);
		const auto textRect = QRect(
			pillLeft + padX,
			pillTop,
			std::max(0, pillW - 2 * padX),
			pillH);
		p.drawText(textRect, Qt::AlignCenter, text);
	}
	p.restore();
}

QSize CloverOwnerBadgeSize(bool compact) {
	const auto cfg = LoadCloverBadgeConfig();
	return CloverPillSize(cfg.emoji, cfg.text, compact);
}

void DrawCloverOwnerBadge(QPainter &p, QRect rect, bool compact, bool darkBg) {
	const auto cfg = LoadCloverBadgeConfig();
	DrawCloverPill(p, rect, cfg.emoji, cfg.text, compact, darkBg);
}

QSize CloverTagBadgeSize(const QString &text, bool compact) {
	return CloverPillSize(QString(), text, compact);
}

void DrawCloverTagBadge(
		QPainter &p,
		QRect rect,
		const QString &text,
		bool compact,
		bool darkBg) {
	DrawCloverPill(p, rect, QString(), text, compact, darkBg);
}

Badge::Badge(
	not_null<QWidget*> parent,
	const style::InfoPeerBadge &st,
	not_null<Main::Session*> session,
	rpl::producer<Content> content,
	EmojiStatusPanel *emojiStatusPanel,
	Fn<bool()> animationPaused,
	int customStatusLoopsLimit,
	base::flags<BadgeType> allowed)
: _parent(parent)
, _st(st)
, _session(session)
, _emojiStatusPanel(emojiStatusPanel)
, _customStatusLoopsLimit(customStatusLoopsLimit)
, _allowed(allowed)
, _animationPaused(std::move(animationPaused)) {
	std::move(
		content
	) | rpl::on_next([=](Content content) {
		setContent(content);
	}, _lifetime);
}

Badge::~Badge() = default;

Ui::RpWidget *Badge::widget() const {
	return _view.data();
}

void Badge::setContent(Content content) {
	if (!(_allowed & content.badge)
		|| (!_session->premiumBadgesShown()
			&& content.badge == BadgeType::Premium)) {
		content.badge = BadgeType::None;
	}
	if (!(_allowed & content.badge)) {
		content.badge = BadgeType::None;
	}
	if (_content == content) {
		return;
	}
	_content = content;
	_emojiStatus = nullptr;
	_view.destroy();
	if (_content.badge == BadgeType::None) {
		_updated.fire({});
		return;
	}
	_view.create(_parent);
	_view->setAccessibleName([&] {
		if (_content.cloverOwner) {
			return u"CloverGram owner"_q;
		}
		if (!_content.cloverTag.isEmpty()) {
			return u"CloverGram %1"_q.arg(_content.cloverTag);
		}
		switch (_content.badge) {
		case BadgeType::Verified:
			return tr::lng_sr_verified_badge(tr::now);
		case BadgeType::BotVerified:
			return tr::lng_sr_bot_verified_badge(tr::now);
		default:
		case BadgeType::Premium:
			if (_content.emojiStatusId) {
				return tr::lng_profile_bot_emoji_status_access(tr::now);
			}
			return tr::lng_premium_summary_title(tr::now);
		case BadgeType::Scam:
			return tr::lng_scam_badge(tr::now);
		case BadgeType::Fake:
			return tr::lng_fake_badge(tr::now);
		case BadgeType::Direct:
			return tr::lng_direct_badge(tr::now);
		}
		Unexpected("badge type");
	}());
	_view->show();
	switch (_content.badge) {
	case BadgeType::ExteraCustom:
	case BadgeType::Verified:
	case BadgeType::BotVerified:
	case BadgeType::Premium: {
		const auto id = _content.emojiStatusId;
		const auto emoji = id
			? (Data::FrameSizeFromTag(sizeTag())
				/ style::DevicePixelRatio())
			: 0;
		const auto &style = st();
		const auto icon = (_content.badge == BadgeType::Verified)
			? &style.verified
			: id
			? nullptr
			: &style.premium;
		const auto iconForeground = (_content.badge == BadgeType::Verified)
			? &style.verifiedCheck
			: nullptr;
		if (id) {
			_emojiStatus = _session->data().customEmojiManager().create(
				Data::EmojiStatusCustomId(id),
				[raw = _view.data()] { raw->update(); },
				sizeTag());
			if (_content.badge == BadgeType::BotVerified) {
				_emojiStatus = MakeWrappedEmoji<Ui::Text::FirstFrameEmoji>(
					std::move(_emojiStatus));
			} else if (_customStatusLoopsLimit > 0) {
				_emojiStatus = MakeWrappedEmoji<Ui::Text::LimitedLoopsEmoji>(
					std::move(_emojiStatus),
					_customStatusLoopsLimit);
			}
		}
		const auto width = emoji + (icon ? icon->width() : 0);
		const auto height = std::max(emoji, icon ? icon->height() : 0);
		_view->resize(width, height);
		_view->paintRequest(
		) | rpl::on_next([=, check = _view.data()]{
			if (_emojiStatus) {
				auto args = Ui::Text::CustomEmoji::Context{
					.textColor = style.premiumFg->c,
					.now = crl::now(),
					.paused = ((_animationPaused && _animationPaused())
						|| On(PowerSaving::kEmojiStatus)),
				};
				if (!_emojiStatusPanel
					|| !_emojiStatusPanel->paintBadgeFrame(check)) {
					Painter p(check);
					_emojiStatus->paint(p, args);
				}
			}
			if (icon) {
				auto p = Painter(check);
				if (_overrideSt && !iconForeground) {
					icon->paint(
						p,
						emoji,
						0,
						check->width(),
						_overrideSt->premiumFg->c);
				} else {
					icon->paint(p, emoji, 0, check->width());
				}
				if (iconForeground) {
					if (_overrideSt) {
						iconForeground->paint(
							p,
							emoji,
							0,
							check->width(),
							_overrideSt->premiumFg->c);
					} else {
						iconForeground->paint(p, emoji, 0, check->width());
					}
				}
			}
		}, _view->lifetime());
	} break;
	case BadgeType::Scam:
	case BadgeType::Fake:
	case BadgeType::Direct: {
		const auto type = (_content.badge == BadgeType::Direct)
			? Ui::TextBadgeType::Direct
			: (_content.badge == BadgeType::Fake)
			? Ui::TextBadgeType::Fake
			: Ui::TextBadgeType::Scam;
		const auto size = Ui::TextBadgeSize(type);
		const auto skip = st::infoVerifiedCheckPosition.x();
		_view->resize(
			size.width() + 2 * skip,
			size.height() + 2 * skip);
		_view->paintRequest(
		) | rpl::on_next([=, badge = _view.data()]{
			Painter p(badge);
			Ui::DrawTextBadge(
				type,
				p,
				badge->rect().marginsRemoved({ skip, skip, skip, skip }),
				badge->width(),
				_overrideSt
					? _overrideSt->premiumFg
					: (type == Ui::TextBadgeType::Direct
						? st::windowSubTextFg
						: st::attentionButtonFg));
			}, _view->lifetime());
	} break;
	case BadgeType::Extera:
	case BadgeType::ExteraSupporter: {
		if (_content.cloverOwner) {
			const auto skip = _overrideSt ? 0 : style::ConvertScale(6);
			const auto refreshSize = [=, badge = _view.data()] {
				const auto size = CloverOwnerBadgeSize(false);
				badge->resize(skip + size.width(), size.height());
				badge->update();
			};
			refreshSize();
			_view->paintRequest(
			) | rpl::on_next([=, badge = _view.data()] {
				Painter p(badge);
				const auto size = CloverOwnerBadgeSize(false);
				const auto darkBg = (st::windowBg->c.lightness() < 128);
				DrawCloverOwnerBadge(
					p,
					QRect(QPoint(skip, 0), size),
					false,
					darkBg);
			}, _view->lifetime());
			CloverBadgeChanges(
			) | rpl::on_next([=] {
				refreshSize();
				_updated.fire({});
			}, _view->lifetime());
			break;
		}
		if (!_content.cloverTag.isEmpty()) {
			const auto skip = _overrideSt ? 0 : style::ConvertScale(6);
			const auto tag = _content.cloverTag;
			const auto size = CloverTagBadgeSize(tag, false);
			_view->resize(skip + size.width(), size.height());
			_view->paintRequest(
			) | rpl::on_next([=, badge = _view.data()] {
				Painter p(badge);
				const auto darkBg = (st::windowBg->c.lightness() < 128);
				DrawCloverTagBadge(
					p,
					QRect(QPoint(skip, 0), size),
					tag,
					false,
					darkBg);
			}, _view->lifetime());
			break;
		}
		const auto icon = (_content.badge == BadgeType::Extera
							   ? &st::infoExteraOfficialBadge
							   : &st::infoExteraSupporterBadge);
		const auto skip = st::infoVerifiedCheckPosition.x();
		_view->resize(
			icon->width() + skip,
			icon->height());
		_view->paintRequest(
		) | rpl::on_next([=, check = _view.data()]{
			Painter p(check);
			if (_overrideSt) {
				icon->paint(p, skip, 0, check->width(), _overrideSt->premiumFg->c);
			} else {
				icon->paint(p, skip, 0, check->width());
			}
		}, _view->lifetime());
	} break;
	}

	if (!HasPremiumClick(_content) || !_premiumClickCallback) {
		_view->setAttribute(Qt::WA_TransparentForMouseEvents);
	} else {
		_view->setClickedCallback(_premiumClickCallback);
	}

	_updated.fire({});
}

void Badge::setPremiumClickCallback(Fn<void()> callback) {
	_premiumClickCallback = std::move(callback);
	if (_view && HasPremiumClick(_content)) {
		if (!_premiumClickCallback) {
			_view->setAttribute(Qt::WA_TransparentForMouseEvents);
		} else {
			_view->setAttribute(Qt::WA_TransparentForMouseEvents, false);
			_view->setClickedCallback(_premiumClickCallback);
		}
	}
}

void Badge::setOverrideStyle(const style::InfoPeerBadge *st) {
	const auto was = _content;
	_overrideSt = st;
	_content = {};
	setContent(was);
}

rpl::producer<> Badge::updated() const {
	return _updated.events();
}

void Badge::move(int left, int top, int bottom) {
	if (!_view) {
		return;
	}
	const auto &style = st();
	const auto star = !_emojiStatus
		&& (_content.badge == BadgeType::Premium
			|| _content.badge == BadgeType::Verified);
	const auto fake = !_emojiStatus && !star;
	const auto skip = fake ? 0 : style.position.x();
	const auto badgeLeft = left + skip;
	const auto badgeTop = top
		+ (star
			? style.position.y()
			: (bottom - top - _view->height()) / 2);
	_view->moveToLeft(badgeLeft, badgeTop);
}

const style::InfoPeerBadge &Badge::st() const {
	return _overrideSt ? *_overrideSt : _st;
}

Data::CustomEmojiSizeTag Badge::sizeTag() const {
	using SizeTag = Data::CustomEmojiSizeTag;
	const auto &style = st();
	return (style.sizeTag == 2)
		? SizeTag::Isolated
		: (style.sizeTag == 1)
		? SizeTag::Large
		: SizeTag::Normal;
}

rpl::producer<Badge::Content> BadgeContentForPeer(not_null<PeerData*> peer) {
	const auto statusOnlyForPremium = peer->isUser();
	return rpl::combine(
		BadgeValue(peer),
		ShownEmojiStatusIdValue(peer)
	) | rpl::map([=](BadgeType badge, EmojiStatusId emojiStatusId) {
		if (emojiStatusId.collectible && (badge == BadgeType::Verified)) {
			return Badge::Content{ BadgeType::Premium, emojiStatusId };
		}
		if (badge == BadgeType::Verified) {
			badge = BadgeType::None;
		}
		if (statusOnlyForPremium && badge != BadgeType::Premium) {
			emojiStatusId = EmojiStatusId();
		} else if (emojiStatusId && badge == BadgeType::None) {
			badge = BadgeType::Premium;
		}
		return Badge::Content{ badge, emojiStatusId };
	});
}

rpl::producer<Badge::Content> VerifiedContentForPeer(
		not_null<PeerData*> peer) {
	return BadgeValue(peer) | rpl::map([=](BadgeType badge) {
		if (badge != BadgeType::Verified) {
			badge = BadgeType::None;
		}
		return Badge::Content{ badge };
	});
}

rpl::producer<Badge::Content> BotVerifyBadgeForPeer(
		not_null<PeerData*> peer) {
	return peer->session().changes().peerFlagsValue(
		peer,
		Data::PeerUpdate::Flag::VerifyInfo
	) | rpl::map([=] {
		const auto info = peer->botVerifyDetails();
		return Badge::Content{
			.badge = info ? BadgeType::BotVerified : BadgeType::None,
			.emojiStatusId = { info ? info->iconId : DocumentId() },
		};
	});
}

} // namespace Info::Profile
