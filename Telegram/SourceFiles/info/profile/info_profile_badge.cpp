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
#include "ui/text/text_custom_emoji.h"
#include "ui/widgets/buttons.h"
#include "ui/painter.h"
#include "ui/power_saving.h"

#include <QtGui/QFontMetrics>
#include <QtGui/QLinearGradient>
#include <QtGui/QPainterPath>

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

[[nodiscard]] QFont CloverOwnerFont(bool compact) {
	auto font = st::semiboldFont->f;
	font.setPixelSize(style::ConvertScale(compact ? 10 : 11));
	font.setWeight(QFont::DemiBold);
	return font;
}

void DrawFourLeafClover(QPainter &p, QRectF rect) {
	p.save();
	p.setRenderHint(QPainter::Antialiasing, true);

	const auto cx = rect.center().x();
	const auto cy = rect.center().y() - rect.height() * 0.04;
	const auto s = std::min(rect.width(), rect.height());

	QPainterPath stem;
	stem.moveTo(cx, cy + s * 0.10);
	stem.quadTo(cx + s * 0.08, cy + s * 0.34, cx + s * 0.14, cy + s * 0.46);
	p.setPen(QPen(
		QColor(0x16, 0xa3, 0x4a),
		std::max(1.0, s * 0.10),
		Qt::SolidLine,
		Qt::RoundCap));
	p.setBrush(Qt::NoBrush);
	p.drawPath(stem);

	QLinearGradient grad(rect.topLeft(), rect.bottomRight());
	grad.setColorAt(0.0, QColor(0x4a, 0xde, 0x80));
	grad.setColorAt(0.55, QColor(0x22, 0xc5, 0x5e));
	grad.setColorAt(1.0, QColor(0x16, 0xa3, 0x4a));

	p.setPen(Qt::NoPen);
	p.setBrush(grad);

	const auto rLeaf = s * 0.185;
	const auto dist = s * 0.215;
	constexpr double kAngles[4] = { -135.0, -45.0, 45.0, 135.0 };
	for (const auto deg : kAngles) {
		p.save();
		p.translate(cx, cy);
		p.rotate(deg);
		p.drawEllipse(QPointF(dist, -rLeaf * 0.46), rLeaf, rLeaf);
		p.drawEllipse(QPointF(dist, rLeaf * 0.46), rLeaf, rLeaf);
		QPainterPath bridge;
		bridge.moveTo(0, 0);
		bridge.lineTo(dist, -rLeaf * 0.85);
		bridge.lineTo(dist, rLeaf * 0.85);
		bridge.closeSubpath();
		p.drawPath(bridge);
		p.restore();
	}

	p.setBrush(QColor(0xbb, 0xf7, 0xd0));
	p.drawEllipse(QPointF(cx, cy), s * 0.08, s * 0.08);
	p.restore();
}

} // namespace

QSize CloverOwnerBadgeSize(bool compact) {
	const auto font = CloverOwnerFont(compact);
	const auto metrics = QFontMetrics(font);
	const auto textW = metrics.horizontalAdvance(u"owner"_q);
	const auto iconSize = style::ConvertScale(compact ? 11 : 12);
	const auto padX = style::ConvertScale(compact ? 5 : 6);
	const auto gap = style::ConvertScale(compact ? 3 : 4);
	const auto height = style::ConvertScale(compact ? 16 : 18);
	return QSize(padX + iconSize + gap + textW + padX, height);
}

void DrawCloverOwnerBadge(QPainter &p, QRect rect, bool compact, bool darkBg) {
	p.save();
	p.setRenderHint(QPainter::Antialiasing, true);

	const auto rf = QRectF(rect).adjusted(0.5, 0.5, -0.5, -0.5);
	const auto radius = rf.height() * 0.5;
	const auto fill = darkBg
		? QColor(0x22, 0xc5, 0x5e, 0x38)
		: QColor(0x22, 0xc5, 0x5e, 0x26);
	const auto border = darkBg
		? QColor(0x4a, 0xde, 0x80, 0xa8)
		: QColor(0x16, 0xa3, 0x4a, 0x99);
	const auto fg = darkBg
		? QColor(0x4a, 0xde, 0x80)
		: QColor(0x15, 0x80, 0x3d);

	p.setBrush(fill);
	p.setPen(QPen(border, 1.0));
	p.drawRoundedRect(rf, radius, radius);

	const auto iconSize = style::ConvertScale(compact ? 11 : 12);
	const auto padX = style::ConvertScale(compact ? 5 : 6);
	const auto gap = style::ConvertScale(compact ? 3 : 4);
	const auto iconRect = QRectF(
		rect.x() + padX,
		rect.y() + (rect.height() - iconSize) / 2.0,
		iconSize,
		iconSize);
	DrawFourLeafClover(p, iconRect);

	p.setFont(CloverOwnerFont(compact));
	p.setPen(fg);
	const auto textRect = QRect(
		rect.x() + padX + iconSize + gap,
		rect.y(),
		rect.width() - (padX + iconSize + gap + padX),
		rect.height());
	p.drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft, u"owner"_q);
	p.restore();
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
			const auto size = CloverOwnerBadgeSize(false);
			_view->resize(skip + size.width(), size.height());
			_view->paintRequest(
			) | rpl::on_next([=, badge = _view.data()] {
				Painter p(badge);
				const auto darkBg = (st::windowBg->c.lightness() < 128);
				DrawCloverOwnerBadge(
					p,
					QRect(QPoint(skip, 0), size),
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
