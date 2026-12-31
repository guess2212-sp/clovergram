/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "hoursgram/customization/intro_look.h"

#include "ui/layers/generic_box.h"
#include "styles/style_intro.h"
#include "styles/style_layers.h"

#include <algorithm>

#include <rpl/never.h>

#include <QtCore/QDir>
#include <QtCore/QFile>

#include "settings.h"

namespace HoursGram::Customization {

bool IntroDecorated() {
	return false;
}

bool IntroAnimated() {
	return false;
}

QRect IntroCardRect(QSize outer, int contentTop, int cardBottom) {
	return QRect();
}

void PaintIntro(
		QPainter &p,
		QSize outer,
		int contentTop,
		int cardBottom,
		crl::time now) {
}

void IntroLookBox(not_null<Ui::GenericBox*> box) {
	box->closeBox();
}

rpl::producer<> IntroRepaints() {
	return rpl::never<>();
}

const style::InputField &IntroField(
		const style::InputField &classic,
		const style::InputField &round) {
	return classic;
}

const style::RoundButton &IntroNextButton() {
	return st::introNextButton;
}

std::optional<QColor> IntroNextButtonColor() {
	return std::nullopt;
}

const style::FlatLabel &IntroTitleStyle() {
	return st::introTitle;
}

const style::FlatLabel &IntroDescriptionStyle() {
	return st::introDescription;
}

const style::FlatLabel &IntroErrorStyle(bool centered) {
	return centered ? st::introErrorCentered : st::introError;
}

const style::FlatLabel &IntroPasswordHintStyle() {
	return st::introPasswordHint;
}

const style::FlatLabel &IntroQrTitleStyle() {
	return st::introQrTitle;
}

const style::FlatLabel &IntroQrStepStyle() {
	return st::introQrStep;
}

const style::FlatLabel &IntroQrStepNumberStyle() {
	return st::defaultFlatLabel;
}

const style::FlatLabel &IntroFooterStyle() {
	return st::introFooter;
}

const style::LinkButton &IntroLinkStyle() {
	return st::introLink;
}

void PaintIntroFields(QPainter &p, not_null<QWidget*> step) {
}

int IntroContentTop(int height, int cardBottom) {
	return std::max((height - st::introHeight) / 2, st::introStepTopMin);
}

bool IntroHidesPhoneTitle() {
	return false;
}

void SetIntroStep(const QString &step) {
}

void EnsureDefaultIntroLook() {
	static auto cleaned = false;
	if (cleaned) {
		return;
	}
	cleaned = true;
	const auto dir = cWorkingDir();
	if (dir.isEmpty()) {
		return;
	}
	const auto legacy = dir + u"tdata/hoursgram_intro"_q;
	if (QDir(legacy).exists()) {
		QDir(legacy).removeRecursively();
	}
}

void ReleaseIntroResources() {
}

} // namespace HoursGram::Customization
