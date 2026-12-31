// This is the source code of HorusGram for Desktop.
//
// We do not and cannot prevent the use of our code,
// but be respectful and credit the original author.
//
// Copyright @Radolyn, 2026

#include "ayu/features/streamer_mode/streamer_mode.h"

#include "ayu/ayu_settings.h"
#include "ayu/features/streamer_mode/platform/platform_streamer_mode.h"
#include "core/application.h"
#include "ui/painter.h"
#include "window/window_controller.h"

#include <algorithm>

#include <rpl/event_stream.h>

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>
#include <QtCore/QVariant>
#include <QtGui/QPainter>
#include <QtWidgets/QApplication>
#include <QtWidgets/QWidget>

#include "settings.h"

namespace AyuFeatures::StreamerMode {

namespace {

constexpr auto kHiddenProperty = "AyuStreamerModeHidden";

struct Config {
	bool blur = true;
	bool hideFromCapture = false;
};

struct State {
	Config config;
	QString loadedDir;
	bool loaded = false;
	rpl::event_stream<bool> blurChanges;
	rpl::event_stream<bool> hideChanges;
};

[[nodiscard]] State &GetState() {
	static State state;
	return state;
}

[[nodiscard]] QString ConfigPath() {
	const auto working = cWorkingDir();
	return working.isEmpty()
		? QString()
		: (working + u"tdata/clover_streamer.json"_q);
}

void EnsureLoaded() {
	auto &state = GetState();
	const auto dir = cWorkingDir();
	if (state.loaded && state.loadedDir == dir) {
		return;
	}
	Config cfg;
	const auto path = ConfigPath();
	if (!path.isEmpty()) {
		QFile f(path);
		if (f.open(QIODevice::ReadOnly)) {
			const auto doc = QJsonDocument::fromJson(f.readAll());
			if (doc.isObject()) {
				const auto obj = doc.object();
				cfg.blur = obj.value(u"blur"_q).toBool(true);
				cfg.hideFromCapture = obj.value(u"hideFromCapture"_q).toBool(false);
			}
		}
	}
	state.config = cfg;
	state.loadedDir = dir;
	state.loaded = true;
}

void PersistConfig() {
	const auto &state = GetState();
	const auto path = ConfigPath();
	if (path.isEmpty()) {
		return;
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		QJsonObject obj;
		obj.insert(u"blur"_q, state.config.blur);
		obj.insert(u"hideFromCapture"_q, state.config.hideFromCapture);
		const auto bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
		if (f.write(bytes) == bytes.size()) {
			f.commit();
		}
	}
}

void RepaintAllVisible() {
	for (auto *widget : QApplication::allWidgets()) {
		if (widget->isVisible()) {
			widget->update();
		}
	}
}

[[nodiscard]] bool IsWindowCaptureExcluded(not_null<QWidget*> widget) {
	return widget->property(kHiddenProperty).toBool();
}

void SetWindowCaptureExcluded(QWidget *widget, bool excluded) {
	const auto window = widget->window();
	Platform::SetWindowCaptureExcluded(window, excluded);
	window->setProperty(kHiddenProperty, excluded);
}

void ApplyCaptureExclusion(bool exclude) {
	Core::App().enumerateWindows([=](not_null<Window::Controller*> window) {
		SetWindowCaptureExcluded(window->widget(), exclude);
	});
	for (const auto widget : QApplication::topLevelWidgets()) {
		if (!widget->windowHandle()) {
			continue;
		}
		if (exclude) {
			if (widget->isVisible()
				&& !IsWindowCaptureExcluded(widget)) {
				SetWindowCaptureExcluded(widget, true);
			}
		} else if (IsWindowCaptureExcluded(widget)) {
			SetWindowCaptureExcluded(widget, false);
		}
	}
}

void GaussianPass3(QImage &img, bool horizontal) {
	const int w = img.width();
	const int h = img.height();
	if (w <= 1 && h <= 1) {
		return;
	}
	QImage tmp(w, h, QImage::Format_ARGB32_Premultiplied);
	for (int y = 0; y < h; ++y) {
		auto *dst = reinterpret_cast<QRgb*>(tmp.scanLine(y));
		if (horizontal) {
			const auto *src = reinterpret_cast<const QRgb*>(img.constScanLine(y));
			for (int x = 0; x < w; ++x) {
				const auto p0 = src[std::max(0, x - 1)];
				const auto p1 = src[x];
				const auto p2 = src[std::min(w - 1, x + 1)];
				dst[x] = qRgba(
					(qRed(p0) + qRed(p1) * 2 + qRed(p2)) >> 2,
					(qGreen(p0) + qGreen(p1) * 2 + qGreen(p2)) >> 2,
					(qBlue(p0) + qBlue(p1) * 2 + qBlue(p2)) >> 2,
					(qAlpha(p0) + qAlpha(p1) * 2 + qAlpha(p2)) >> 2);
			}
		} else {
			const auto *s0 = reinterpret_cast<const QRgb*>(
				img.constScanLine(std::max(0, y - 1)));
			const auto *s1 = reinterpret_cast<const QRgb*>(
				img.constScanLine(y));
			const auto *s2 = reinterpret_cast<const QRgb*>(
				img.constScanLine(std::min(h - 1, y + 1)));
			for (int x = 0; x < w; ++x) {
				dst[x] = qRgba(
					(qRed(s0[x]) + qRed(s1[x]) * 2 + qRed(s2[x])) >> 2,
					(qGreen(s0[x]) + qGreen(s1[x]) * 2 + qGreen(s2[x])) >> 2,
					(qBlue(s0[x]) + qBlue(s1[x]) * 2 + qBlue(s2[x])) >> 2,
					(qAlpha(s0[x]) + qAlpha(s1[x]) * 2 + qAlpha(s2[x])) >> 2);
			}
		}
	}
	img = std::move(tmp);
}

[[nodiscard]] QImage BlurImageFast(const QImage &src, int divisor) {
	if (src.isNull() || src.width() <= 0 || src.height() <= 0) {
		return src;
	}
	const auto d = std::max(2, divisor);
	const auto sw = std::max(1, (src.width() + d / 2) / d);
	const auto sh = std::max(1, (src.height() + d / 2) / d);
	auto small = src.scaled(
		QSize(sw, sh),
		Qt::IgnoreAspectRatio,
		Qt::SmoothTransformation);
	if (small.format() != QImage::Format_ARGB32_Premultiplied) {
		small = small.convertToFormat(QImage::Format_ARGB32_Premultiplied);
	}
	GaussianPass3(small, true);
	GaussianPass3(small, false);
	GaussianPass3(small, true);
	GaussianPass3(small, false);
	GaussianPass3(small, true);
	GaussianPass3(small, false);
	return small;
}

} // namespace

void apply(bool enabled) {
	ApplyCaptureExclusion(enabled && hideFromCaptureEnabled());
	RepaintAllVisible();
}

void hideWidgetWindow(QWidget *widget) {
	SetWindowCaptureExcluded(widget, hideFromCaptureEnabled());
}

void showWidgetWindow(QWidget *widget) {
	SetWindowCaptureExcluded(widget, false);
}

bool blurEnabled() {
	EnsureLoaded();
	return GetState().config.blur;
}

void setBlurEnabled(bool enabled) {
	EnsureLoaded();
	auto &state = GetState();
	state.config.blur = enabled;
	PersistConfig();
	state.blurChanges.fire_copy(enabled);
	RepaintAllVisible();
}

rpl::producer<bool> blurEnabledValue() {
	return rpl::single(blurEnabled()) | rpl::then(GetState().blurChanges.events());
}

bool hideFromCaptureEnabled() {
	EnsureLoaded();
	return GetState().config.hideFromCapture;
}

void setHideFromCaptureEnabled(bool enabled) {
	EnsureLoaded();
	auto &state = GetState();
	state.config.hideFromCapture = enabled;
	PersistConfig();
	state.hideChanges.fire_copy(enabled);
	ApplyCaptureExclusion(AyuSettings::getInstance().streamerMode() && enabled);
}

rpl::producer<bool> hideFromCaptureValue() {
	return rpl::single(hideFromCaptureEnabled())
		| rpl::then(GetState().hideChanges.events());
}

bool shouldBlur() {
	return AyuSettings::getInstance().streamerMode() && blurEnabled();
}

ScopedBlurPainter::ScopedBlurPainter(
		QWidget *widget,
		const QRect &clip,
		int divisor)
: _widget(widget)
, _clip(clip)
, _divisor(divisor)
, _blur(shouldBlur() && !clip.isEmpty()) {
	if (_blur) {
		_buffer = QImage(clip.size(), QImage::Format_ARGB32_Premultiplied);
		_buffer.fill(Qt::transparent);
		_painter = std::make_unique<Painter>(&_buffer);
		_painter->translate(-clip.topLeft());
		_painter->setClipRect(clip);
	} else {
		_painter = std::make_unique<Painter>(widget);
	}
}

ScopedBlurPainter::~ScopedBlurPainter() {
	_painter.reset();
	if (!_blur || !_widget || _buffer.isNull()) {
		return;
	}
	const auto blurred = BlurImageFast(_buffer, _divisor);
	QPainter out(_widget);
	out.setRenderHint(QPainter::SmoothPixmapTransform, true);
	out.drawImage(_clip, blurred);
}

} // namespace AyuFeatures::StreamerMode
