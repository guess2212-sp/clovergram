// This is the source code of HorusGram for Desktop.
//
// We do not and cannot prevent the use of our code,
// but be respectful and credit the original author.
//
// Copyright @Radolyn, 2026
#pragma once

#include <rpl/producer.h>

#include <QtCore/QRect>
#include <QtGui/QImage>

#include <memory>

class Painter;
class QWidget;

namespace AyuFeatures::StreamerMode {

void apply(bool enabled);
void hideWidgetWindow(QWidget *widget);
void showWidgetWindow(QWidget *widget);

[[nodiscard]] bool blurEnabled();
void setBlurEnabled(bool enabled);
[[nodiscard]] rpl::producer<bool> blurEnabledValue();
[[nodiscard]] bool shouldBlur();

[[nodiscard]] bool hideFromCaptureEnabled();
void setHideFromCaptureEnabled(bool enabled);
[[nodiscard]] rpl::producer<bool> hideFromCaptureValue();

class ScopedBlurPainter final {
public:
	ScopedBlurPainter(QWidget *widget, const QRect &clip, int divisor = 16);
	~ScopedBlurPainter();

	ScopedBlurPainter(const ScopedBlurPainter &) = delete;
	ScopedBlurPainter &operator=(const ScopedBlurPainter &) = delete;

	[[nodiscard]] Painter &painter() const { return *_painter; }
	void cancel() { _blur = false; }

private:
	QWidget *_widget = nullptr;
	QRect _clip;
	int _divisor = 16;
	bool _blur = false;
	QImage _buffer;
	std::unique_ptr<Painter> _painter;

};

} // namespace AyuFeatures::StreamerMode
