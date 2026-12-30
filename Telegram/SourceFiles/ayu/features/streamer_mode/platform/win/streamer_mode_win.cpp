// This is the source code of HorusGram for Desktop.
//
// We do not and cannot prevent the use of our code,
// but be respectful and credit the original author.
//
// Copyright @Radolyn, 2026

#include "ayu/features/streamer_mode/platform/win/streamer_mode_win.h"

#include <QtWidgets/QWidget>

#include <windows.h>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

namespace AyuFeatures::StreamerMode::Platform {

void SetWindowCaptureExcluded(
		not_null<QWidget*> widget,
		bool excluded) {
	const auto handle = reinterpret_cast<HWND>(widget->winId());
	if (!excluded) {
		SetWindowDisplayAffinity(handle, WDA_NONE);
	} else if (!SetWindowDisplayAffinity(handle, WDA_EXCLUDEFROMCAPTURE)) {
		SetWindowDisplayAffinity(handle, WDA_MONITOR);
	}
}

} // namespace AyuFeatures::StreamerMode::Platform
