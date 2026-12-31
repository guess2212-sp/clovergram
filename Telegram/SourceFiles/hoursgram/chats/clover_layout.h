/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>
#include <QtCore/QString>

#include <algorithm>
#include <mutex>

#include "rpl/event_stream.h"
#include "settings.h"

namespace CloverLayout {

enum class ChatForm {
	Left,
	Right,
};

inline constexpr auto kMinWindowOpacity = 30;
inline constexpr auto kMaxWindowOpacity = 100;

namespace detail {

struct Store {
	std::mutex mutex;
	ChatForm form = ChatForm::Left;
	int windowOpacity = 100;
	QString loadedDir;
	bool loaded = false;
	rpl::event_stream<ChatForm> changes;
	rpl::event_stream<int> opacityChanges;
};

inline Store &GetStore() {
	static Store store;
	return store;
}

inline QString StorePath() {
	const auto dir = cWorkingDir();
	return dir.isEmpty() ? QString() : (dir + u"tdata/clover_layout.json"_q);
}

inline void EnsureLoadedLocked(Store &store) {
	const auto dir = cWorkingDir();
	if (store.loaded && store.loadedDir == dir) {
		return;
	}
	store.form = ChatForm::Left;
	store.windowOpacity = 100;
	const auto path = StorePath();
	if (!path.isEmpty()) {
		QFile f(path);
		if (f.open(QIODevice::ReadOnly)) {
			const auto doc = QJsonDocument::fromJson(f.readAll());
			if (doc.isObject()) {
				const auto obj = doc.object();
				const auto value = obj.value(u"chat_form"_q).toString();
				if (value == u"right"_q) {
					store.form = ChatForm::Right;
				}
				const auto opVal = obj.value(u"window_opacity"_q);
				if (opVal.isDouble()) {
					store.windowOpacity = std::clamp(
						opVal.toInt(100),
						kMinWindowOpacity,
						kMaxWindowOpacity);
				}
			}
		}
	}
	store.loadedDir = dir;
	store.loaded = true;
}

inline void SaveLocked(const Store &store) {
	const auto path = StorePath();
	if (path.isEmpty()) {
		return;
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return;
	}
	QJsonObject obj;
	obj.insert(
		u"chat_form"_q,
		(store.form == ChatForm::Right) ? u"right"_q : u"left"_q);
	obj.insert(u"window_opacity"_q, store.windowOpacity);
	const auto bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
	if (f.write(bytes) == bytes.size()) {
		f.commit();
	}
}

} // namespace detail

[[nodiscard]] inline ChatForm ChatFormValue() {
	auto &store = detail::GetStore();
	std::lock_guard<std::mutex> lock(store.mutex);
	detail::EnsureLoadedLocked(store);
	return store.form;
}

[[nodiscard]] inline bool IsChatListRight() {
	return ChatFormValue() == ChatForm::Right;
}

inline void SetChatForm(ChatForm form) {
	auto &store = detail::GetStore();
	bool changed = false;
	{
		std::lock_guard<std::mutex> lock(store.mutex);
		detail::EnsureLoadedLocked(store);
		if (store.form != form) {
			store.form = form;
			changed = true;
		}
		detail::SaveLocked(store);
	}
	if (changed) {
		store.changes.fire_copy(form);
	}
}

[[nodiscard]] inline int WindowOpacity() {
	auto &store = detail::GetStore();
	std::lock_guard<std::mutex> lock(store.mutex);
	detail::EnsureLoadedLocked(store);
	return store.windowOpacity;
}

inline void SetWindowOpacity(int percent, bool save = true) {
	const auto clamped = std::clamp(
		percent,
		kMinWindowOpacity,
		kMaxWindowOpacity);
	auto &store = detail::GetStore();
	bool changed = false;
	{
		std::lock_guard<std::mutex> lock(store.mutex);
		detail::EnsureLoadedLocked(store);
		if (store.windowOpacity != clamped) {
			store.windowOpacity = clamped;
			changed = true;
		}
		if (save) {
			detail::SaveLocked(store);
		}
	}
	if (changed) {
		store.opacityChanges.fire_copy(clamped);
	}
}

[[nodiscard]] inline rpl::producer<ChatForm> Changes() {
	return detail::GetStore().changes.events();
}

[[nodiscard]] inline rpl::producer<int> OpacityChanges() {
	return detail::GetStore().opacityChanges.events();
}

} // namespace CloverLayout
