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

namespace detail {

struct Store {
	std::mutex mutex;
	ChatForm form = ChatForm::Left;
	QString loadedDir;
	bool loaded = false;
	rpl::event_stream<ChatForm> changes;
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
	const auto path = StorePath();
	if (!path.isEmpty()) {
		QFile f(path);
		if (f.open(QIODevice::ReadOnly)) {
			const auto doc = QJsonDocument::fromJson(f.readAll());
			if (doc.isObject()) {
				const auto value = doc.object().value(u"chat_form"_q).toString();
				if (value == u"right"_q) {
					store.form = ChatForm::Right;
				}
			}
		}
	}
	store.loadedDir = dir;
	store.loaded = true;
}

inline void SaveLocked(ChatForm form) {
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
		(form == ChatForm::Right) ? u"right"_q : u"left"_q);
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
		detail::SaveLocked(form);
	}
	if (changed) {
		store.changes.fire_copy(form);
	}
}

[[nodiscard]] inline rpl::producer<ChatForm> Changes() {
	return detail::GetStore().changes.events();
}

} // namespace CloverLayout
