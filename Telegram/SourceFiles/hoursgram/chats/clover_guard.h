/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>
#include <QtCore/QSet>
#include <QtCore/QString>
#include <QtCore/QStringList>

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <unordered_set>

#include "settings.h"

namespace CloverGuard {

// ---------------------------------------------------------------------------
// 1. RAM-only chats (no persistence in ayudata.db)
// ---------------------------------------------------------------------------

namespace detail {

struct RamChatStore {
	std::mutex mutex;
	std::unordered_set<int64_t> ids;
	QString loadedDir;
	bool loaded = false;
};

inline RamChatStore &GetRamStore() {
	static RamChatStore store;
	return store;
}

inline QString RamStorePath() {
	const auto dir = cWorkingDir();
	return dir.isEmpty() ? QString() : (dir + u"tdata/clover_ram_chats.json"_q);
}

inline void EnsureRamLoadedLocked(RamChatStore &store) {
	const auto dir = cWorkingDir();
	if (store.loaded && store.loadedDir == dir) {
		return;
	}
	store.ids.clear();
	const auto path = RamStorePath();
	if (!path.isEmpty()) {
		QFile f(path);
		if (f.open(QIODevice::ReadOnly)) {
			const auto doc = QJsonDocument::fromJson(f.readAll());
			if (doc.isArray()) {
				for (const auto &v : doc.array()) {
					bool ok = false;
					const auto id = v.toString().toLongLong(&ok);
					if (ok && id != 0) {
						store.ids.insert(id);
					}
				}
			}
		}
	}
	store.loadedDir = dir;
	store.loaded = true;
}

inline void SaveRamLocked(const RamChatStore &store) {
	const auto path = RamStorePath();
	if (path.isEmpty()) {
		return;
	}
	QDir().mkpath(QFileInfo(path).absolutePath());
	QSaveFile f(path);
	if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return;
	}
	QJsonArray arr;
	for (const auto id : store.ids) {
		arr.append(QString::number(id));
	}
	const auto bytes = QJsonDocument(arr).toJson(QJsonDocument::Compact);
	if (f.write(bytes) == bytes.size()) {
		f.commit();
	}
}

inline bool IsBidiOrInvisibleSpoof(char32_t cp) {
	return (cp >= 0x202A && cp <= 0x202E) // LRE..RLO
		|| (cp >= 0x2066 && cp <= 0x2069) // LRI..PDI
		|| (cp == 0x200E || cp == 0x200F) // LRM / RLM
		|| (cp == 0x061C); // ALM
}

inline bool IsLatinLetter(char32_t cp) {
	return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
}

inline bool IsCyrillicLetter(char32_t cp) {
	return (cp >= 0x0400 && cp <= 0x04FF);
}

inline bool IsDangerousExecExt(const QString &ext) {
	static const QSet<QString> kDanger = {
		u"exe"_q, u"scr"_q, u"bat"_q, u"cmd"_q, u"com"_q, u"pif"_q,
		u"msi"_q, u"msp"_q, u"hta"_q, u"vbs"_q, u"vbe"_q, u"js"_q,
		u"jse"_q, u"wsf"_q, u"wsh"_q, u"ps1"_q, u"psm1"_q, u"lnk"_q,
		u"cpl"_q, u"reg"_q, u"jar"_q, u"dll"_q,
	};
	return kDanger.contains(ext);
}

inline bool IsBaitDocExt(const QString &ext) {
	static const QSet<QString> kBait = {
		u"pdf"_q, u"doc"_q, u"docx"_q, u"xls"_q, u"xlsx"_q, u"ppt"_q,
		u"pptx"_q, u"txt"_q, u"rtf"_q, u"jpg"_q, u"jpeg"_q, u"png"_q,
		u"gif"_q, u"webp"_q, u"bmp"_q, u"mp4"_q, u"mov"_q, u"avi"_q,
		u"mkv"_q, u"mp3"_q, u"wav"_q, u"zip"_q, u"rar"_q, u"7z"_q,
		u"apk"_q,
	};
	return kBait.contains(ext);
}

} // namespace detail

[[nodiscard]] inline bool IsRamOnlyChat(int64_t dialogId) {
	if (!dialogId) {
		return false;
	}
	auto &store = detail::GetRamStore();
	std::lock_guard<std::mutex> lock(store.mutex);
	detail::EnsureRamLoadedLocked(store);
	return store.ids.find(dialogId) != store.ids.end();
}

inline void SetRamOnlyChat(int64_t dialogId, bool enabled) {
	if (!dialogId) {
		return;
	}
	auto &store = detail::GetRamStore();
	std::lock_guard<std::mutex> lock(store.mutex);
	detail::EnsureRamLoadedLocked(store);
	if (enabled) {
		store.ids.insert(dialogId);
	} else {
		store.ids.erase(dialogId);
	}
	detail::SaveRamLocked(store);
}

// ---------------------------------------------------------------------------
// 2. Anti-Impostor / Homoglyph & Fake-File Guard
// ---------------------------------------------------------------------------

[[nodiscard]] inline QString AnalyzeIdentitySpoof(
		const QString &name,
		const QString &username) {
	auto checkOne = [](const QString &text, bool isHandle) -> QString {
		bool hasLatin = false;
		bool hasCyrillic = false;
		bool hasBidi = false;
		for (auto i = 0; i < text.size(); ++i) {
			const auto ch = text[i];
			const char32_t cp = ch.unicode();
			if (detail::IsBidiOrInvisibleSpoof(cp)) {
				hasBidi = true;
			} else if (detail::IsLatinLetter(cp)) {
				hasLatin = true;
			} else if (detail::IsCyrillicLetter(cp)) {
				hasCyrillic = true;
			}
		}
		if (hasBidi) {
			return isHandle ? u"RLO in @username"_q : u"Hidden RLO char"_q;
		}
		if (hasLatin && hasCyrillic) {
			return isHandle ? u"Mixed script @username"_q : u"Mixed Latin/Cyrillic"_q;
		}
		return QString();
	};
	if (const auto u = checkOne(username, true); !u.isEmpty()) {
		return u;
	}
	return checkOne(name, false);
}

[[nodiscard]] inline QString AnalyzeFilenameSpoof(const QString &filename) {
	if (filename.isEmpty()) {
		return QString();
	}
	for (auto i = 0; i < filename.size(); ++i) {
		if (detail::IsBidiOrInvisibleSpoof(filename[i].unicode())) {
			return u"RLO spoof char in filename"_q;
		}
	}
	const auto parts = filename.trimmed().toLower().split('.', Qt::SkipEmptyParts);
	if (parts.size() >= 3) {
		const auto &last = parts.back();
		const auto &prev = parts[parts.size() - 2];
		if (detail::IsDangerousExecExt(last) && detail::IsBaitDocExt(prev)) {
			return u"Double ext (.%1.%2)"_q.arg(prev, last);
		}
	}
	return QString();
}

} // namespace CloverGuard
