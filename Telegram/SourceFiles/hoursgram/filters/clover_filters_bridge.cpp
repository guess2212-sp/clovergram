/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#include "hoursgram/filters/clover_filters_bridge.h"

#include "clover_filters.h"
#include "settings.h"

#include <cstdint>
#include <mutex>

namespace HoursGram::Filters {
namespace {

static_assert(sizeof(FilterId) == sizeof(int32_t));
static_assert(sizeof(uint64) == sizeof(uint64_t));

[[nodiscard]] std::vector<int32_t> ToRaw(const std::vector<FilterId> &ids) {
	auto out = std::vector<int32_t>();
	out.reserve(ids.size());
	for (const auto id : ids) {
		out.push_back(static_cast<int32_t>(id));
	}
	return out;
}

[[nodiscard]] std::vector<FilterId> FromRaw(
		const std::vector<int32_t> &raw,
		size_t count) {
	auto out = std::vector<FilterId>();
	out.reserve(count);
	for (size_t i = 0; i < count; ++i) {
		out.push_back(FilterId(raw[i]));
	}
	return out;
}

} // namespace

void EnsureInitialized() {
	static std::mutex initMutex;
	static QString initializedDir;
	const auto working = cWorkingDir();
	if (working.isEmpty()) {
		return;
	}
	const auto dir = working + u"tdata"_q;
	const auto lock = std::lock_guard(initMutex);
	if (initializedDir == dir) {
		return;
	}
	const auto utf8 = dir.toUtf8();
	if (clover_init_store(utf8.constData()) == CLOVER_OK) {
		initializedDir = dir;
	}
}

bool HasSavedOrder(uint64 userId) {
	EnsureInitialized();
	return clover_has_saved_order(static_cast<uint64_t>(userId)) != 0;
}

bool ApplyOrder(
		uint64 userId,
		const std::vector<FilterId> &current,
		std::vector<FilterId> &out) {
	EnsureInitialized();
	if (current.size() < 2) {
		out = current;
		return false;
	}
	const auto rawIn = ToRaw(current);
	auto rawOut = std::vector<int32_t>(rawIn.size());
	auto outLen = size_t(0);
	auto changed = int32_t(0);
	const auto status = clover_apply_order(
		static_cast<uint64_t>(userId),
		rawIn.data(),
		rawIn.size(),
		rawOut.data(),
		rawOut.size(),
		&outLen,
		&changed);
	if (status != CLOVER_OK || outLen != current.size()) {
		out = current;
		return false;
	}
	out = FromRaw(rawOut, outLen);
	return changed != 0;
}

void SaveOrder(uint64 userId, const std::vector<FilterId> &order) {
	EnsureInitialized();
	const auto raw = ToRaw(order);
	[[maybe_unused]] const auto status = clover_save_order(
		static_cast<uint64_t>(userId),
		raw.empty() ? nullptr : raw.data(),
		raw.size());
}

bool ReorderAndSave(
		uint64 userId,
		const std::vector<FilterId> &current,
		int oldPosition,
		int newPosition,
		int unlockedLimit,
		std::vector<FilterId> &out) {
	EnsureInitialized();
	if (oldPosition < 0
			|| newPosition < 0
			|| unlockedLimit <= 0
			|| current.empty()) {
		return false;
	}
	const auto rawIn = ToRaw(current);
	auto rawOut = std::vector<int32_t>(rawIn.size());
	auto outLen = size_t(0);
	const auto status = clover_reorder_and_save(
		static_cast<uint64_t>(userId),
		rawIn.data(),
		rawIn.size(),
		static_cast<size_t>(oldPosition),
		static_cast<size_t>(newPosition),
		static_cast<size_t>(unlockedLimit),
		rawOut.data(),
		rawOut.size(),
		&outLen);
	if (status != CLOVER_OK) {
		return false;
	}
	out = FromRaw(rawOut, outLen);
	return true;
}

bool MoveRelativeAndSave(
		uint64 userId,
		const std::vector<FilterId> &current,
		FilterId filterId,
		int delta,
		int unlockedLimit,
		std::vector<FilterId> &out) {
	EnsureInitialized();
	if (unlockedLimit <= 0 || current.empty()) {
		return false;
	}
	const auto rawIn = ToRaw(current);
	auto rawOut = std::vector<int32_t>(rawIn.size());
	auto outLen = size_t(0);
	const auto status = clover_move_relative_and_save(
		static_cast<uint64_t>(userId),
		rawIn.data(),
		rawIn.size(),
		static_cast<int32_t>(filterId),
		static_cast<int32_t>(delta),
		static_cast<size_t>(unlockedLimit),
		rawOut.data(),
		rawOut.size(),
		&outLen);
	if (status != CLOVER_OK) {
		return false;
	}
	out = FromRaw(rawOut, outLen);
	return true;
}

std::vector<FilterId> BuildServerOrder(
		const std::vector<FilterId> &local,
		bool isPremium) {
	if (local.empty()) {
		return {};
	}
	const auto rawIn = ToRaw(local);
	auto rawOut = std::vector<int32_t>(rawIn.size());
	auto outLen = size_t(0);
	const auto status = clover_build_server_order(
		rawIn.data(),
		rawIn.size(),
		isPremium ? 1 : 0,
		rawOut.data(),
		rawOut.size(),
		&outLen);
	if (status != CLOVER_OK) {
		return local;
	}
	return FromRaw(rawOut, outLen);
}

void ResetOrder(uint64 userId) {
	EnsureInitialized();
	[[maybe_unused]] const auto status = clover_reset_order(
		static_cast<uint64_t>(userId));
}

} // namespace HoursGram::Filters
