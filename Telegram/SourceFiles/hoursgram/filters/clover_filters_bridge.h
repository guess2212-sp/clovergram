/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <vector>

namespace HoursGram::Filters {

void EnsureInitialized();

[[nodiscard]] bool HasSavedOrder(uint64 userId);

[[nodiscard]] bool ApplyOrder(
	uint64 userId,
	const std::vector<FilterId> &current,
	std::vector<FilterId> &out);

void SaveOrder(uint64 userId, const std::vector<FilterId> &order);

[[nodiscard]] bool ReorderAndSave(
	uint64 userId,
	const std::vector<FilterId> &current,
	int oldPosition,
	int newPosition,
	int unlockedLimit,
	std::vector<FilterId> &out);

[[nodiscard]] bool MoveRelativeAndSave(
	uint64 userId,
	const std::vector<FilterId> &current,
	FilterId filterId,
	int delta,
	int unlockedLimit,
	std::vector<FilterId> &out);

[[nodiscard]] std::vector<FilterId> BuildServerOrder(
	const std::vector<FilterId> &local,
	bool isPremium);

void ResetOrder(uint64 userId);

} // namespace HoursGram::Filters
