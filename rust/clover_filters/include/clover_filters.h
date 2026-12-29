/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum CloverStatus {
	CLOVER_OK = 0,
	CLOVER_ERR_NULL_ARG = 1,
	CLOVER_ERR_INVALID_ARG = 2,
	CLOVER_ERR_BUFFER_TOO_SMALL = 3,
	CLOVER_ERR_OUT_OF_BOUNDS = 4,
	CLOVER_ERR_LOCKED = 5,
	CLOVER_ERR_NOT_FOUND = 6,
	CLOVER_ERR_NOT_INITIALIZED = 7,
	CLOVER_ERR_IO = 8,
	CLOVER_ERR_PANIC = 9,
} CloverStatus;

uint32_t clover_schema_version(void);

CloverStatus clover_init_store(const char *storage_dir_utf8);

/* Returns 1 if a non-empty local order is persisted for user_id, else 0. */
int32_t clover_has_saved_order(uint64_t user_id);

CloverStatus clover_load_order(
	uint64_t user_id,
	int32_t *out_ids,
	size_t out_cap,
	size_t *out_len);

CloverStatus clover_save_order(
	uint64_t user_id,
	const int32_t *ids,
	size_t len);

CloverStatus clover_reset_order(uint64_t user_id);

CloverStatus clover_apply_order(
	uint64_t user_id,
	const int32_t *current_ids,
	size_t len,
	int32_t *out_ids,
	size_t out_cap,
	size_t *out_len,
	int32_t *out_changed);

CloverStatus clover_reorder_and_save(
	uint64_t user_id,
	const int32_t *current_ids,
	size_t len,
	size_t from_index,
	size_t to_index,
	size_t unlocked_limit,
	int32_t *out_ids,
	size_t out_cap,
	size_t *out_len);

CloverStatus clover_move_relative_and_save(
	uint64_t user_id,
	const int32_t *current_ids,
	size_t len,
	int32_t filter_id,
	int32_t delta,
	size_t unlocked_limit,
	int32_t *out_ids,
	size_t out_cap,
	size_t *out_len);

CloverStatus clover_build_server_order(
	const int32_t *local_ids,
	size_t len,
	int32_t is_premium,
	int32_t *out_ids,
	size_t out_cap,
	size_t *out_len);

#ifdef __cplusplus
}
#endif
