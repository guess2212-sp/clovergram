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
	CLOVER_ERR_WRONG_CODE = 10,
	CLOVER_ERR_BAD_FORMAT = 11,
	CLOVER_ERR_ALREADY_EXISTS = 12,
	CLOVER_ERR_VAULT_LOCKED = 13,
	CLOVER_ERR_KEYFILE_REQUIRED = 14,
	CLOVER_ERR_RATE_LIMITED = 15,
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

/* CloverGram Rust Vault (CLV2: Argon2id 64 MiB + ChaCha20-Poly1305 + optional keyfile/DPAPI; CLV1 auto-upgrade). */
int32_t clover_vault_exists(void);
int32_t clover_vault_is_unlocked(void);
int32_t clover_vault_has_legacy_tdf(void);
int32_t clover_vault_get_remember_local(void);
uint32_t clover_vault_version(void);
int32_t clover_vault_requires_keyfile(void);
uint32_t clover_vault_lockout_remaining_secs(void);
CloverStatus clover_vault_generate_keyfile(uint8_t *out_buf, size_t out_cap);
CloverStatus clover_vault_try_auto_unlock(void);
CloverStatus clover_vault_unlock(const uint8_t *code, size_t code_len);
CloverStatus clover_vault_unlock_v2(
	const uint8_t *code,
	size_t code_len,
	const uint8_t *keyfile,
	size_t keyfile_len);
CloverStatus clover_vault_create(
	const uint8_t *code,
	size_t code_len,
	int32_t remember_local,
	size_t *out_migrated);
CloverStatus clover_vault_create_v2(
	const uint8_t *code,
	size_t code_len,
	const uint8_t *keyfile,
	size_t keyfile_len,
	int32_t remember_local,
	size_t *out_migrated);
CloverStatus clover_vault_change_code(
	const uint8_t *old_code,
	size_t old_len,
	const uint8_t *new_code,
	size_t new_len);
CloverStatus clover_vault_change_code_v2(
	const uint8_t *old_code,
	size_t old_len,
	const uint8_t *old_kf,
	size_t old_kf_len,
	const uint8_t *new_code,
	size_t new_len,
	const uint8_t *new_kf,
	size_t new_kf_len);
CloverStatus clover_vault_set_remember_local(int32_t remember_local);
CloverStatus clover_vault_lock(void);
CloverStatus clover_vault_seal_tdf_payload(
	int32_t version,
	const uint8_t *plain,
	size_t plain_len,
	uint8_t *out_buf,
	size_t out_cap,
	size_t *out_len);
CloverStatus clover_vault_open_clv_payload(
	int32_t version,
	const uint8_t *sealed,
	size_t sealed_len,
	uint8_t *out_buf,
	size_t out_cap,
	size_t *out_len);

#ifdef __cplusplus
}
#endif
