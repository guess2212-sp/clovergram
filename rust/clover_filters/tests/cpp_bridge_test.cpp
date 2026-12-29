#include "clover_filters.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#define CHECK(expr)                                                               \
	do {                                                                          \
		if (!(expr)) {                                                            \
			std::fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
			std::abort();                                                         \
		}                                                                         \
	} while (0)

namespace {

void CheckVec(const std::vector<int32_t> &got, const std::vector<int32_t> &expected) {
	if (got != expected) {
		std::fprintf(stderr, "Mismatch! got=[");
		for (size_t i = 0; i < got.size(); ++i) {
			std::fprintf(stderr, "%s%d", i ? "," : "", got[i]);
		}
		std::fprintf(stderr, "] expected=[");
		for (size_t i = 0; i < expected.size(); ++i) {
			std::fprintf(stderr, "%s%d", i ? "," : "", expected[i]);
		}
		std::fprintf(stderr, "]\n");
		std::abort();
	}
}

} // namespace

int main() {
	CHECK(clover_schema_version() == 1);

	const auto dir = std::filesystem::temp_directory_path() / "clover_cpp_bridge_test";
	std::filesystem::remove_all(dir);
	std::filesystem::create_directories(dir);
	const auto dirUtf8 = dir.u8string();
	const std::string dirStr(reinterpret_cast<const char*>(dirUtf8.data()), dirUtf8.size());

	CHECK(clover_init_store(dirStr.c_str()) == CLOVER_OK);

	const uint64_t uid1 = 777001;
	const uint64_t uid2 = 777002;
	CHECK(clover_has_saved_order(uid1) == 0);

	// Mimic user's screenshot: Все(0), r(2), c(3), test(4), save(5)
	const std::vector<int32_t> initial{ 0, 2, 3, 4, 5 };
	std::vector<int32_t> out(initial.size());
	size_t outLen = 0;

	// Move "Все" (0) to index 3 (right of "test")
	CHECK(clover_reorder_and_save(
		uid1, initial.data(), initial.size(), 0, 3, 5, out.data(), out.size(), &outLen) == CLOVER_OK);
	out.resize(outLen);
	CheckVec(out, { 2, 3, 4, 0, 5 });

	// Move "save" (5) left by 1
	std::vector<int32_t> moved(out.size());
	CHECK(clover_move_relative_and_save(
		uid1, out.data(), out.size(), 5, -1, 5, moved.data(), moved.size(), &outLen) == CLOVER_OK);
	moved.resize(outLen);
	CheckVec(moved, { 2, 3, 4, 5, 0 });

	// Simulate restart: re-init from disk and verify order persists over server order
	CHECK(clover_init_store(dirStr.c_str()) == CLOVER_OK);
	CHECK(clover_has_saved_order(uid1) == 1);
	CHECK(clover_has_saved_order(uid2) == 0);

	const std::vector<int32_t> serverList{ 0, 2, 3, 4, 5, 99 };
	std::vector<int32_t> applied(serverList.size());
	int32_t changed = 0;
	CHECK(clover_apply_order(
		uid1, serverList.data(), serverList.size(), applied.data(), applied.size(), &outLen, &changed) == CLOVER_OK);
	applied.resize(outLen);
	CHECK(changed == 1);
	CheckVec(applied, { 2, 3, 4, 5, 0, 99 });

	// Verify server payload moves 0 to front only for non-premium
	std::vector<int32_t> serverPayload(applied.size());
	CHECK(clover_build_server_order(
		applied.data(), applied.size(), 0, serverPayload.data(), serverPayload.size(), &outLen) == CLOVER_OK);
	serverPayload.resize(outLen);
	CheckVec(serverPayload, { 0, 2, 3, 4, 5, 99 });

	// Premium keeps exact order
	CHECK(clover_build_server_order(
		applied.data(), applied.size(), 1, serverPayload.data(), serverPayload.size(), &outLen) == CLOVER_OK);
	serverPayload.resize(outLen);
	CheckVec(serverPayload, { 2, 3, 4, 5, 0, 99 });

	// Locked slot check (separate output buffer)
	std::vector<int32_t> lockedOut(applied.size());
	CHECK(clover_reorder_and_save(
		uid1, applied.data(), applied.size(), 0, 5, 5, lockedOut.data(), lockedOut.size(), &outLen) == CLOVER_ERR_LOCKED);

	// Multi-account isolation
	const std::vector<int32_t> acc2{ 0, 10, 20 };
	std::vector<int32_t> acc2Out(acc2.size());
	CHECK(clover_move_relative_and_save(
		uid2, acc2.data(), acc2.size(), 20, -2, 3, acc2Out.data(), acc2Out.size(), &outLen) == CLOVER_OK);
	acc2Out.resize(outLen);
	CheckVec(acc2Out, { 20, 0, 10 });

	// Reset uid1 does not affect uid2
	CHECK(clover_reset_order(uid1) == CLOVER_OK);
	CHECK(clover_has_saved_order(uid1) == 0);
	CHECK(clover_has_saved_order(uid2) == 1);

	std::filesystem::remove_all(dir);
	std::printf("C++20 <-> Rust MSVC ABI integration test PASSED\n");
	return 0;
}
