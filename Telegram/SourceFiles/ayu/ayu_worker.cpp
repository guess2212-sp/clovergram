// This is the source code of HorusGram for Desktop.
//
// We do not and cannot prevent the use of our code,
// but be respectful and credit the original author.
//
// Copyright @Radolyn, 2026
#include "ayu/ayu_worker.h"

#include "apiwrap.h"
#include "ayu_settings.h"
#include "base/timer.h"
#include "base/unixtime.h"
#include "core/application.h"
#include "data/data_user.h"
#include "data/entities.h"
#include "main/main_account.h"
#include "main/main_domain.h"
#include "main/main_session.h"

namespace AyuWorker {

void runOnce();

std::unordered_map<ID, bool> state;
std::unordered_map<ID, crl::time> lastForcedOffline;

base::Timer &workerTimer() {
	static base::Timer timer([] {
		runOnce();
	});
	return timer;
}

void markAsOnline(not_null<Main::Session*> session) {
	const auto id = session->userId().bare;
	state[id] = true;
	const auto &ghost = AyuSettings::ghost(session);
	if (!ghost.sendOnlinePackets() || ghost.sendOfflinePacketAfterOnline()) {
		session->api().request(MTPaccount_UpdateStatus(
			MTP_bool(true)
		)).send();
		state[id] = false;
		lastForcedOffline[id] = crl::now();
	}
	workerTimer().cancel();
	workerTimer().callEach(3000);
}

void lateInit() {
	for (const auto &[index, account] : Core::App().domain().accounts()) {
		if (const auto session = account->maybeSession()) {
			const auto id = session->userId().bare;
			state[id] = true;
		}
	}
}

void runOnce() {
	if (!Core::IsAppLaunched() || !Core::App().domain().started() || Core::Quitting()) {
		return;
	}

	if (state.empty()) {
		lateInit();
	}

	const auto t = base::unixtime::now();
	const auto now = crl::now();

	for (const auto &[index, account] : Core::App().domain().accounts()) {
		if (account) {
			if (const auto session = account->maybeSession()) {
				const auto id = session->userId().bare;
				if (!state.contains(id)) {
					state[id] = true;
				}

				const auto &ghost = AyuSettings::ghost(session);
				const auto alwaysOffline = !ghost.sendOnlinePackets();
				if (!alwaysOffline && !ghost.sendOfflinePacketAfterOnline()) {
					continue;
				}

				const auto periodicDue = alwaysOffline
					&& (!lastForcedOffline.contains(id)
						|| (now - lastForcedOffline[id]) >= 15000);

				if (state[id] || session->user()->lastseen().isOnline(t) || periodicDue) {
					session->api().request(MTPaccount_UpdateStatus(
						MTP_bool(true)
					)).send();
					state[id] = false;
					lastForcedOffline[id] = now;

					DEBUG_LOG(("[CloverGram] Sent offline for account with id %1").arg(id));
				}
			}
		}
	}
}

void initialize() {
	workerTimer().callEach(3000);
}

}
