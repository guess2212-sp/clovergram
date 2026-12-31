/*
This file is part of CloverGram (HorusGram Desktop fork).
License: GPL-3.0-or-later
*/
#pragma once

#include <memory>

namespace Ui {
class Show;
} // namespace Ui

namespace HoursGram::Updater {

void ShowUpdaterDialog(std::shared_ptr<Ui::Show> show);
void StartAutoCheck(std::shared_ptr<Ui::Show> show);

} // namespace HoursGram::Updater
