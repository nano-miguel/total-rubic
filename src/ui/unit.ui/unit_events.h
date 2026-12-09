// src/ui/unit.ui/unit_events.h
#ifndef UI_UNIT_EVENTS_H
#define UI_UNIT_EVENTS_H

#include <string>
#include "../../cipher/unit_encryptor.h"

namespace UnitEvents {
    void print(LogLevel level, LogEvent event, const std::string& data);
    void print_cli(LogLevel level, LogEvent event, const std::string& data);
    void print_cli_progress(uint64_t cur, uint64_t total, double speed);
    void print_worker_error(const std::string& msg);
    void print_worker_result(bool ok);
}

#endif // UI_UNIT_EVENTS_H
