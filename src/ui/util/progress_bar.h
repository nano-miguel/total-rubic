// src/ui/util/progress_bar.h
#ifndef UI_UTIL_PROGRESS_BAR_H
#define UI_UTIL_PROGRESS_BAR_H

#include <iostream>
#include <string>
#include <chrono>
#include <iomanip>
#include <sstream>
#include "../translator.h"

#ifndef RESET
#define RESET  "\033[0m"
#define BLUE   "\033[34m"
#define GREEN  "\033[32m"
#endif

class ProgressBar {
private:
    int width;
    std::string prefix;
    std::string suffix;
    std::chrono::steady_clock::time_point start_time;

    uint64_t total_bytes;
    uint64_t current_bytes;
    double last_speed;

public:
    ProgressBar(int bar_width = 50, const std::string& pre = "", const std::string& suf = "");
    void setTotal(uint64_t total);
    void update(uint64_t current);
    void render();
    void finish();
};

#endif // UI_UTIL_PROGRESS_BAR_H
