// src/ui/util/progress_bar.cpp
#include "progress_bar.h"

ProgressBar::ProgressBar(int bar_width, const std::string& pre, const std::string& suf)
    : width(bar_width), prefix(pre), suffix(suf), total_bytes(0), current_bytes(0), last_speed(0) {
    start_time = std::chrono::steady_clock::now();
}

void ProgressBar::setTotal(uint64_t total) { total_bytes = total; }

void ProgressBar::update(uint64_t current) {
    current_bytes = current;
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_time).count();
    if (elapsed > 0)
        last_speed = (current_bytes / 1048576.0) / (elapsed / 1000.0);
    render();
}

void ProgressBar::render() {
    if (total_bytes == 0) return;
    
    double progress = (double)current_bytes / total_bytes;
    int pos = (int)(width * progress);

    double gb_done = current_bytes / (double)(1024ULL * 1024ULL * 1024ULL);
    double gb_total = total_bytes / (double)(1024ULL * 1024ULL * 1024ULL);

    int percent = (int)(progress * 100);
    
    std::string eta = TR().t("unit_eta_calculating");
    if (last_speed > 0 && current_bytes > 0) {
        uint64_t remaining_bytes = total_bytes - current_bytes;
        double remaining_secs = remaining_bytes / (last_speed * 1048576.0);
        
        if (remaining_secs < 3600) {
            int minutes = (int)remaining_secs / 60;
            int seconds = (int)remaining_secs % 60;
            std::stringstream ss; ss << minutes << "m " << seconds << "s"; eta = ss.str();

        } else {
            int hours = (int)remaining_secs / 3600;
            int minutes = ((int)remaining_secs % 3600) / 60;
            std::stringstream ss; ss << hours << "h " << minutes << "m"; eta = ss.str();
        }
    }
    
    std::cout << "\r" << prefix << " " << BLUE << "[" << RESET;
    for (int i = 0; i < width; ++i) {
        if (i < pos) std::cout << GREEN << "█" << RESET;
        else if (i == pos) std::cout << BLUE << "█" << RESET;
        else std::cout << "░";
    }
    std::cout << BLUE << "]" << RESET;
    std::cout << " " << GREEN << std::setw(3) << percent << "%" << RESET;
    std::cout << " " << BLUE << std::fixed << std::setprecision(2) << gb_done << "/" << gb_total << " GB" << RESET;
    std::cout << " " << GREEN << std::fixed << std::setprecision(2) << last_speed << " MB/s" << RESET;
    std::cout << " " << BLUE << "ETA: " << eta << RESET;
    std::cout << suffix;
    std::cout.flush();
}

void ProgressBar::finish() { std::cout << std::endl; }
