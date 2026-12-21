// cipher/unit/devdetect.cpp
#include "../unit_encryptor.h"

#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <unistd.h>
#include <string>
#include <string_view>
#include <filesystem>

namespace {
std::string readSysFile(const std::string& path) {
    std::ifstream file(path);
    std::string line;
    
    if (!std::getline(file, line)) {
        return "";
    }
    line.erase(line.find_last_not_of(" \n\r\t") + 1);
    return line;
}

}  


std::string DevDetect::getSysPath(
    const std::string& device) {
    std::string_view devname = device;

    if (devname.starts_with("/dev/")) {
        devname.remove_prefix(5);
    }
    while (!devname.empty() 
        && std::isdigit(static_cast<unsigned char>(devname.back()))) {
        devname.remove_suffix(1);
    }
    return "/sys/block/" + std::string(devname);
}

bool DevDetect::checkUSB(
    const std::string& syspath) {
    std::ifstream uevent_file(syspath + "/device/uevent");
    std::string line;

    while (std::getline(uevent_file, line)) {
        auto it = std::search(
        line.begin(), line.end(), "usb", "usb" + 3,[](char c1, char c2){ 
            return std::toupper(c1) == std::toupper(c2); 
            });  
            
        if (it != line.end()) {
            return true;
        }
    }

    std::error_code ec;
    auto target = std::filesystem::read_symlink(syspath, ec);

    if (!ec && target.string().find("usb") != std::string::npos) {
        return true;
    }

    return false;
}

std::string DevDetect::readSpeed(
    const std::string& syspath) {
    std::string v = readSysFile(syspath + "/device/speed");
    if (!v.empty()) return v;

    std::filesystem::path p(syspath);
    for (int i = 0; i < 4; ++i) {
        p = p.parent_path();
        if (p.empty()) break;   
        v = readSysFile((p / "speed").string());
        if (!v.empty()) return v;
    }

    std::error_code ec;
    auto real = std::filesystem::canonical(syspath + "/device", ec);
    if (!ec) {
        for (int i = 0; i < 4; ++i) {
            real = real.parent_path();
            if (real.empty()) break;
            v = readSysFile((real / "speed").string());
            if (!v.empty()) return v;
        }
    }

    return "";
}

bool DevDetect::checkNVMe(
    const std::string& d) {
    return d.find("nvme") != std::string::npos;
}

bool DevDetect::checkSD(
    const std::string& d) {
    return d.find("mmcblk") != std::string::npos;
}

bool DevDetect::isRemovable(
    const std::string& syspath) {
    return readSysFile(syspath + "/removable") == "1";
}

DevType DevDetect::detect(
    const std::string& device) {
    std::string_view devname = device;
    if (devname.starts_with("/dev/")) {
        devname.remove_prefix(5);
    }
    
    if (checkNVMe(std::string(devname)))
        return DevType::NVME;

    if (checkSD(std::string(devname)))   
        return DevType::SD_CARD;

    std::string syspath = getSysPath(device);
    if (checkUSB(syspath) || isRemovable(syspath)) {
        try {
            std::string speed_str = readSpeed(syspath);
            if (!speed_str.empty()) {
                int speed = std::stoi(speed_str);
        
                return speed >= 500 ? DevType::USB3 : DevType::USB2;
            }
        } catch (...) {
        }
        return DevType::USB2;
    }

    
    std::string rot_val = readSysFile(syspath + "/queue/rotational");
    
    if (rot_val.empty()) return DevType::UNKNOWN;

    return rot_val == "0" ? DevType::SSD_SATA : DevType::HDD;
}