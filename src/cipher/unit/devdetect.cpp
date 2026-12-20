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

/* 
 * Lee un archivo del sistema y limpia los saltos de línea.
 */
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

/*
 * Obtiene la ruta base del sistema sysfs 
 */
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

/*
 * Comprueba si el dispositivo está conectado mediante bus USB.
 */
bool DevDetect::checkUSB(
    const std::string& syspath) {
    /* Analizar archivo en busca de la firma USB */
    std::ifstream uevent_file(syspath + "/device/uevent");
    std::string line;

    while (std::getline(uevent_file, line)) {
        auto it = std::search(
            line.begin(), 
            line.end(), 
            "usb", "usb" + 3, [](char c1, char c2){ 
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

/*
 * Lee la velocidad del enlace USB.
 * En muchos kernels/controladores usb-storage, el archivo speed no está
 * en <syspath>/device/speed sino en un nivel superior del árbol USB.
 * Subimos por los padres y resolvemos el symlink de device para encontrarlo.
 */
std::string DevDetect::readSpeed(
    const std::string& syspath) {
    // 1) Ruta directa habitual
    std::string v = readSysFile(syspath + "/device/speed");
    if (!v.empty()) return v;

    // 2) Subir niveles sobre syspath
    std::filesystem::path p(syspath);
    for (int i = 0; i < 4; ++i) {
        p = p.parent_path();
        if (p.empty()) break;
        v = readSysFile((p / "speed").string());
        if (!v.empty()) return v;
    }

    // 3) Resolver el symlink de device y buscar speed hacia arriba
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

/*
 * Identifica y clasifica el tipo de dispositivo
 */
DevType DevDetect::detect(
    const std::string& device) {
    std::string_view devname = device;
    if (devname.starts_with("/dev/")) {
        devname.remove_prefix(5);
    }
    /* Detección por nombre (sin I/O) */
    if (checkNVMe(std::string(devname)))
        return DevType::NVME;

    if (checkSD(std::string(devname)))   
        return DevType::SD_CARD;

    /* Detección por sysfs (con I/O) */
    std::string syspath = getSysPath(device);

    /* Si es USB o extraíble, intentamos leer la velocidad */
    if (checkUSB(syspath) || isRemovable(syspath)) {
        try {
            std::string speed_str = readSpeed(syspath);
            if (!speed_str.empty()) {
                int speed = std::stoi(speed_str);
                // 480M -> USB 2.0; 5000M/10000M -> USB 3.x
                return speed >= 500 ? DevType::USB3 : DevType::USB2;
            }
        } catch (...) {
            // Si no se puede parsear, asumimos USB2
        }
        return DevType::USB2;
    }

    // Si no es USB/SD, evaluamos si es HDD o SSD
    std::string rot_val = readSysFile(syspath + "/queue/rotational");
    
    // Salimos si no hay datos
    if (rot_val.empty()) return DevType::UNKNOWN;

    return rot_val == "0" ? DevType::SSD_SATA : DevType::HDD;
}