// cipher/unit/unit_os.cpp
#include "../unit_encryptor.h"
#include <sys/wait.h>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <sstream>

// Evita inyecciones si por lo que sea el path de device viene sucio
static bool isValidDevicePath(const std::string& path) {
    if (path.find("/dev/") != 0) return false;
    if (path.find(';') != std::string::npos) return false;
    if (path.find('&') != std::string::npos) return false;
    if (path.find('|') != std::string::npos) return false;
    return true;
}

// Busca el mount point real de un device en /proc/mounts.
// Maneja tanto match directo (/dev/sda1) como symlinks
// (/dev/disk/by-uuid/XXXX -> /dev/sda1).
static std::string findMountPointForDevice(const std::string& device_path) {
    std::ifstream mounts("/proc/mounts");
    std::string line;
    while (std::getline(mounts, line)) {
        std::istringstream iss(line);
        std::string dev, mnt, fs;
        iss >> dev >> mnt >> fs;

        if (dev == device_path) return mnt;

        if (dev.rfind("/dev/", 0) == 0) {
            std::error_code ec;
            auto target = std::filesystem::canonical(dev, ec);
            if (!ec && target.string() == device_path) return mnt;
        }
    }
    return "";
}

int UnitEncryptor::safeExec(
    const std::vector<std::string>& args,
    bool need_sudo) {
    if (args.empty()) return -1;

    pid_t pid = fork();
    if (pid == -1) return -1;

    if (pid == 0) {
        setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
        std::vector<char*> c_args;

        if (need_sudo && geteuid() != 0) {
            c_args.push_back(const_cast<char*>("sudo"));
            // Sin "-n": sudo pide contraseña por terminal si hace falta
        }
        for (const auto& arg : args) {
            c_args.push_back(const_cast<char*>(arg.c_str()));
        }
        c_args.push_back(nullptr);

        execvp(c_args[0], c_args.data());
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

bool UnitEncryptor::mountDevice(
    const StorUnit& u,
    const std::string& point) {
    log(LogLevel::Info,
        LogEvent::Mounting, point);

    if (!isValidDevicePath(u.device_path)) return false;

    safeExec({"mkdir", "-p", point}, true);

    std::string fs = u.filesystem;

    if (fs.empty() && strlen(u.fs_info.fstype) > 0)
        fs = u.getSafeFSType();

    int ret = fs.empty()
        ? safeExec({"mount", u.device_path, point}, true)
        : safeExec({"mount", "-t", fs, u.device_path, point}, true);

    if (ret == 0) {
        log(LogLevel::Success,
            LogEvent::Mounted, point);
        return true;
    }

    log(LogLevel::Error,
        LogEvent::MountFailed, std::to_string(ret));
    return false;
}

bool UnitEncryptor::unmountDevice(StorUnit& u) {
    // Buscar mount point real en /proc/mounts.
    // Si udisks lo montó en otra ruta distinta a u.mount_point (o si
    // el cache nunca se enteró), usar esa ruta para el umount.
    std::string real_mp = findMountPointForDevice(u.device_path);

    if (real_mp.empty() && !u.is_mounted) return true;

    std::string target = !real_mp.empty() ? real_mp : u.mount_point;
    log(LogLevel::Info, LogEvent::Unmounting, target);

    safeExec({"umount", "-l", target}, true);

    // Verificar que ya no esté montado en /proc/mounts
    std::string still = findMountPointForDevice(u.device_path);
    if (!still.empty()) return false;

    u.is_mounted = false;
    u.mount_point.clear();

    log(LogLevel::Success,
        LogEvent::Unmounted, "");

    return true;
}

bool UnitEncryptor::formatDevice(
    const StorUnit& unit,
    const std::string& fstype) {

    log(LogLevel::Info,
        LogEvent::FormatStart, fstype);

    if (!isValidDevicePath(unit.device_path)) return false;

    int res = -1;
    if (fstype == "vfat" || fstype == "fat32") res = safeExec(
        {"mkfs.vfat", "-F", "32", unit.device_path}, true);
    else if (fstype == "ntfs") res = safeExec(
        {"mkfs.ntfs", "-f", unit.device_path}, true);
    else if (fstype == "ext4") res = safeExec(
        {"mkfs.ext4", "-F", unit.device_path}, true);
    else res = safeExec(
        {"mkfs." + fstype, unit.device_path}, true);

    if (res == 0) {
        log(LogLevel::Success,
            LogEvent::FormatOk, "");
        return true;
    }

    log(LogLevel::Error,
        LogEvent::FormatFailed, std::to_string(res));
    return false;
}