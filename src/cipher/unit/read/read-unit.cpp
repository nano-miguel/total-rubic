// cipher/unit/device/read-unit.cpp
//
// Deteccion de unidades: /proc/mounts (montadas) + /dev (desmontadas).

#include "../unit_encryptor.h"

#include <filesystem>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fstream>
#include <sstream>

// Excluye loop y ram: son virtuales y no aportan nada al menu del usuario.
bool UnitEncryptor::isPhysicalDevice(
    const std::string& p) {
    return p.find("/dev/loop") ==
        std::string::npos && p.find("/dev/ram") ==
        std::string::npos;
}

// Devuelve el disco padre de una particion (sda1 -> sda).
// NVMe usa 'p' como separador (nvme0n1p2 -> nvme0n1), no digitos.
std::string UnitEncryptor::getParentDevice(
    const std::string& path) {
        std::string dev = path;

    if (dev.find("/dev/") == 0) dev = dev.substr(5);
    if (dev.find("nvme") == 0) {
        size_t p = dev.find('p');
        return "/dev/" + (p != std::string::npos ? dev.substr(0, p) : dev);
        }
        size_t p = dev.find_first_of("0123456789");
        return p != std::string::npos ? "/dev/" + dev.substr(0, p) : "";
}

// Fail-safe: ante fallo asumimos disco de sistema.
// Falso positivo solo molesta; falso negativo permitiria cifrar el SO.
bool UnitEncryptor::isSystemDisk(
    const std::string& path) {
    int pipefd[2];
    if (pipe(pipefd) == -1) return true;

    pid_t pid = fork();
    if (pid == -1) {
        close(pipefd[0]); close(pipefd[1]);
        return true;
    }

    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);

        // Ruta fija de lsblk: evita depender del PATH del usuario.
        const char* lsblk_path = "/usr/bin/lsblk";
        if (access(lsblk_path, X_OK) != 0) lsblk_path = "/bin/lsblk";

        // execl NO usa shell, no hay inyeccion posible.
        execl(lsblk_path, "lsblk", "-rno", "MOUNTPOINTS", path.c_str(), nullptr);
        _exit(127);
    }

    close(pipefd[1]);
    char buffer[256];
    bool is_system = false;
    ssize_t n;

    while ((n = read(pipefd[0], buffer, sizeof(buffer) - 1)) > 0) {
        buffer[n] = '\0';
        std::string output(buffer);

        if (output.find("/\n") != std::string::npos ||
            output.find("/boot") != std::string::npos ||
            output.find("[SWAP]") != std::string::npos) {
            is_system = true;
            break;
        }
    }

    close(pipefd[0]);
    waitpid(pid, nullptr, 0);
    return is_system;
}

// Solo ve filesystems montados; en una unidad cifrada el tipo
// real esta en la cabecera (hdr.fs_info).
FSInfo UnitEncryptor::getFSInfo(
    const std::string& path) {
    FSInfo info;
        std::ifstream mounts("/proc/mounts");
        std::string line;
    while (std::getline(mounts, line)) {
        std::istringstream iss(line);
        std::string dev, mnt, fs; iss >> dev >> mnt >> fs;
        if (dev == path) {
            strncpy(info.fstype, fs.c_str(), sizeof(info.fstype) - 1);
            return info;
        }
    }
    return info;
}

// El kernel crea /sys/class/block/<dev>/partition solo para particiones.
bool UnitEncryptor::isPartition(
    const std::string& dev) {
    std::string devname = std::filesystem::path(dev).filename().string();
    struct stat st;
    return stat(("/sys/class/block/" + devname + "/partition").c_str(), &st) == 0;
}

// Rellena los metadatos de una unidad (requiere device_path puesto).
void UnitEncryptor::gather_device_data(
    StorUnit& u) {
    std::string devname = std::filesystem::path(u.device_path).filename().string();
    std::ifstream sf("/sys/class/block/" + devname + "/size");

    // sysfs da el tamano en sectores de 512 bytes.
    uint64_t sectors = 0;
    if (sf >> sectors) u.total_size = sectors * 512ULL;

    int fd = open(u.device_path.c_str(), O_RDONLY);
    if (fd >= 0) {
        u.is_encrypted = isUnitEncrypt(u.device_path);
        u.fs_info = getFSInfo(u.device_path);
        u.label = u.fs_info.label;
        close(fd);

    } else if (errno == EACCES || errno == EPERM) {
        // Sin permisos: la UI ofrecera delegar en sudo mas tarde.
        u.requires_elevation = true;
    }
        u.device_type = DevDetect::detect(u.device_path);
        u.has_header_backup = backup_mgr.backupExists(u.device_path);
        u.is_system_disk = isSystemDisk(u.device_path);
        u.parent_device = getParentDevice(u.device_path);
        u.is_partition = isPartition(u.device_path);
}

// Pasada 1: unidades montadas, desde /proc/mounts.
void UnitEncryptor::addMountedFilesystems(std::map<std::string, StorUnit>& uniq, std::set<std::string>& seen) {
    std::ifstream mounts("/proc/mounts");
    std::string line;

    while (std::getline(mounts, line)) {
        std::istringstream iss(line);
        std::string dev, mnt, fs;
        iss >> dev >> mnt >> fs;

        if (dev.find("/dev/") != 0 || !isPhysicalDevice(dev)) continue;

        StorUnit u;
        u.device_path = dev;
        u.mount_point = mnt;
        u.filesystem = fs;
        u.is_mounted = true;

        gather_device_data(u);
        uniq[dev] = u;
        seen.insert(dev);
    }
}

// Pasada 2: unidades desmontadas desde /dev.
// Se salta un disco completo si ya estan listadas sus particiones.
void UnitEncryptor::scanUnmountedBlockDevices(std::map<std::string, StorUnit>& uniq,
    const std::set<std::string>& seen) {
    DIR* d = opendir("/dev");
    if (!d) return;

    struct dirent* e;
    while ((e = readdir(d))) {
        std::string name = e->d_name;
        std::string dev = "/dev/" + name;

        if ((name.find("sd") != 0 && name.find("hd") != 0 &&
            name.find("nvme") != 0 && name.find("mmcblk") != 0) ||
            seen.count(dev) || !isPhysicalDevice(dev)) continue;

        // FIX: solo nodos de BLOQUE. /dev/nvme0 es el controlador
        // (character device): sin este chequeo lsblk falla con
        // "no es un dispositivo de bloques".
        struct stat st;
        if (stat(dev.c_str(), &st) != 0 || !S_ISBLK(st.st_mode)) continue;

        if (!isPartition(dev)) {
            bool has_parts = false;

            for (auto& p : uniq) {
                if (p.second.parent_device == dev) { has_parts = true; break; }
                }
                if (has_parts) continue;
            }
            StorUnit u;
            u.device_path = dev;
            gather_device_data(u);
            if (u.total_size > 0) uniq[dev] = u;
        }
    closedir(d);
}

// Deduplica con un map por device_path y ordena: primero discos
// de sistema, luego por tamano descendente.
std::vector<StorUnit> UnitEncryptor::detectUnits() {
    std::vector<StorUnit> units;
    std::map<std::string, StorUnit> uniq;
    std::set<std::string> seen;

    addMountedFilesystems(uniq, seen);
    scanUnmountedBlockDevices(uniq, seen);

    units.reserve(uniq.size());
    for (auto& p : uniq) units.push_back(p.second);

    std::sort(units.begin(), units.end(), [](const StorUnit& a, const StorUnit& b) {
        if (a.is_system_disk != b.is_system_disk)
            return a.is_system_disk > b.is_system_disk;
            return a.total_size > b.total_size;
    });
    return units;
}

std::vector<StorUnit> UnitEncryptor::getUnits() {
    refreshUnits();
    return cached_units;
}

void UnitEncryptor::refresh() {
    cached_units = detectUnits();
    last_refresh = time(nullptr);
}
