// cipher/unit_encryptor.h - 0.1 alpha
#ifndef CIPHER_UNIT_ENCRYPTOR_H
#define CIPHER_UNIT_ENCRYPTOR_H

#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <thread>
#include <atomic>
#include <memory>
#include <functional>
#include <cstring>
#include <random>
#include <algorithm>
#include <map>
#include <set>
#include <mutex>
#include <queue>
#include <condition_variable>
#include <filesystem>
#include <cstdint>

#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>

#include <botan/auto_rng.h>
#include <botan/cipher_mode.h>
#include <botan/block_cipher.h>
#include <botan/mac.h>
#include <botan/hex.h>
#include <botan/secmem.h>
#include <botan/kdf.h>
#include <botan/hash.h>

#include "../hardware_detect.h"
#include "unit/config/unit_settings.h"

class KeyManager;

// ============================================
// Wipe Seguro
// ============================================
#ifndef RUBIC_SEC_WIPE_DEFINED
#define RUBIC_SEC_WIPE_DEFINED
namespace rubic_sec {
    inline void secure_wipe(void* ptr, size_t len) {
        if (!ptr || !len) return;
        volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
        while (len--) *p++ = 0;
    }
}
#endif

// ============================================
// Constantes del Módulo (Unit)
// ============================================
namespace rubic_unit {

    inline constexpr uint64_t SECTOR_SIZE           = 512ULL;
    inline constexpr uint64_t HEADER_OFFSET_SECTORS = 2048ULL;
    inline constexpr uint64_t HEADER_SECTORS        = 8ULL;
    inline constexpr uint64_t DATA_OFFSET_SECTORS   = HEADER_OFFSET_SECTORS + HEADER_SECTORS;

    inline constexpr int MIN_THREADS                = 1;
    inline constexpr int MAX_THREADS                = 128;
    inline constexpr int PROGRESS_UPDATE_MS         = 200;

    inline constexpr uint64_t GB = 1024ULL * 1024ULL * 1024ULL;
    inline constexpr uint64_t MB = 1024ULL * 1024ULL;
    inline constexpr uint64_t ALIGNMENT             = 4096ULL;

    inline constexpr size_t   KMAC_SIZE             = 64;
    inline constexpr size_t   KDF_SALT_SIZE         = 64;
    inline constexpr const char* KEY_DERIVATION_INFO = "RUBI-C-AES-XTS-KEY-V1-OFFSET-1MB";
    inline constexpr size_t   MAX_QUEUE_SIZE        = 8;

    // Solo existe la version 1. Sin compatibilidad hacia atras.
    inline constexpr uint32_t HEADER_VERSION_CURRENT = 1;

} // namespace rubic_unit

using rubic_unit::SECTOR_SIZE;
using rubic_unit::HEADER_OFFSET_SECTORS;
using rubic_unit::HEADER_SECTORS;
using rubic_unit::DATA_OFFSET_SECTORS;
using rubic_unit::MIN_THREADS;
using rubic_unit::MAX_THREADS;
using rubic_unit::PROGRESS_UPDATE_MS;
using rubic_unit::GB;
using rubic_unit::MB;
using rubic_unit::ALIGNMENT;
using rubic_unit::KMAC_SIZE;
using rubic_unit::KDF_SALT_SIZE;
using rubic_unit::KEY_DERIVATION_INFO;
using rubic_unit::MAX_QUEUE_SIZE;
using rubic_unit::HEADER_VERSION_CURRENT;

// ============================================
// Helpers de I/O Segura + RAII para O_DIRECT
// ============================================

class DirectIOGuard {
private:
    int  fd_;
    int  saved_;
    bool active_ = false;
    bool valid_  = false;

public:
    explicit DirectIOGuard(int fd) : fd_(fd), saved_(fcntl(fd, F_GETFL)) {
        if (saved_ == -1) return;
        valid_ = true;
        if (saved_ & O_DIRECT) {
            fcntl(fd_, F_SETFL, saved_ & ~O_DIRECT);
            active_ = true;
        }
    }
    ~DirectIOGuard() {
        if (active_) fcntl(fd_, F_SETFL, saved_);
    }
    
    bool valid() const { return valid_; }
    
    DirectIOGuard(const DirectIOGuard&)            = delete;
    DirectIOGuard& operator=(const DirectIOGuard&) = delete;
};

inline bool safe_pread(int fd, void* buf, size_t count, off_t offset) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t total = 0;
    while (total < count) {
        ssize_t r = pread(fd, p + total, count - total, offset + total);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        total += r;
    }
    return true;
}

inline bool safe_pwrite(int fd, const void* buf, size_t count, off_t offset) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t total = 0;
    while (total < count) {
        ssize_t r = pwrite(fd, p + total, count - total, offset + total);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        total += r;
    }
    return true;
}

// ============================================
// Logging y Eventos
// ============================================

enum class LogLevel { Info, Warning, Error, Success, Progress };

enum class LogEvent {
    HeaderWriting, HeaderWritten, HeaderReadFailed, HeaderVerified,
    HeaderRemoved, HeaderRestoring, HeaderRestored, HeaderRestoreFailed,
    HeaderCleanFailed,
    BackupSaved, BackupSaveFailed, BackupLoaded, BackupLoadFailed, BackupRemoved,
    SaltGenerating, SaltGenerated, SaltError,
    KeyDeriving, KeyDerived, KeyDeriveError,
    KmacCalculating, KmacError, KmacVerified, KmacFailed,
    SystemDiskBlocked, UnitAlreadyEncrypted, UnitNotEncrypted, UnitMounted,
    UnitMountedUnmounting, UnitUnmountFailed,
    MasterKeyInvalid, DeviceOpenFailed, DeviceOpenRetry, DeviceSizeFailed,
    DeviceTypeDetected, ConfigAuto, ConfigCustom, ChunkSizeInfo, IoModeInfo,
    DataSizeInfo, ChunkCountInfo,
    Processing, ProcessingComplete, ProcessingFailed, ProcessingStopped,
    ChunkReadError, ChunkProcessError, ChunkWriteError,
    Mounting, Mounted, MountFailed, Unmounting, Unmounted,
    CleanupHeader, CleanupBackup,
    FormatStart, FormatOk, FormatFailed,
    XtsFallback,
    Sector0BackedUp, Sector0Wiped, Sector0Restored,
    RequiresRoot, InvalidHeaderRegion, Sector0WipeFailed,
    Sector0RestoreFailed, HeaderCleanFsyncFailed, HeaderCleanWriteFailed,
    FinalFsyncFailed, ProcessingFsyncFailed, ReorderOverflow, Sector0ReadFailed,
    KmacSizeError, HeaderBackupAttempting,
};

inline bool isRoot() { return geteuid() == 0; }

// ============================================
// Utilidades Criptográficas y de Hardware
// ============================================

class KeyDeriv {
public:
    static Botan::secure_vector<uint8_t> deriveSubKey(
        const Botan::secure_vector<uint8_t>& master_key,
        const Botan::secure_vector<uint8_t>& salt,
        size_t key_length = 64);
    static Botan::secure_vector<uint8_t> generateSalt(size_t size = KDF_SALT_SIZE);
};

class DevDetect {
private:
    static std::string getSysPath(const std::string& device);
    static std::string readSpeed(const std::string& syspath);
    static bool checkUSB(const std::string& syspath);
    static bool checkNVMe(const std::string& device);
    static bool checkSD(const std::string& device);
    static bool isRemovable(const std::string& syspath);

public:
    static DevType detect(const std::string& device);
    static std::string devTypeToStr(DevType type) {
        switch (type) {
            case DevType::USB2:     return "USB 2.0";
            case DevType::USB3:     return "USB 3.0";
            case DevType::NVME:     return "NVMe SSD";
            case DevType::SSD_SATA: return "SSD SATA";
            case DevType::HDD:      return "HDD";
            case DevType::SD_CARD:  return "Tarjeta SD";
            default:                return "Desconocido";
        }
    }
};

// ============================================
// Memoria alineada y métricas
// ============================================

class AlignBuf {
private:
    void* data_ptr;
    size_t size_bytes;

public:
    AlignBuf(size_t size);
    ~AlignBuf();
    
    AlignBuf(AlignBuf&& other) noexcept;
    AlignBuf& operator=(AlignBuf&& other) noexcept;
    
    AlignBuf(const AlignBuf&) = delete;
    AlignBuf& operator=(const AlignBuf&) = delete;
    
    uint8_t* data();
    const uint8_t* data() const;
    size_t size() const;
};

class SpeedMtr {
private:
    std::chrono::steady_clock::time_point start_time;
    std::chrono::steady_clock::time_point last_time;
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> last_bytes{0};
    std::atomic<double> current_speed{0};
    std::atomic<double> peak_speed{0};

public:
    SpeedMtr();
    void addBytes(uint64_t bytes);
    double getCurrentSpeed();
    double getAvgSpeed();
    double getPeakSpeed();
    uint64_t getTotalBytes();
    void reset();
};

// ============================================
// Estructuras de Cabecera y Dispositivo
// ============================================

struct FSInfo {
    char fstype[32];
    char uuid[64];
    char label[256];
    
    FSInfo() {
        memset(fstype, 0, sizeof(fstype));
        memset(uuid, 0, sizeof(uuid));
        memset(label, 0, sizeof(label));
    }
};

#pragma pack(push, 1)
struct EncUnitHdr {
    uint8_t  kdf_salt[KDF_SALT_SIZE];
    uint32_t version;
    uint64_t data_start_sector;
    uint64_t total_sectors;
    FSInfo   fs_info;
    uint8_t  orig_sector0[512];   // Autenticado por KMAC
    uint8_t  Kmac[KMAC_SIZE];     // Ultimo campo

    bool isValid() const {
        if (version != HEADER_VERSION_CURRENT) return false;
        if (data_start_sector < HEADER_OFFSET_SECTORS + HEADER_SECTORS) return false;
        if (data_start_sector > total_sectors) return false;
        
        bool all_zero = true;
        for (size_t i = 0; i < KDF_SALT_SIZE; i++)
            if (kdf_salt[i] != 0) { all_zero = false; break; }
        if (all_zero) return false;
        
        if (strnlen(fs_info.fstype, sizeof(fs_info.fstype)) >= sizeof(fs_info.fstype)) return false;
        if (strnlen(fs_info.label,  sizeof(fs_info.label))  >= sizeof(fs_info.label))  return false;
        
        return true;
    }
};
#pragma pack(pop)

inline bool read_enc_header(int fd, EncUnitHdr& out) {
    if (!safe_pread(fd, &out, sizeof(out), HEADER_OFFSET_SECTORS * SECTOR_SIZE))
        return false;
    return out.isValid();
}

class HdrBackup {
private:
    std::string getBackupPath(const std::string& device_path);
    Botan::secure_vector<uint8_t> encryptBackup(
        const EncUnitHdr& header,
        const Botan::secure_vector<uint8_t>& key);
    bool decryptBackup(
        const std::string& backup_path, EncUnitHdr& header,
        const Botan::secure_vector<uint8_t>& key);
    Botan::secure_vector<uint8_t> deriveBackupKey(
        const std::string& device_path, const Botan::secure_vector<uint8_t>& master_key);

public:
    bool saveHeader(
        const std::string& device_path,
        const EncUnitHdr& header,
        const Botan::secure_vector<uint8_t>& master_key);
    bool loadHeader(
        const std::string& device_path, EncUnitHdr& header,
        const Botan::secure_vector<uint8_t>& master_key);
    bool backupExists(const std::string& device_path);
    bool removeBackup(const std::string& device_path);
};

struct StorUnit {
    std::string device_path;
    std::string mount_point;
    std::string label;
    std::string uuid;
    uint64_t total_size;
    std::string filesystem;
    bool is_mounted;
    bool is_encrypted;
    bool is_partition;
    bool is_system_disk;
    std::string parent_device;
    FSInfo fs_info;
    DevType device_type;
    bool has_header_backup;
    bool requires_elevation;

    StorUnit()
        : total_size(0), is_mounted(false), is_encrypted(false),
          is_partition(false), is_system_disk(false),
          device_type(DevType::UNKNOWN), has_header_backup(false),
          requires_elevation(false) {}

    std::string getSizeStr() const { return formatBytes(total_size); }
    std::string getDevTypeStr() const { return DevDetect::devTypeToStr(device_type); }
    
    static std::string formatBytes(uint64_t bytes);
    std::string getSafeFSType() const;
};

// ============================================
// Buffers Seguros y Criptografía (XTS)
// ============================================

class SecBuf {
private:
    Botan::secure_vector<uint8_t> buffer_data;
    std::unique_ptr<AlignBuf> aligned_cache;
    bool use_aligned;

public:
    SecBuf(size_t size, bool aligned_mode = false) : use_aligned(aligned_mode) {
        if (use_aligned)
            aligned_cache = std::make_unique<AlignBuf>(size);
        else
            buffer_data.resize(size);
    }
    
    uint8_t* data() { return use_aligned ? aligned_cache->data() : buffer_data.data(); }
    const uint8_t* data() const { return use_aligned ? aligned_cache->data() : buffer_data.data(); }
    size_t size() const { return use_aligned ? aligned_cache->size() : buffer_data.size(); }
};

class KMACProc {
private:
    std::unique_ptr<Botan::MessageAuthenticationCode> Kmac;
    Botan::secure_vector<uint8_t> key;

public:
    KMACProc(const Botan::secure_vector<uint8_t>& key_data);
    Botan::secure_vector<uint8_t> calculate(const uint8_t* data, size_t size);
    bool verify(const uint8_t* data, size_t size, const uint8_t* expected_Kmac, size_t Kmac_size);
};

class AESXTSProc {
private:
    static constexpr size_t kBlocksPerSector = static_cast<size_t>(SECTOR_SIZE) / 16;
    static constexpr size_t kBatchSectors    = 8;
    static constexpr size_t kTweakBytes      = kBatchSectors * kBlocksPerSector * 16;

    Botan::secure_vector<uint8_t> k1_;
    Botan::secure_vector<uint8_t> k2_;
    std::unique_ptr<Botan::BlockCipher> aes_k1_;
    std::unique_ptr<Botan::BlockCipher> aes_k2_;
    std::unique_ptr<Botan::Cipher_Mode> botan_xts_;
    bool encrypt_mode_;

public:
    AESXTSProc(const Botan::secure_vector<uint8_t>& key_data, bool encrypt);
    bool processBuffer(uint8_t* data, size_t size, uint64_t start_sector);
    bool processSecBuf(SecBuf& buffer, uint64_t start_sector);
};

// ============================================
// Pipeline y Concurrencia
// ============================================

struct PipeChunk {
    uint64_t index;
    uint64_t offset;
    uint64_t size;
    uint64_t start_sector;
    std::unique_ptr<SecBuf> data;

    PipeChunk(size_t chunk_size, bool use_direct_io)
        : index(0), offset(0), size(0), start_sector(0) {
        data = std::make_unique<SecBuf>(chunk_size, use_direct_io);
    }
    
    PipeChunk(PipeChunk&& other) noexcept
        : index(other.index), offset(other.offset), size(other.size),
          start_sector(other.start_sector), data(std::move(other.data)) {}
          
    PipeChunk& operator=(PipeChunk&& other) noexcept {
        if (this != &other) {
            index = other.index; offset = other.offset; size = other.size;
            start_sector = other.start_sector; data = std::move(other.data);
        }
        return *this;
    }
    
    PipeChunk(const PipeChunk&) = delete;
    PipeChunk& operator=(const PipeChunk&) = delete;
};

template<typename T>
class LimQueue {
private:
    std::queue<T> queue;
    std::mutex mutex;
    std::condition_variable not_full;
    std::condition_variable not_empty;
    size_t max_size;
    bool closed = false;

public:
    LimQueue(size_t max) : max_size(max) {}
    
    void push(T&& item) {
        std::unique_lock<std::mutex> lock(mutex);
        not_full.wait(lock, [this] { return queue.size() < max_size || closed; });
        if (closed) return;
        queue.push(std::move(item));
        not_empty.notify_one();
    }
    
    bool pop(T& item) {
        std::unique_lock<std::mutex> lock(mutex);
        not_empty.wait(lock, [this] { return !queue.empty() || closed; });
        if (queue.empty()) return false;
        item = std::move(queue.front());
        queue.pop();
        not_full.notify_one();
        return true;
    }
    
    void close() {
        std::lock_guard<std::mutex> lock(mutex);
        closed = true;
        not_full.notify_all();
        not_empty.notify_all();
    }
};

// ============================================================
// Declaraciones del Pipeline
// ============================================================
namespace unit_pipeline {

struct ProcessContext {
    int fd;
    uint64_t total_size;
    uint64_t data_start_sector;
    const ThCfg& cfg;
    DevType device_type;
    const Botan::secure_vector<uint8_t>& xts_key;
    bool encrypt;
    SpeedMtr& speed_meter;
    std::atomic<bool>& stop_requested;
    std::function<void(LogLevel, LogEvent, const std::string&)> log;
    std::function<void(uint64_t, uint64_t, double)> progress;
};

bool runDataPipeline(const ProcessContext& ctx);

bool HeaderProcessEncrypt(
    int fd,
    const StorUnit& unit,
    const Botan::secure_vector<uint8_t>& master_key,
    uint64_t data_start_sector, uint64_t total_sectors, HdrBackup& backup_mgr,
    Botan::secure_vector<uint8_t>& xts_key, FSInfo& fs_info,
    std::function<void(LogLevel, LogEvent, const std::string&)> log);

bool HeaderProcessDecrypt(
    int fd,
    const StorUnit& unit,
    const Botan::secure_vector<uint8_t>& master_key, HdrBackup& backup_mgr,
    Botan::secure_vector<uint8_t>& xts_key,
    uint64_t& data_start_sector, FSInfo& fs_info,
    std::function<void(LogLevel, LogEvent, const std::string&)> log);

} // namespace unit_pipeline

// ============================================
// Clase Principal: UnitEncryptor
// ============================================

class UnitEncryptor {
public:
    using LogCallback = std::function<void(LogLevel, LogEvent, const std::string&)>;
    using ProgressCallback = std::function<void(uint64_t, uint64_t, double)>;

    struct Stats {
        uint64_t total_bytes     = 0;
        uint64_t total_time_ms   = 0;
        uint64_t errors          = 0;
        double avg_speed_mbps    = 0.0;
        double peak_speed_mbps   = 0.0;
    };

private:
    KeyManager* keyManager = nullptr;
    std::string currentKeyName;
    Botan::secure_vector<uint8_t> directKey;
    bool useDirectKey = false;
    
    UnitSettings settings_;
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> processing_active{false};
    SpeedMtr speed_meter;
    HdrBackup backup_mgr;
    std::vector<StorUnit> cached_units;
    time_t last_refresh;
    
    LogCallback log_cb_;
    ProgressCallback progress_cb_;
    Stats stats;

    void log(LogLevel level, LogEvent event, const std::string& data = "") {
        if (log_cb_) log_cb_(level, event, data);
    }
    void progress(uint64_t cur, uint64_t total, double speed) {
        if (progress_cb_) progress_cb_(cur, total, speed);
    }

    // Funciones de Gestión de Lectura (read/read-unit.cpp)
    void refreshUnits();
    bool isPhysicalDevice(const std::string& path);
    std::string getParentDevice(const std::string& path);
    bool isSystemDisk(const std::string& path);
    bool isPartition(const std::string& dev);
    void gather_device_data(StorUnit& u);
    FSInfo getFSInfo(const std::string& path);
    std::vector<StorUnit> detectUnits();

    // Funciones de Cabecera (unit_header.cpp)
    bool isUnitEncrypt(const std::string& device_path);
    bool readHdr(int fd, EncUnitHdr& hdr);
    bool writeHdr(int fd, const EncUnitHdr& hdr);

    // Helpers del Orquestador (unit_encryptor.cpp)
    int open_device_with_retry(const std::string& path, ThCfg& cfg, uint64_t& total_size);
    void cleanup_device_after_process(int fd, bool encrypt, bool pipeline_ok, const StorUnit& unit);
    bool validateUnitProcess(const StorUnit& unit, bool encrypt, const Botan::secure_vector<uint8_t>& master_key);

public:
    UnitEncryptor();
    ~UnitEncryptor();

    const Stats& getLastStats() const { return stats; }

    void setLogCallback(LogCallback cb) { log_cb_ = std::move(cb); }
    void setProgressCallback(ProgressCallback cb) { progress_cb_ = std::move(cb); }
    void setKeyManager(KeyManager* km) { keyManager = km; useDirectKey = false; }
    
    void setDirectKey(const Botan::secure_vector<uint8_t>& key) {
        directKey = key; useDirectKey = true; keyManager = nullptr;
    }
    
    bool setDirectKeyHex(const std::string& hexKey, std::string& error_out);
    bool hasKey() const;
    std::vector<StorUnit> getUnits();
    void refresh();
    
    UnitSettings& getSettings() { return settings_; }
    const UnitSettings& getSettings() const { return settings_; }
    void reloadCustomConfig();

    bool processUnit(StorUnit& unit, bool encrypt, const Botan::secure_vector<uint8_t>& master_key);
    bool doProcess(const StorUnit& unit, const Botan::secure_vector<uint8_t>& master_key, bool encrypt);
    void stop() { if (processing_active) stop_requested = true; }

    bool cleanHeader(const StorUnit& unit);
    bool restoreHeader(const StorUnit& unit, const Botan::secure_vector<uint8_t>& master_key);
    bool hasHeaderBackup(const std::string& device_path) { return backup_mgr.backupExists(device_path); }
    bool removeHeaderBackup(const std::string& device_path) { return backup_mgr.removeBackup(device_path); }

    static int safeExec(const std::vector<std::string>& args, bool need_sudo = false);
    bool mountDevice(const StorUnit& unit, const std::string& point);
    bool unmountDevice(StorUnit& unit);
    bool formatDevice(const StorUnit& unit, const std::string& fstype);
    bool executeElevatedOp(const StorUnit& unit, bool encrypt, const Botan::secure_vector<uint8_t>& master_key);
    static int tryRunAsWorker(int argc, char* argv[]);

    std::string CPUInfo() const { return HardwareDetect::getCPUInfo(true); }
    int getCoreCount() const { return HardwareDetect::getCoreCount(); }
};

#endif // CIPHER_UNIT_ENCRYPTOR_H
