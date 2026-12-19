// cipher/unit/unit_header.cpp 
// header y KMAC para la seguridad 

/* nota : a futuro puede cambiar el formato header guardando la cantidad
bloques cifrados en caso que fallo  para continuar o con el cifrado o de cifrado */

#include "../unit_encryptor.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <pwd.h>
#include <filesystem>
#include <fstream>
#include <span>
#include <algorithm>
#include <stdexcept>

// Incluidos SOLO aqui (despues de Botan/unit_encryptor.h) para evitar
// que <linux/fs.h> defina BLOCK_SIZE antes de Botan y rompa block_cipher.h
#include <sys/ioctl.h>
#include <linux/fs.h>

// HELPERS (I/O y Entorno aislados)
namespace {
    bool read_file_bytes(
        const std::string& path,
        Botan::secure_vector<uint8_t>& out) {
        std::ifstream file(path,
        std::ios::binary | std::ios::ate);

    if (!file.is_open()) 
        return false;
        std::streamsize size = file.tellg();
    if (size <= 0) 
        return false;
        out.resize(
            static_cast<size_t>(size));
            file.seekg(0, std::ios::beg);

            return file.read(
            reinterpret_cast<char*>(
            out.data()), size).good();
    }

    bool write_file_bytes(
        const std::string& path,
        const Botan::secure_vector<uint8_t>& data) {
        std::ofstream file(path, std::ios::binary);
        
        if (!file.is_open()) 
        return false;

        file.write(reinterpret_cast<const char*>(
        data.data()),
        data.size());
        file.close();

        // Aplicamos los permisos (owner_read | owner_write) de forma portable
        std::filesystem::permissions(path, 
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);

        return true;
    }

    // Si corremos bajo sudo, usar el home del usuario real (SUDO_UID)
    std::string get_backup_dir() {
        const char* sudo_uid_env = getenv("SUDO_UID");
        if (sudo_uid_env && sudo_uid_env[0]) {
            try {
                uid_t uid = static_cast<uid_t>(std::stoul(sudo_uid_env));
                struct passwd pw_buf;
                struct passwd* pw = nullptr;
                char buf[4096];
                if (getpwuid_r(uid, &pw_buf, buf, sizeof(buf), &pw) == 0 && pw && pw->pw_dir) {
                    return std::string(pw->pw_dir) + "/.local/share/RUBIC-A/backups";
                }
            } catch (...) {
            }
        }

        const char* xdg = getenv("XDG_DATA_HOME");
        if (xdg && xdg[0]) 
            return std::string(xdg) + "/RUBIC-A/backups";

        const char* home = getenv("HOME");
        if (home && home[0])
            return std::string(home) + "/.local/share/RUBIC-A/backups";
            
        throw std::runtime_error("err_no_safe_backup_dir");
    }
} // Cierre del namespace

// Helpers de tamaño/header al final (declarados en unit_encryptor.h)
bool get_device_size_bytes(int fd, uint64_t& size_out) {
    uint64_t sz = 0;
    if (ioctl(fd, BLKGETSIZE64, &sz) == 0) {
        size_out = sz;
        return true;
    }
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0) return false;
    size_out = static_cast<uint64_t>(end);
    return true;
}

bool get_header_sector(int fd, uint64_t& sector_out) {
    uint64_t size = 0;
    if (!get_device_size_bytes(fd, size)) return false;
    uint64_t total_sectors = size / SECTOR_SIZE;
    if (total_sectors <= HEADER_SECTORS) return false;
    sector_out = total_sectors - HEADER_SECTORS;
    return true;
}

bool read_enc_header(int fd, EncUnitHdr& out) {
    uint64_t sector = 0;
    if (!get_header_sector(fd, sector)) return false;
    if (!safe_pread(fd, &out, sizeof(out), sector * SECTOR_SIZE)) return false;
    return out.isValid();
}
       
//  derivamo la clave de key
 Botan::secure_vector<uint8_t> KeyDeriv::deriveSubKey(
    const Botan::secure_vector<uint8_t>& master_key,
    const Botan::secure_vector<uint8_t>& salt,
    size_t key_length) {
    try {
        auto kdf = Botan::KDF::create_or_throw("HKDF(SHA-512)");
        Botan::secure_vector<uint8_t> derived_key(key_length);
        std::string info_str = KEY_DERIVATION_INFO;
        kdf->derive_key(

        std::span<uint8_t>(
            derived_key.data(),
            derived_key.size()),

        std::span<const uint8_t>(
            master_key.data(),
            master_key.size()),

        std::span<const uint8_t>(
            salt.data(),
            salt.size()),

        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(
            info_str.data()),
            info_str.size()));

        return derived_key;
    } catch (const std::exception&) { 
        return {}; }
}

 Botan::secure_vector<uint8_t> KeyDeriv::generateSalt(size_t size) {
    try {
        Botan::AutoSeeded_RNG rng;
        Botan::secure_vector<uint8_t> salt(size);
            rng.randomize(
            salt.data(),
            salt.size());
        return salt;
    } catch (const std::exception&) { 
        return {}; }
}

/*flojo de kmac dudo de esta desicion tecnica ya que es muy dificl que falle 
un solo tipo de kmac pero aun se mantiene importante crear una version kmac */

/*considera usar un solo kmac sin HMAC */

 KMACProc::KMACProc(
    const Botan::secure_vector<uint8_t>& key_data) {
    key = key_data;
    try {  
            Kmac = Botan::MessageAuthenticationCode::create("KMAC-256(512)"); } 
    catch (const std::exception&) {
            Kmac = Botan::MessageAuthenticationCode::create("HMAC(SHA-3(512))");
    if (!Kmac) 
            Kmac = Botan::MessageAuthenticationCode::create("HMAC(SHA-512)");
    }
    
    if (!Kmac) {
        throw std::runtime_error("FAIL-KMAC");  /*falta traducion*/
    }
    Kmac->set_key(key);
}

Botan::secure_vector<uint8_t> KMACProc::calculate(
    const uint8_t* data, size_t size) { Kmac->update(data, size);
    return Kmac->final();
}

bool KMACProc::verify(
    const uint8_t* data,size_t size,
    const uint8_t* expected_Kmac, size_t Kmac_size) {
    auto calc = calculate(data, size);
    if (calc.size() != Kmac_size)
    return false; 
    
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < Kmac_size; i++) diff |= (calc[i] ^ expected_Kmac[i]);
    return diff == 0;
}

/*respaldo de clave*/
std::string HdrBackup::getBackupPath(
    const std::string& device_path) {
    std::string devname = device_path;
    
    if (devname.find("/dev/") == 0) devname = devname.substr(5);
    std::replace(
        devname.begin(),
        devname.end(), '/', '_');

    auto hash = Botan::HashFunction::create("SHA-256");
    hash->update(devname);

    std::string hashed = Botan::hex_encode(hash->final()).substr(0, 16);
    std::string base = get_backup_dir(); 

        std::filesystem::create_directories(base);
        std::filesystem::permissions(base,
        std::filesystem::perms::owner_all,
        std::filesystem::perm_options::replace);
    return base + "/.rubic_" + hashed + ".dat";
}

Botan::secure_vector<uint8_t> HdrBackup::deriveBackupKey(
    const std::string& device_path,
    const Botan::secure_vector<uint8_t>& master_key) {
    if (master_key.size() != 32) return {};
    try {
        auto kdf = Botan::KDF::create("HKDF(SHA-512)");
    if (!kdf) 
        return {};
        Botan::secure_vector<uint8_t> out(32);

           std::string info = "RUBIC_HEADER_BACKUP_V1";
                kdf->derive_key(
                    
           std::span<uint8_t>(out.data(),
                out.size()),

           std::span<const uint8_t>(
                master_key.data(),
                master_key.size()),

           std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(
                device_path.data()),
                device_path.size()),

           std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(
                info.data()),
                info.size()));

        return out;
    } catch (const std::exception&) { 
        return {}; }
}

Botan::secure_vector<uint8_t> HdrBackup::encryptBackup(
    const EncUnitHdr& header,
    const Botan::secure_vector<uint8_t>& key) {
    try {
        auto cipher = Botan::Cipher_Mode::create("AES-256/GCM",
        Botan::Cipher_Dir::Encryption);
        if (!cipher) 
        return {};

        Botan::secure_vector<uint8_t> data(sizeof(header));
        std::memcpy(data.data(), &header, sizeof(header));
            cipher->set_key(key);

        Botan::secure_vector<uint8_t> nonce(12);
        Botan::AutoSeeded_RNG rng;
            rng.randomize(
            nonce.data(),
            nonce.size());

            cipher->start(nonce);
            cipher->finish(data);

        Botan::secure_vector<uint8_t> result;
        result.insert(
            result.end(),
            nonce.begin(),
            nonce.end());

        result.insert(
            result.end(),
            data.begin(),
            data.end());
        return result;
    } catch (const std::exception&) { 
        return {}; }
}

bool HdrBackup::decryptBackup(
    const std::string& backup_path,EncUnitHdr& header,
    const Botan::secure_vector<uint8_t>& key) {
    Botan::secure_vector<uint8_t> enc;
    if (!read_file_bytes(backup_path, enc)) 
        return false; 
    if (enc.size() < 12 + 16) 
        return false;
    try {
        Botan::secure_vector<uint8_t> nonce(
            enc.begin(),
            enc.begin() + 12);
        Botan::secure_vector<uint8_t> ct(
            enc.begin() + 12,
            enc.end());

        auto cipher = 
        Botan::Cipher_Mode::create("AES-256/GCM",
        Botan::Cipher_Dir::Decryption);
        
        if (!cipher) 
        return false;

            cipher->set_key(key);
            cipher->start(nonce);
            cipher->finish(ct);

        if (ct.size() != sizeof(header))
        return false;
        
        std::memcpy(&header, ct.data(), sizeof(header));
        return true;
    } catch (const std::exception&) { 
        return false; }
}

bool HdrBackup::saveHeader(
    const std::string& device_path,
    const EncUnitHdr& header,
    const Botan::secure_vector<uint8_t>& master_key) {
    auto bk = deriveBackupKey(device_path, master_key);
    if (bk.empty()) 
        return false;

    auto enc = encryptBackup(header, bk);
    if (enc.empty())
        return false;

    return write_file_bytes(
    getBackupPath(device_path), enc);
}

bool HdrBackup::loadHeader(
    const std::string& device_path,EncUnitHdr& header,
    const Botan::secure_vector<uint8_t>& master_key) {
    auto bk = deriveBackupKey(device_path, master_key);
    if (bk.empty()) 
        return false;

    return decryptBackup(
    getBackupPath(device_path),header, bk);
}

bool HdrBackup::backupExists(
    const std::string& device_path) {
    struct stat st;

    return stat(
    getBackupPath(device_path).c_str(),&st) == 0;
}

bool HdrBackup::removeBackup(
    const std::string& device_path) {

    return unlink(
    getBackupPath(device_path).c_str()) == 0;
}

// CONTROL FISICO DE LA CABECERA (v2: al final del dispositivo)

bool UnitEncryptor::isUnitEncrypt(
    const std::string& device_path) {
    int fd = open(device_path.c_str(), O_RDONLY);
    if (fd < 0) 
        return false;
        
    EncUnitHdr hdr;
    bool ok = read_enc_header(fd, hdr);
    close(fd);
        return ok;
}

bool UnitEncryptor::readHdr(
int fd, EncUnitHdr& hdr) {
        return read_enc_header(fd, hdr);
}

bool UnitEncryptor::writeHdr(
int fd,
    const EncUnitHdr& hdr) {
    uint64_t header_sector = 0;
    if (!get_header_sector(fd, header_sector))
        return false;

    std::vector<uint8_t> area(HEADER_SECTORS * SECTOR_SIZE, 0);
    if (sizeof(hdr) > area.size())
        return false;
    memcpy(area.data(), &hdr, sizeof(hdr));

    {
        DirectIOGuard guard(fd);
    if (!guard.valid()) 
        return false;
        if (!safe_pwrite(fd, area.data(), area.size(),
                         header_sector * SECTOR_SIZE))
            return false;
    }
    if (fsync(fd) != 0) 
        return false;
        return true;
}

bool UnitEncryptor::cleanHeader(
    const StorUnit& unit) {
        log(LogLevel::Info,
            LogEvent::CleanupHeader,unit.device_path);

    int fd = open(unit.device_path.c_str(), O_RDWR | O_SYNC);

    if (fd < 0) { 
        log(LogLevel::Error,
            LogEvent::DeviceOpenFailed,strerror(errno));
        return false; }

    uint64_t header_sector = 0;
    if (!get_header_sector(fd, header_sector)) {
        close(fd);
        log(LogLevel::Error,
            LogEvent::HeaderCleanFailed, "");
        return false;
    }

    size_t hsz = HEADER_SECTORS * SECTOR_SIZE;
        std::vector<uint8_t> zeros(hsz, 0);
        bool ok = safe_pwrite(fd, zeros.data(), hsz,
                              header_sector * SECTOR_SIZE);

    if (ok) 
        {if (fsync(fd) != 0) ok = false;}
        close(fd);

    if (!ok) { 
        log(LogLevel::Error,
            LogEvent::HeaderCleanFailed, "");
        return false; }
        log(LogLevel::Success,
            LogEvent::HeaderRemoved, "");

    if (backup_mgr.backupExists(unit.device_path)
    && backup_mgr.removeBackup(unit.device_path))
        log(LogLevel::Success,
            LogEvent::BackupRemoved, "");
        return true;
}

bool UnitEncryptor::restoreHeader(
    const StorUnit& unit,
    const Botan::secure_vector<uint8_t>& master_key) {
        log(LogLevel::Info,
            LogEvent::HeaderRestoring, ""); EncUnitHdr hdr;

    if (!backup_mgr.loadHeader(
        unit.device_path, hdr, master_key)) {
        log(LogLevel::Error,
            LogEvent::BackupLoadFailed, "");
        return false;
    }
    int fd = open(
        unit.device_path.c_str(), O_RDWR | O_SYNC);

    if (fd < 0) {
        log(LogLevel::Error,
             LogEvent::DeviceOpenFailed, strerror(errno)); 
        return false;
    }
    
    if (!writeHdr(fd, hdr)) {
        log(LogLevel::Error,
             LogEvent::HeaderRestoreFailed, "");
    close(fd);
        return false;
    }

    close(fd);
        log(LogLevel::Success,
             LogEvent::HeaderRestored, "");
        return true;
}