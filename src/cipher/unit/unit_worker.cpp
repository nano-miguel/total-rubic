// cipher/unit/worker/unit_worker.cpp
#include "../../unit_encryptor.h"
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <limits.h>
#include <errno.h>

/* Declaración para el worker */
namespace UnitEvents {
    void print_cli(
        LogLevel level, 
        LogEvent event, 
    const std::string& data);

    void print_cli_progress(uint64_t cur, uint64_t total, double speed);
    void print_worker_result(bool ok);
}

bool UnitEncryptor::executeElevatedOp(
    const StorUnit& unit,
    bool encrypt,
    const Botan::secure_vector<uint8_t>& master_key) {
    
    if (master_key.empty() || master_key.size() != 32) return false;

    // Validación estricta del path (CWE-78)
    if (unit.device_path.find("/dev/") != 0) return false;
    if (unit.device_path.find(';') != std::string::npos) return false;
    if (unit.device_path.find('&') != std::string::npos) return false;
    if (unit.device_path.find('|') != std::string::npos) return false;

    // Resolver ruta real del binario ANTES de sudo
    char exe_buf[PATH_MAX];
    ssize_t exe_len = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (exe_len <= 0) return false;
    exe_buf[exe_len] = '\0';
    std::string self_exe(exe_buf);

    // Pasar la clave por stdin mediante tubería (sudo cierra fds > 2)
    int pfd[2];
    if (pipe(pfd) != 0) return false;

    const char* env_lang = getenv("LANG");
    std::string cur_lang = env_lang ? env_lang : "en";

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }

    if (pid == 0) {
        close(pfd[1]);
        dup2(pfd[0], STDIN_FILENO);
        if (pfd[0] != STDIN_FILENO) close(pfd[0]);

        setenv("LANG", cur_lang.c_str(), 1);
        const char* sudo_path = "/usr/bin/sudo";
        if (access(sudo_path, X_OK) != 0) sudo_path = "/bin/sudo";

        execl(sudo_path, "sudo", self_exe.c_str(), "--unit-op",
              unit.device_path.c_str(),
              encrypt ? "encrypt" : "decrypt",
              nullptr);
        _exit(127);
    }

    close(pfd[0]);

    // Escribir los 32 bytes de la master_key por stdin
    const uint8_t* ptr = master_key.data();
    size_t remaining = master_key.size();
    while (remaining > 0) {
        ssize_t w = write(pfd[1], ptr, remaining);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ptr += w;
        remaining -= w;
    }
    close(pfd[1]);

    int status = 0;
    waitpid(pid, &status, 0);

    if (!WIFEXITED(status)) return false;
    return WEXITSTATUS(status) == 0;
}

int UnitEncryptor::tryRunAsWorker(
int argc, char* argv[]) {
    if (argc < 2) return -1;
    if (std::string(argv[1]) != "--unit-op") return -1;

    // requisito del OS (Root)
    if (geteuid() != 0) { 
        std::cerr << "[-] --unit-op requiere sudo (root).\n"; 
        return 1; 
    }
    
    // argv: self_exe --unit-op <device> <encrypt|decrypt>
    if (argc < 4) {
        std::cerr << "[-] Faltan argumentos para --unit-op.\n";
        return 1;
    }

    std::string device = argv[2];
    std::string action = argv[3];
    
    if (device.rfind("/dev/", 0) != 0) return 1;
    if (device.find(';') != std::string::npos) return 1;
    if (device.find('&') != std::string::npos) return 1;
    if (device.find('|') != std::string::npos) return 1;
    
    bool encrypt = (action == "encrypt");
    if (!encrypt && action != "decrypt") return 1;

    // Leer los 32 bytes de la clave desde stdin
    Botan::secure_vector<uint8_t> master_key(32);
    size_t got = 0;
    while (got < 32) {
        ssize_t r = read(STDIN_FILENO, master_key.data() + got, 32 - got);
        if (r <= 0) {
            std::cerr << "[-] Error leyendo clave por stdin (sudo cerró el canal o no llegó).\n";
            return 1;
        }
        got += static_cast<size_t>(r);
    }
    
    StorUnit u;
    u.device_path = device;
    u.is_mounted = false;
    u.is_system_disk = false;
    u.device_type = DevDetect::detect(device);

    // Detectar estado real como root: leer header y comprobar backup
    int check_fd = open(device.c_str(), O_RDONLY);
    if (check_fd >= 0) {
        EncUnitHdr hdr;
        u.is_encrypted = read_enc_header(check_fd, hdr);
        close(check_fd);
    } else {
        u.is_encrypted = false;
    }

    UnitEncryptor enc;
    u.has_header_backup = enc.hasHeaderBackup(device);

    enc.setLogCallback([](
        LogLevel level, 
        LogEvent event, 
    const std::string& data) {
        UnitEvents::print_cli(level, event, data);
    });
    enc.setProgressCallback([](uint64_t cur, uint64_t total, double speed) {
        UnitEvents::print_cli_progress(cur, total, speed);
    });

    bool ok = enc.processUnit(u, encrypt, master_key);
    UnitEvents::print_worker_result(ok);
    
    return ok ? 0 : 1;
}