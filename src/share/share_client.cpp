// src/share/share_client.cpp
#include "share_manager.h"

// ==========================================
// PARSEO DE DIRECCIONES
// ==========================================
bool ShareManager::parseAddress(
    const std::string& input, std::string& addr, int& port) {
    std::string ad = input;
    ad.erase(std::remove(ad.begin(), ad.end(), ' '), ad.end());

    if (ad.empty()) return false;

    size_t colon = ad.find(':');
    if (colon == std::string::npos) return false;

    addr = ad.substr(0, colon);
    std::string port_str = ad.substr(colon + 1);

    for (char c : port_str) {
        if (!isdigit(c)) return false;
    }

    try {
        long p = std::stol(port_str);
        if (p < 1 || p > 65535) return false;
        port = static_cast<int>(p);
        return true;
    } catch (...) {
        return false;
    }
}

// ==========================================
// HELPERS DE CONEXIÓN (Refactorización)
// ==========================================
bool ShareManager::connectToRemote(const std::string& rem_addr, int rem_port, int& sock) {
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(rem_port);

    if (inet_pton(AF_INET, rem_addr.c_str(), &addr.sin_addr) <= 0) {
        close(sock);
        return false;
    }

    setSockTimeout(sock, SOCK_TIMEOUT);
    setSockAlive(sock);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock);
        return false;
    }
    return true;
}

bool ShareManager::sendClientIdentity(int sock) {
    size_t len = username.size();
    if (!safeSend(sock, &len, sizeof(len)) || !safeSend(sock, username.c_str(), len)) return false;

    size_t fp_len = id_fprint.size();
    if (!safeSend(sock, &fp_len, sizeof(fp_len))) return false;
    if (fp_len > 0 && !safeSend(sock, id_fprint.c_str(), fp_len)) return false;
    return true;
}

bool ShareManager::recvServerIdentity(int sock, std::string& rem_user, std::string& rem_fprint) {
    size_t rem_len;
    if (!safeRecv(sock, &rem_len, sizeof(rem_len)) || rem_len > 100) return false;

    std::vector<char> rem_buf(rem_len + 1);
    safeRecv(sock, rem_buf.data(), rem_len);
    rem_buf[rem_len] = '\0';
    rem_user = std::string(rem_buf.data());

    size_t rem_fp_len;
    if (!safeRecv(sock, &rem_fp_len, sizeof(rem_fp_len))) return false;
    
    if (rem_fp_len > 0 && rem_fp_len < 256) {
        std::vector<char> fp_buf(rem_fp_len + 1);
        safeRecv(sock, fp_buf.data(), rem_fp_len);
        fp_buf[rem_fp_len] = '\0';
        rem_fprint = std::string(fp_buf.data());
    }
    return true;
}

bool ShareManager::exchangeDilithiumClient(int sock, std::unique_ptr<Botan::Public_Key>& rem_dili_key) {
    if (!id_pub_key.empty()) {
        size_t dil_len = id_pub_key.size();
        safeSend(sock, &dil_len, sizeof(dil_len));
        safeSend(sock, id_pub_key.data(), dil_len);
    } else {
        size_t zero = 0;
        safeSend(sock, &zero, sizeof(zero));
    }

    size_t rem_dil_len;
    safeRecv(sock, &rem_dil_len, sizeof(rem_dil_len));
    if (rem_dil_len > 0 && rem_dil_len < 65536) {
        std::vector<uint8_t> rem_dil_buf(rem_dil_len);
        if (safeRecv(sock, rem_dil_buf.data(), rem_dil_len)) {
            try {
                Botan::DataSource_Memory src(rem_dil_buf);
                rem_dili_key = Botan::X509::load_key(src);
            } catch (...) {}
        }
    }
    return true;
}

bool ShareManager::exchangeKyberClient(int sock, std::unique_ptr<Botan::Public_Key>& rem_dili_key,
                                       std::unique_ptr<Botan::Public_Key>& rem_kyber_key, std::vector<uint8_t>& sess_key) {
    std::string kyber_pem = Botan::X509::PEM_encode(*kyber_pub_key);
    size_t kyber_len = kyber_pem.size();
    safeSend(sock, &kyber_len, sizeof(kyber_len));
    safeSend(sock, kyber_pem.c_str(), kyber_len);

    if (dili_priv_key) {
        Botan::PK_Signer signer(*dili_priv_key, rng, "Pure");
        signer.update(reinterpret_cast<const uint8_t*>(kyber_pem.data()), kyber_len);
        std::vector<uint8_t> sig = signer.signature(rng);
        size_t sig_len = sig.size();
        safeSend(sock, &sig_len, sizeof(sig_len));
        safeSend(sock, sig.data(), sig_len);
    } else {
        size_t zero = 0;
        safeSend(sock, &zero, sizeof(zero));
    }

    size_t rem_kyber_len;
    safeRecv(sock, &rem_kyber_len, sizeof(rem_kyber_len));
    if (rem_kyber_len == 0 || rem_kyber_len > 65536) return false;

    std::vector<char> rem_kyber_buf(rem_kyber_len + 1);
    safeRecv(sock, rem_kyber_buf.data(), rem_kyber_len);
    rem_kyber_buf[rem_kyber_len] = '\0';

    size_t rem_sig_len;
    safeRecv(sock, &rem_sig_len, sizeof(rem_sig_len));

    if (rem_sig_len > 0) {
        std::vector<uint8_t> rem_sig(rem_sig_len);
        safeRecv(sock, rem_sig.data(), rem_sig_len);
        
        if (rem_dili_key) {
            Botan::PK_Verifier verifier(*rem_dili_key, "Pure");
            verifier.update(reinterpret_cast<const uint8_t*>(rem_kyber_buf.data()), rem_kyber_len);
            if (!verifier.check_signature(rem_sig)) {
                log(share_log::LogLevel::Security, share_log::LogEvent::MitmDetected, "MITM detectado");
                return false;
            }
        }
    }

    try {
        Botan::DataSource_Memory src(rem_kyber_buf.data());
        rem_kyber_key = Botan::X509::load_key(src);
    } catch (...) { return false; }

    Botan::PK_KEM_Encryptor kem(*rem_kyber_key, "KDF2(SHA-256)");
    auto result = kem.encrypt(rng, 32);
    auto shared_sec = result.shared_key();
    auto encap_sec = result.encapsulated_shared_key();

    sess_key.assign(shared_sec.begin(), shared_sec.end());
    std::vector<uint8_t> encap(encap_sec.begin(), encap_sec.end());

    size_t enc_len = encap.size();
    safeSend(sock, &enc_len, sizeof(enc_len));
    safeSend(sock, encap.data(), enc_len);
    
    return true;
}

// ==========================================
// INTERCAMBIO DE CLAVES (Principal)
// ==========================================
bool ShareManager::exchKeys(const std::string& rem_addr, int rem_port, std::string& rem_user,
            std::unique_ptr<Botan::Public_Key>& rem_kyber_key,
            std::unique_ptr<Botan::Public_Key>& rem_dili_key,
            std::string& rem_fprint, std::vector<uint8_t>& sess_key) {
    try {
        log(share_log::LogLevel::Info, share_log::LogEvent::Connecting, rem_addr + ":" + std::to_string(rem_port));

        int sock;
        if (!connectToRemote(rem_addr, rem_port, sock)) return false;

        if (!sendClientIdentity(sock) || !recvServerIdentity(sock, rem_user, rem_fprint)) {
            close(sock); return false;
        }

        if (!checkTrust(rem_user, rem_fprint, false)) {
            close(sock); return false;
        }

        if (!exchangeDilithiumClient(sock, rem_dili_key)) {
            close(sock); return false;
        }
        
        if (!exchangeKyberClient(sock, rem_dili_key, rem_kyber_key, sess_key)) {
            close(sock); return false;
        }

        char confirm;
        safeRecv(sock, &confirm, sizeof(confirm));

        int xfer_port_local = xfer_port;
        safeSend(sock, &xfer_port_local, sizeof(xfer_port_local));

        close(sock);
        return confirm == 'Y';
    } catch (...) {
        log(share_log::LogLevel::Error, share_log::LogEvent::ExchangeKeysFailed, rem_addr);
        return false;
    }
}

// ==========================================
// ENVIAR (Cliente)
// ==========================================
bool ShareManager::sendFile(
    const std::string& path,                    
    const std::string& rem_addr,                      
    int rem_port,                         
    const std::vector<uint8_t>& key) {
    try {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) return false;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(rem_port);

        if (inet_pton(AF_INET, rem_addr.c_str(), &addr.sin_addr) <= 0) {
            close(sock);
            return false;
        }
        setSockTimeout(sock, SOCK_TIMEOUT);

        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            close(sock);
            return false;
        }

        std::string file_hash = hashFile(path);
        std::ifstream file(path, std::ios::binary | std::ios::ate);
        if (!file) {
            close(sock);
            return false;
        }

        size_t file_sz = file.tellg();
        file.seekg(0);

        std::string fname = std::filesystem::path(path).filename().string();
        std::string meta = "F:" + std::to_string(file_sz) + ":" + fname + ":" + file_hash;
        size_t meta_len = meta.size();

        safeSend(sock, &meta_len, sizeof(meta_len));
        safeSend(sock, meta.c_str(), meta_len);

        std::vector<char> buf(CHUNK_SIZE);
        while (true) {
            file.read(buf.data(), CHUNK_SIZE);
            size_t read = file.gcount();
            if (read == 0) break;

            std::vector<uint8_t> data(buf.begin(), buf.begin() + read);
            std::vector<uint8_t> enc = encChunk(data, key);

            if (enc.empty()) {
                close(sock);
                return false;
            }

            size_t enc_sz = enc.size();
            safeSend(sock, &enc_sz, sizeof(enc_sz));
            safeSend(sock, enc.data(), enc_sz);
        }

        size_t end = 0;
        safeSend(sock, &end, sizeof(end));
        char confirm;
        bool ok = safeRecv(sock, &confirm, sizeof(confirm)) && confirm == 'Y';
        close(sock);
        return ok;
    } catch (...) {
        return false;
    }
}

bool ShareManager::sendFiles(
    const std::vector<std::string>& file_paths,
     const std::string& rem_addr, int rem_port) {
    if (file_paths.empty()) {
        log(share_log::LogLevel::Warning, 
            share_log::LogEvent::NoFilesToSend, "");
        return false;
    }

    std::string rem_user, rem_fprint;
    std::unique_ptr<Botan::Public_Key> rem_kyber_key, rem_dili_key;
    std::vector<uint8_t> sess_key;

    if (!exchKeys(rem_addr, rem_port, rem_user, rem_kyber_key, rem_dili_key, rem_fprint, sess_key)) {
        log(share_log::LogLevel::Error,
            share_log::LogEvent::SendFailed, rem_addr);
        return false;
    }

    log(share_log::LogLevel::Info, 
        share_log::LogEvent::SendingFiles, std::to_string(file_paths.size()));

    size_t sent = 0;
    for (size_t i = 0; i < file_paths.size(); i++) {
        if (file_send_cb_)
            file_send_cb_(file_paths[i], i + 1, file_paths.size(), false);
        bool ok = sendFile(file_paths[i], rem_addr, xfer_port, sess_key);
        if (file_send_cb_)
            file_send_cb_(file_paths[i], i + 1, file_paths.size(), ok);
        if (ok) sent++;
    }

    SecUtil::secure_clear(sess_key);

    if (sent > 0) {
        log(share_log::LogLevel::Success,
            share_log::LogEvent::SendComplete,
            std::to_string(sent) + "/" + std::to_string(file_paths.size()));
    }
    return sent > 0;
}