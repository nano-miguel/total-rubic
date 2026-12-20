// share/share_manager.cpp - 0.1 alpha
#include "share_manager.h"
#include <stdexcept>

// ******************************************
// TOFU (Trust)

bool ShareManager::checkTrust(
    const std::string& rem_user, 
    const std::string& fprint, bool is_srv) {
    if (fprint.empty())
        return false;
    if (trust_fprints.count(fprint))
        return true;

    if (!trust_prompt_cb_)
        return false;

    log(share_log::LogLevel::Warning, 
        share_log::LogEvent::TrustPromptShown, rem_user + ":" + fprint);

    bool accept = trust_prompt_cb_(rem_user, fprint, is_srv);
    if (accept) { trust_fprints.insert(fprint); saveTrust();
        log(share_log::LogLevel::Success, 
            share_log::LogEvent::TrustAccepted, rem_user);
        return true;
        }
        log(share_log::LogLevel::Warning, 
            share_log::LogEvent::TrustRejected, rem_user);
        return false;
}

// *************************************************
// Cifrado y generacion de llaves

bool ShareManager::genKyber() {
    try {
        Botan::Kyber_PrivateKey kyber_key(rng, Botan::KyberMode::Kyber1024_R3);
        
        kyber_priv_key.reset(new Botan::Kyber_PrivateKey(kyber_key));
        kyber_pub_key = Botan::X509::copy_key(*kyber_priv_key);

        return true;
    } catch (...) {
        return false;
    }
}

std::vector<uint8_t> ShareManager::encChunk(
    const std::vector<uint8_t>& data, 
    const std::vector<uint8_t>& key) {
    try {
        std::vector<uint8_t> nonce(12);
        rng.randomize(nonce.data(), nonce.size());

        auto chacha = Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
        if (!chacha)
            return {};

        chacha->set_key(key);
        chacha->start(nonce.data(), nonce.size());

        auto sec_data = toSec(data);
        chacha->finish(sec_data);

        std::vector<uint8_t> result;
        result.insert(result.end(), nonce.begin(), nonce.end());
        result.insert(result.end(), sec_data.begin(), sec_data.end());

        return result;
    } catch (...) {
        return {};
    }
}

std::vector<uint8_t> ShareManager::decChunk(
    const std::vector<uint8_t>& data, 
    const std::vector<uint8_t>& key) {
    try {
        if (data.size() < 12)
            return {};

        std::vector<uint8_t> nonce(data.begin(), data.begin() + 12);

        auto ctext = toSec(std::vector<uint8_t>(data.begin() + 12, data.end()));
        auto chacha = Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption );

        if (!chacha)
            return {};

        chacha->set_key(key);
        chacha->start(nonce.data(), nonce.size());
        chacha->finish(ctext);

        return std::vector<uint8_t>(ctext.begin(), ctext.end());
    } catch (...) {
        return {};
    }
}

// *****************************************
// CICLO DE VIDA & SERVIDOR

void ShareManager::stopSrvs() {
    stop_req = true;
    kem_srv_run = false;
    xfer_srv_run = false;

    if (kem_sock >= 0) {
        shutdown(kem_sock, SHUT_RDWR);
        close(kem_sock);
    }
    if (xfer_sock >= 0) {
        shutdown(xfer_sock, SHUT_RDWR);
        close(xfer_sock);
    }

    if (kem_thread.joinable()) kem_thread.join();
    if (xfer_thread.joinable()) xfer_thread.join();

    {
        std::lock_guard<std::mutex> lock(th_mtx);
        for (auto& t : conn_threads) {
            if (t.joinable()) t.join();
        }
        conn_threads.clear();
    }

    stop_req = false;

    std::lock_guard<std::mutex> lock(sess_mtx);
    for (auto& s : act_sessions)
        s->clearSensitive();
    act_sessions.clear();
}

ShareManager::ShareManager() {
    signal(SIGPIPE, SIG_IGN);
    std::string dl_base = getDlFolder();
    recv_dir = dl_base + "/RUBIC";
    std::filesystem::create_directories(recv_dir);
}

ShareManager::~ShareManager() {
    stopSrvs();
    SecUtil::secure_clear(id_priv_raw);
}

void ShareManager::setIdentity(
    const std::vector<uint8_t>& pub_key,                              
    const std::vector<uint8_t>& priv_key,                              
    const std::string& fp) {
    id_pub_key = pub_key;
    id_priv_raw = Botan::secure_vector<uint8_t>(priv_key.begin(), priv_key.end());
    id_fprint = fp;

    try {
        if (!pub_key.empty()) {
            Botan::DataSource_Memory src_pub(pub_key);
            dili_pub_key = Botan::X509::load_key(src_pub);
        }
        if (!priv_key.empty()) {
            Botan::DataSource_Memory src_priv(priv_key);
            dili_priv_key = Botan::PKCS8::load_key(src_priv);
        }
    } catch (...) {
        log(share_log::LogLevel::Error, 
            share_log::LogEvent::IdentityLoadError, "");
    }
}

std::vector<std::string> ShareManager::getTrustedFingerprints() const {
    std::vector<std::string> result;
    for (const auto& fp : trust_fprints) {
        result.push_back(fp);
    }
    return result;
}

bool ShareManager::addTrustedFingerprint(const std::string& fprint) {
    if (fprint.empty()) return false;
        trust_fprints.insert(fprint);
        saveTrust();
    return true;
}

bool ShareManager::removeTrustedFingerprint(const std::string& fprint) {
    auto it = trust_fprints.find(fprint);
    if (it == trust_fprints.end()) return false;
        trust_fprints.erase(it);
        saveTrust();
    return true;
}

bool ShareManager::isTrusted(const std::string& fprint) const {
    return trust_fprints.count(fprint) > 0;
}

bool ShareManager::startReceiving() {
    if (!kyber_priv_key && !genKyber()) {
        log(share_log::LogLevel::Error, 
            share_log::LogEvent::KyberGenFailed, "");
        return false;
    }
        stop_req = false;
        kem_thread = std::thread([this]() { startKemSrv(); });
        xfer_thread = std::thread([this]() { startXferSrv(); });

    for (int i = 0; i < 20 && !kem_srv_run; i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (!kem_srv_run) {
        log(share_log::LogLevel::Error, 
            share_log::LogEvent::ServerStartFailed, ""); stopSrvs();
        return false;
    }
        log(share_log::LogLevel::Success, 
            share_log::LogEvent::ServerStarted, "");
        return true;
}

    void ShareManager::stopReceiving() { stopSrvs();
        log(share_log::LogLevel::Info, 
            share_log::LogEvent::ServerStopped, "");
}