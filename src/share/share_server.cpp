// share/share_server.cpp - 0.1 alpha
// Lógica de red entrante Servidores KEM y Transferencia de archivos.

#include "share_manager.h"

bool ShareManager::recvRemoteId(int sock, std::string& rem_user, std::string& rem_fprint) {
    size_t rem_len;
    if (!safeRecv(sock, &rem_len, sizeof(rem_len)) || rem_len > 100) return false;

        std::vector<char> rem_buf(rem_len + 1);
        safeRecv(sock, rem_buf.data(), rem_len); rem_buf[rem_len] = '\0'; rem_user = std::string(rem_buf.data());

    size_t rem_fp_len;
    std::string rem_fprint_tmp;

    if (!safeRecv(sock, &rem_fp_len, sizeof(rem_fp_len))) return false;
    if (rem_fp_len > 0 && rem_fp_len < 256) {
        std::vector<char> fp_buf(rem_fp_len + 1);
        safeRecv(sock, fp_buf.data(), rem_fp_len);fp_buf[rem_fp_len] = '\0'; rem_fprint = std::string(fp_buf.data());
    }
    return true;
}

bool ShareManager::sendLocalId(int sock) {
    size_t len = username.size();
    if (!safeSend(sock, &len, sizeof(len)) || !safeSend(sock, username.c_str(), len)) return false;

    size_t fp_len = id_fprint.size();
    if (!safeSend(sock, &fp_len, sizeof(fp_len))) return false;
    
    if (fp_len > 0 && !safeSend(sock, id_fprint.c_str(), fp_len)) return false;
    
    return true;
}

bool ShareManager::exchDilithium(int sock, std::unique_ptr<Botan::Public_Key>& rem_dili_key) {
    size_t rem_dil_len;
    if (!safeRecv(sock, &rem_dil_len, sizeof(rem_dil_len))) return false;
    if (rem_dil_len > 0 && rem_dil_len < 65536) { std::vector<uint8_t> rem_dil_buf(rem_dil_len);
    if (safeRecv(sock, rem_dil_buf.data(), rem_dil_len)) {
           try {
            Botan::DataSource_Memory src(rem_dil_buf);
            rem_dili_key = Botan::X509::load_key(src);
         } catch (...) {}
        }
    }

    if (!id_pub_key.empty()) {
        size_t dil_len = id_pub_key.size();
        if (!safeSend(sock, &dil_len, sizeof(dil_len))) return false;
        if (!safeSend(sock, id_pub_key.data(), dil_len)) return false;

    } else {
        size_t zero = 0;
        if (!safeSend(sock, &zero, sizeof(zero))) return false;
    }
    return true;
}

bool ShareManager::verifyAndExtractKyber(int sock, 
    std::unique_ptr<Botan::Public_Key>& rem_dili_key,                                    
    std::unique_ptr<Botan::Public_Key>& rem_kyber_key) {
    size_t rem_kyber_len;
    if (!safeRecv(sock, &rem_kyber_len, 
    sizeof(rem_kyber_len)) || rem_kyber_len == 0 || rem_kyber_len > 65536) return false;

    std::vector<char> rem_kyber_buf(rem_kyber_len + 1);
    if (!safeRecv(sock, rem_kyber_buf.data(), rem_kyber_len)) return false;

    size_t rem_sig_len;

    if (!safeRecv(sock, &rem_sig_len, sizeof(rem_sig_len))) return false;
    if (rem_sig_len > 0) { std::vector<uint8_t> rem_sig(rem_sig_len);
        if (!safeRecv(sock, rem_sig.data(), rem_sig_len)) return false;
        if (rem_dili_key) {
            Botan::PK_Verifier verifier(*rem_dili_key, "Pure");
            verifier.update(reinterpret_cast<const uint8_t*>(rem_kyber_buf.data()), rem_kyber_len);

        if (!verifier.check_signature(rem_sig)) {
                log(share_log::LogLevel::Security, 
                    share_log::LogEvent::MitmDetected, "MITM detectado");
                return false;
            }
        }
    }

    try {
        Botan::DataSource_Memory src(rem_kyber_buf.data());
        rem_kyber_key = Botan::X509::load_key(src);
    } catch (...) { return false; }
    
    return true;
}

bool ShareManager::sendAndDecapKyber(int sock, std::vector<uint8_t>& sess_key) {
    std::string kyber_pem = Botan::X509::PEM_encode(*kyber_pub_key);
    size_t kyber_len = kyber_pem.size();
    
    if (!safeSend(sock, &kyber_len, sizeof(kyber_len))) return false;
    if (!safeSend(sock, kyber_pem.c_str(), kyber_len)) return false;

    if (dili_priv_key) {
        Botan::PK_Signer signer(*dili_priv_key, rng, "Pure");
        signer.update(reinterpret_cast<const uint8_t*>(kyber_pem.data()), kyber_len);
        std::vector<uint8_t> sig = signer.signature(rng);

        size_t sig_len = sig.size();
        if (!safeSend(sock, &sig_len, sizeof(sig_len))) return false;
        if (!safeSend(sock, sig.data(), sig_len)) return false;

    } else {
        size_t zero = 0;
        if (!safeSend(sock, &zero, sizeof(zero))) return false;
    }

    size_t enc_len;
    if (!safeRecv(sock, &enc_len, sizeof(enc_len))) return false;

    std::vector<uint8_t> encap(enc_len);
    if (!safeRecv(sock, encap.data(), enc_len)) return false;

    Botan::PK_KEM_Decryptor kem(*kyber_priv_key, rng, "KDF2(SHA-256)");
    auto enc_sec = toSec(encap);
    auto shared = kem.decrypt(enc_sec, 32);

    sess_key.assign(shared.begin(), shared.end());
    
    return true;
}

bool ShareManager::exchKyber(int sock, 
    std::unique_ptr<Botan::Public_Key>& rem_dili_key,                    
    std::unique_ptr<Botan::Public_Key>& rem_kyber_key, std::vector<uint8_t>& sess_key) {
    if (!verifyAndExtractKyber(sock, rem_dili_key, rem_kyber_key)) return false;
    if (!sendAndDecapKyber(sock, sess_key)) return false;
    return true;
}

void ShareManager::finishKemHandshake(int sock,
    const std::string& rem_user,
    const std::string& cli_ip, 
    const std::string& rem_fprint, 

        std::unique_ptr<Botan::Public_Key> rem_kyber_key, 
        std::unique_ptr<Botan::Public_Key> rem_dili_key, 

    const std::vector<uint8_t>& sess_key) {
    char confirm = 'Y'; safeSend(sock, &confirm, sizeof(confirm));

    int xfer_port_remote;
    if (!safeRecv(sock, &xfer_port_remote, sizeof(xfer_port_remote))) return;

    auto sess = std::make_shared<ShareSess>();
    std::vector<uint8_t> rnd_id(16); rng.randomize(rnd_id.data(), rnd_id.size());
    
        sess->sess_id = Botan::hex_encode(rnd_id) + "_" + rem_user;
        sess->local_user = username;
        sess->rem_user = rem_user;
        sess->rem_addr = cli_ip;
        sess->rem_fprint = rem_fprint;
        sess->rem_port = xfer_port_remote;
        sess->created = time(nullptr);
        sess->active = true;
        sess->sess_key = sess_key;
        sess->rem_kyber_key = std::move(rem_kyber_key);
        sess->rem_dili_key = std::move(rem_dili_key);

    {
        std::lock_guard<std::mutex> lock(sess_mtx);
        act_sessions.push_back(sess);
    }

    if (session_cb_) {
        session_cb_(rem_user, cli_ip);
    }
}

void ShareManager::handleKemConn(int cli_sock, const std::string& cli_ip) {
    try {
        setSockTimeout(cli_sock, SOCK_TIMEOUT);

        std::string rem_user, rem_fprint;
        if (!recvRemoteId(cli_sock, rem_user, rem_fprint)) {
            close(cli_sock); return;
        }

        if (!checkTrust(rem_user, rem_fprint, true)) {
            close(cli_sock); return;
        }

        if (!sendLocalId(cli_sock)) {
            close(cli_sock); return;
        }

        std::unique_ptr<Botan::Public_Key> rem_dili_key;
        if (!exchDilithium(cli_sock, rem_dili_key)) {
            close(cli_sock); return;
        }

            std::unique_ptr<Botan::Public_Key> rem_kyber_key;
            std::vector<uint8_t> sess_key;

        if (!exchKyber(cli_sock, rem_dili_key, rem_kyber_key, sess_key)) {
            close(cli_sock); return;
        }

        finishKemHandshake(cli_sock, rem_user, cli_ip, rem_fprint, 
            std::move(rem_kyber_key), 
            std::move(rem_dili_key), sess_key);
        
        close(cli_sock);
    } catch (...) {
        close(cli_sock);
    }
}

void ShareManager::startKemSrv() {
    kem_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (kem_sock < 0) return;

    int opt = 1; setsockopt(kem_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;

        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(kem_port);

    if (bind(kem_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(kem_sock); return;
    }
    if (listen(kem_sock, 5) < 0) {
        close(kem_sock); return;
    }

    kem_srv_run = true;

    while (kem_srv_run && !stop_req) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(kem_sock, &fds);

        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;

        if (select(kem_sock + 1, &fds, nullptr, nullptr, &tv) <= 0) continue;

        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);

        int cli = accept(kem_sock, (struct sockaddr*)&cli_addr, &cli_len);
        if (cli < 0) continue;

        char cli_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cli_addr.sin_addr, cli_ip, INET_ADDRSTRLEN);

        if (!checkRate(cli, cli_ip)) {
            close(cli); continue;
        }

        act_conns++;
        std::thread t([this, cli, ip = std::string(cli_ip)]() {
            handleKemConn(cli, ip);
            act_conns--;
        });

        std::lock_guard<std::mutex> lock(th_mtx);
        conn_threads.push_back(std::move(t));
    }
    close(kem_sock);
}

bool ShareManager::parseXferMeta(int sock, size_t& file_sz,
    std::string& fname, 
    std::string& exp_hash) {
    size_t meta_len;
    if (!safeRecv(sock, &meta_len, sizeof(meta_len)) || meta_len == 0 || meta_len > 4096) {
        return false;
    }
    std::vector<char> meta_buf(meta_len + 1);safeRecv(sock, 
        meta_buf.data(), meta_len);
        meta_buf[meta_len] = '\0';
    std::string meta(meta_buf.data());

    size_t c1 = meta.find(':');
    size_t c2 = meta.find(':', c1 + 1);
    size_t c3 = meta.find(':', c2 + 1);

    if (c1 == std::string::npos || c2 == std::string::npos || c3 == std::string::npos) {
        return false;
    }

    file_sz = std::stoull(meta.substr(c1 + 1, c2 - c1 - 1));
    fname = meta.substr(c2 + 1, c3 - c2 - 1);
    exp_hash = meta.substr(c3 + 1);
    return true;
}

std::string ShareManager::generateSafePath(const std::string& fname) {
    std::string clean_name = fname;
    for (char& c : clean_name) {
        if (c == '/' || c == '\\') c = '_';
    }

    std::string out_path = recv_dir + "/" + clean_name;
    if (std::filesystem::exists(out_path)) {
        size_t dot = clean_name.rfind('.');

        std::string name = (dot != std::string::npos) ? clean_name.substr(0, dot) : clean_name;
        std::string ext = (dot != std::string::npos) ? clean_name.substr(dot) : "";

        out_path = recv_dir + "/" + name + "_" + std::to_string(time(nullptr)) + ext;
    }
    return out_path;
}

bool ShareManager::recvFileData(int sock, 
    const std::string& out_path, size_t file_sz, 
    const std::vector<uint8_t>& key) {
    std::ofstream file(out_path, std::ios::binary);
    if (!file) return false;

    size_t recvd = 0;
    while (recvd < file_sz) {
        size_t chunk_sz;
        if (!safeRecv(sock, &chunk_sz, sizeof(chunk_sz)) || chunk_sz == 0) break;

        std::vector<uint8_t> enc(chunk_sz);
        if (!safeRecv(sock, enc.data(), chunk_sz)) break;

        std::vector<uint8_t> dec = decChunk(enc, key);
        if (dec.empty()) break;

        file.write(reinterpret_cast<const char*>(dec.data()), dec.size());
        recvd += dec.size();
    }
    file.close();
    return true;
}

void ShareManager::verifyAndSendResponse(int sock,
    const std::string& out_path,
    const std::string& fname, size_t file_sz, 
    const std::string& exp_hash) {
    std::string hash = hashFile(out_path);

    if (hash == exp_hash) {
        char ok = 'Y';
        safeSend(sock, &ok, sizeof(ok));
        if (file_recv_cb_) file_recv_cb_(fname, file_sz, true);

    } else {
        std::filesystem::remove(out_path);
        char err = 'N'; 
        safeSend(sock, &err, sizeof(err));
        if (file_recv_cb_) file_recv_cb_(fname, file_sz, false);
    }
}

void ShareManager::handleXferConn(int cli_sock, const std::string& cli_ip) {
    try {
        setSockTimeout(cli_sock, 300);

        std::shared_ptr<ShareSess> sess; {
        std::lock_guard<std::mutex> lock(sess_mtx);

        for (auto& s : act_sessions) {
        if (s->rem_addr == cli_ip && s->active) {
                    sess = s;
                    break;
                }
            }
        }
        if (!sess) {
            close(cli_sock);
            return;
        }

        log(share_log::LogLevel::Info, 
            share_log::LogEvent::ReceivingFrom, sess->rem_user);

        size_t file_sz;
        std::string fname, exp_hash;

        if (!parseXferMeta(cli_sock, file_sz, fname, exp_hash)) {
            close(cli_sock);
            return;
        }

        std::string out_path = generateSafePath(fname);

        if (recvFileData(cli_sock, out_path, file_sz, sess->sess_key)) {
            verifyAndSendResponse(cli_sock, out_path, fname, file_sz, exp_hash);
        } else {
            std::filesystem::remove(out_path);
            char err = 'N';
            safeSend(cli_sock, &err, sizeof(err));

            if (file_recv_cb_) file_recv_cb_(fname, file_sz, false);
        }

        close(cli_sock);
    } catch (...) {
        close(cli_sock);
    }
}

void ShareManager::startXferSrv() {
    xfer_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (xfer_sock < 0) return;

    int opt = 1;
    setsockopt(xfer_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(xfer_port);

    if (bind(xfer_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(xfer_sock);
        return;
    }
    if (listen(xfer_sock, 5) < 0) {
        close(xfer_sock);
        return;
    }

    xfer_srv_run = true;

    while (xfer_srv_run && !stop_req) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(xfer_sock, &fds);

        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;

        if (select(xfer_sock + 1, &fds, nullptr, nullptr, &tv) <= 0)
            continue;

        struct sockaddr_in cli_addr; socklen_t cli_len = sizeof(cli_addr);
        int cli = accept(xfer_sock, (struct sockaddr*)&cli_addr, &cli_len);

        if (cli < 0) continue;

        char cli_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cli_addr.sin_addr, cli_ip, INET_ADDRSTRLEN);

        if (!checkRate(cli, cli_ip)) {
            close(cli); continue;
        }

        act_conns++;
        std::thread t([this, cli, ip = std::string(cli_ip)]() {
            handleXferConn(cli, ip);
            act_conns--;
        });

        std::lock_guard<std::mutex> lock(th_mtx);
        conn_threads.push_back(std::move(t));
    }
    close(xfer_sock);
}