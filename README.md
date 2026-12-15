# Rubic-A

[![CodeFactor](https://www.codefactor.io/repository/github/nano-miguel/total-rubic/badge/main)](https://www.codefactor.io/repository/github/nano-miguel/total-rubic/overview/main)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Language: C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://isocpp.org/)
[![Status: Alpha](https://img.shields.io/badge/status-v1.0--alpha-orange.svg)](#estado-del-proyecto)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)]()

**Rubic-A** es una suite criptográfica nativa escrita desde cero en **C++20** para entornos Linux. Combina cifrado de dispositivos completos, cifrado de archivos con ofuscación de nombres, gestión de claves en baúl y compartición P2P con criptografía post-cuántica (**Kyber1024 + Dilithium**).

> **Aviso importante:** Rubic-A se encuentra en fase **v1.0-alpha**. El software no ha sido auditado externamente y puede contener errores. **No lo utilices con datos críticos sin tener copias de seguridad verificadas.**

---

## Características principales

| Módulo | Capacidad | Criptografía |
| :--- | :--- | :--- |
| **Unit (Full-Disk)** | Cifrado de unidades completas a nivel de sector con cabecera autenticada y respaldo de cabecera | AES-256-XTS + KMAC-256 (HKDF-SHA512) |
| **Universal (Files)** | Cifrado de archivos individuales y directorios por lotes con ofuscación de nombres | AES-256-GCM + ChaCha20 para nombres |
| **Keygest (Key Vault)** | Generación, activación y almacenamiento seguro de claves AES-256 con códigos de acceso | Argon2id + AES-256-GCM + zlib |
| **Share (P2P)** | Transferencia directa de archivos entre pares con verificación TOFU | Kyber1024 (KEM) + Dilithium (firmas) + ChaCha20-Poly1305 |
| **Core / Auth** | Perfiles de usuario múltiples, bloqueo por intentos fallidos e identidad digital | Argon2id + AES-256-GCM + Dilithium |
| **UI / CLI** | Interfaz de terminal UTF-8 con soporte de 8 idiomas y barra de progreso | — |

---

## Arquitectura del proyecto

```text
src/
├── main.cpp
├── hardware_detect.h
├── rubic_core.h / rubic_core.cpp
├── core/
│   ├── rubic_core.cpp
│   └── read/read-core.cpp
├── cipher/
│   ├── universal_cipher.h
│   ├── unit_encryptor.h
│   ├── universal/
│   │   ├── universal_cipher.cpp
│   │   ├── universal_pipeline.cpp
│   │   ├── universal_header.cpp
│   │   ├── universal_rate_limit.cpp
│   │   ├── name_obfus.cpp
│   │   ├── config/universal_settings.cpp
│   │   └── read/read-universal.cpp
│   └── unit/
│       ├── unit_encryptor.cpp
│       ├── unit_header.cpp
│       ├── unit_pipeline.cpp
│       ├── unit_os.cpp
│       ├── unit_worker.cpp
│       ├── devdetect.cpp
│       ├── config/unit_settings.cpp
│       └── read/read-unit.cpp
├── keygest/
│   ├── key_manager.cpp
│   ├── key_crypto.cpp
│   ├── key_pipeline.cpp
│   └── read/read-key.cpp
├── share/
│   ├── share_manager.cpp
│   ├── share_client.cpp
│   ├── share_server.cpp
│   └── read/read-share.cpp
└── ui/
    ├── translator.h / translator/translator.cpp
    ├── util/progress_bar.cpp
    ├── unit.ui/unit_encryptor_ui.cpp
    ├── unit.ui/unit_events.cpp
    └── universal.ui/universal_cipher_ui.cpp
