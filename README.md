<p align="center">
  <img src="logo.png" alt="Rubic-A Logo" width="160">
</p>

<h1 align="center">Rubic-A</h1>

<p align="center">
  <a href="https://www.codefactor.io/repository/github/nano-miguel/total-rubic"><img src="https://www.codefactor.io/repository/github/nano-miguel/total-rubic/badge/main" alt="CodeFactor"></a>
  <img src="https://img.shields.io/badge/License-GPLv3-blue.svg" alt="GPLv3">
  <img src="https://img.shields.io/badge/C%2B%2B-20-00599C.svg" alt="C++20">
  <img src="https://img.shields.io/badge/status-v1.0--alpha-orange.svg" alt="v1.0-alpha">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey.svg" alt="Linux">
</p>

**Rubic-A** es una suite criptográfica nativa escrita desde cero en **C++20** para entornos Linux. Combina cifrado de dispositivos completos, cifrado de archivos con ofuscación de nombres, gestión de claves en baúl y compartición P2P con criptografía post-cuántica (**Kyber1024 + Dilithium**).

> **Aviso importante:** Rubic-A se encuentra en fase **v1.0-alpha**. El software no ha sido auditado externamente y puede contener errores. **No lo utilices con datos críticos sin tener copias de seguridad verificadas.** Consulta [SECURITY.md](SECURITY.md) para todas las limitaciones conocidas.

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

## Calidad y verificación

- **CodeFactor:** A+ (0 issues, < 1% duplicación).
- **Distribuciones probadas:** Debian, Ubuntu, Linux Mint, Fedora.
- **Hardware probado:** CPUs x86_64 con AVX y AVX2 (con y sin AES-NI).
- **Almacenamiento probado:** NVMe interno, discos externos USB, archivos sueltos y directorios.
- **Integridad de datos:** 0 pérdidas de datos en pruebas de cifrado/descifrado en múltiples entornos.

---

## Compilación e instalación

### Dependencias

- Compilador con soporte **C++20** (GCC 11+ o Clang 14+)
- **CMake** >= 3.16
- **Botan 3** (paquete del sistema `libbotan-3-dev` o compilado en `external/botan/build`)
- **ZLIB** (`zlib1g-dev`)
- **pkg-config** y **Threads**

### Compilar

```bash
git clone https://github.com/nano-miguel/total-rubic.git
cd total-rubic
mkdir build && cd build
cmake ..
make -j$(nproc)
