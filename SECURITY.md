# Política de Seguridad de Rubic-A

## Versiones soportadas

Rubic-A está actualmente en fase **v1.0-alpha** (desarrollador único, sin auditoría externa). Solo la rama `main` y el tag `v1.0-alpha` reciben parches de seguridad.

| Versión | Soportada |
| :--- | :--- |
| `v1.0-alpha` (`main`) | ✅ Sí |
| Versiones anteriores / forks | ❌ No |

---

## ⚠️ Advertencia crítica de estado Alpha

- Rubic-A **NO ha sido auditado por terceros**.
- No lo uses para proteger datos irremplazables sin copias de seguridad verificadas.
- El motor criptográfico y los formatos de cabecera pueden cambiar en `v0.2`/`v1.0-beta`.
- Si vas a cifrar un disco, prueba primero con un dispositivo/USB de laboratorio.

---

## Reportar una vulnerabilidad

**No abras un issue público con detalles explotables.**

1. Usa **GitHub Security Advisories** (pestaña *Security → Report a vulnerability*) en este repositorio, o contacta directamente al mantenedor.
2. Incluye:
   - Módulo afectado: `core`, `keygest`, `cipher/unit`, `cipher/universal`, `share`, `ui`.
   - Descripción técnica del fallo e impacto (pérdida de datos, bypass de autenticación, fuga de clave, DoS, etc.).
   - Pasos de reproducción o PoC mínima (sin incluir claves reales ni discos personales).
   - Distribución, kernel (`uname -a`), versión de Botan 3 y compilador.
3. Objetivo de respuesta inicial: 48–72 horas. Divulgación coordinada tras el fix.

---

## Limitaciones conocidas y restricciones de diseño (v1.0-alpha)

Estas son limitaciones **reales y documentadas** del diseño actual. No son fallos ocultos; están declaradas para que cualquier usuario o auditor las conozca antes de usar el software.

### 1. `NameObfus::obfuscate_name`: truncado a 251 caracteres (pérdida de nombre original)
- En `cipher/universal/name_obfus.cpp`, si el nombre ofuscado en Base64 supera 251 caracteres, se recorta con `base64_name.resize(251)`.
- Consecuencia: **nombres de archivo extremadamente largos pierden datos al ofuscarse** y no pueden desofuscarse de vuelta al nombre completo original.
- No es crítico para nombres normales, pero es una limitación real de formato en `v1.0-alpha`.

### 2. Atadura al dispositivo (`machine-id` / `hostname`): un solo dispositivo
- La derivación de claves de sistema (`Crypto::get_system_key`) combina `hostname`, `/etc/machine-id` y el contexto (`SYSTEM_ROOT`, `username`, etc.) mediante SHA-256/HMAC.
- Consecuencia: **los baúles/credenciales de usuario y claves ligadas al sistema están atados a ese equipo/instalación**. Si mueves los archivos a otro dispositivo, clonas la VM, cambias el `hostname` o regeneras `/etc/machine-id`, el descifrado fallará.
- Uso previsto actual: **descifrar en el mismo dispositivo donde se creó**, salvo que se migre explícitamente el entorno.
- `NameKeyMgr` también usa un binding de sistema (`RUBIC_CIPHER_SECURE_V2_` + `uid` vía PBKDF2).

### 3. `KMACProc`: cadena de fallback sin ID de algoritmo en cabecera
- `KMACProc` intenta `KMAC-256(512)`, luego `HMAC(SHA-3(512))` y por último `HMAC(SHA-512)`.
- `EncUnitHdr` **no guarda qué algoritmo MAC se usó**.
- Riesgo: si un disco se cifra en un entorno con KMAC y se intenta verificar en otro entorno donde Botan cae al fallback HMAC, `verify()` puede fallar aunque la clave maestra sea correcta.
- Plan `v0.2`: fijar un único MAC o añadir `mac_algo_id` + versión de header.

### 4. Respaldos de cabecera bajo `sudo` (`$HOME` distinto)
- Al elevar con `sudo`, el worker puede resolver `$HOME` como `/root`.
- Los backups de cabecera (`HdrBackup`) pueden quedar en `/root/.local/share/RUBIC-A/backups`, invisibles para la UI que corre como usuario normal en `/home/<user>/.local/share/RUBIC-A/backups`.
- Mitigación temporal: ejecutar con `sudo -E` preservando `HOME`/`XDG_DATA_HOME` o revisar manualmente la ruta de backup.

### 5. Archivos `.tmp` durante el descifrado
- Al descifrar archivos/directorios se escribe un `.tmp` en el mismo directorio antes del `rename()` atómico.
- En caso de fallo controlado se elimina; si el proceso muere abruptamente (corte de luz/kill -9), puede quedar un `.tmp` con texto plano en disco.
- Mitigación: borrar manualmente restos `.tmp` y asegurarse de que el directorio tenga permisos restrictivos.

### 6. Sin tests automatizados ni CI todavía
- `v1.0-alpha` no incluye suite `ctest` ni pipeline CI.
- Las pruebas se han realizado manualmente en Debian, Ubuntu, Linux Mint y Fedora, con AVX/AVX2 y discos NVMe/USB sin pérdida de datos, pero no hay cobertura automatizada.

### 7. Falsos positivos conocidos en análisis estático
- `unit_os.cpp` (`execvp`) y `read-unit.cpp` (`execl` de `lsblk`) están marcados como CWE-78 por analizadores estáticos, pero **no invocan shell** y las rutas `/dev/...` están validadas (`isValidDevicePath`). No hay inyección de comandos.
- `chmod` tras `open(..., 0600)` fue eliminado para evitar CWE-362; los archivos de clave nacen con permisos `0600`.

---

## Buenas prácticas para reportes

- No adjuntes claves privadas, contraseñas, `*.vault`, `*.dat` de claves ni volcados de memoria.
- Si reportas un fallo de `Unit`, indica si fue con `O_DIRECT`, tipo de disco (NVMe/USB/HDD) y sistema de archivos.
