# Registro de decisiones de arquitectura (ADR)

Cada decisión indica contexto, decisión y consecuencias. Se añaden nuevas entradas al final.

## ADR-001 — `cryptography` (pyca) como backend principal, liboqs opcional

- **Estado:** aceptada (M0, verificada el 2026-12-02).
- **Contexto:** se necesita ML-KEM (FIPS 203) y ML-DSA (FIPS 204) *finales*, instalables en
  Windows/macOS/Linux sin compilar, auditadas, con licencia permisiva. `cryptography` 51.0.0
  (wheels con OpenSSL 4.1.1) expone ML-KEM-768/1024 y ML-DSA-44/65/87, verificado con
  `tests/spike/test_capabilities.py`. `liboqs-python` exige compilar la librería nativa liboqs
  (CMake, `oqs.dll` en el PATH en Windows). `kyber-py`/`dilithium-py` son Python puro "no apto
  para uso criptográfico"; otros paquetes (`mlkem`, `pqc-py`, …) son jóvenes y sin auditar.
- **Decisión:** el backend principal es `cryptography>=51,<52`; liboqs es un extra opcional
  (`pip install .[oqs]`, o Docker con `--build-arg WITH_OQS=1`).
- **Consecuencias:** `pip install` funciona en cualquier SO. La API PQC de pyca es reciente, por lo
  que se fija el rango de versión y se aísla tras una capa adaptadora fina; CI debe vigilar cambios.

## ADR-002 — ML-KEM-512 y SLH-DSA solo vía liboqs; ML-KEM-768 por defecto

- **Estado:** aceptada (M0).
- **Contexto:** pyca no expone ML-KEM-512 (`mlkem.MLKEM512PrivateKey` no existe) ni SLH-DSA
  (FIPS 205). El spike lo confirmó.
- **Decisión:** la base soporta ML-KEM-768/1024 y ML-DSA-44/65/87. ML-KEM-512 y SLH-DSA se
  registran únicamente si liboqs está disponible; sus tests usan `skipif`.
- **Por qué ML-KEM-768 es el valor por defecto:** ofrece nivel de seguridad NIST 3 (≈ AES-192),
  el equilibrio recomendado por el propio estándar y por la industria: es el parámetro del
  intercambio híbrido X25519MLKEM768 desplegado en TLS 1.3 (navegadores y CDN). ML-KEM-512 (nivel 1)
  deja poco margen frente a avances de criptoanálisis; ML-KEM-1024 (nivel 5) cuesta más bytes
  (pk 1568 B vs 1184 B) y solo se justifica con requisitos de alta seguridad (p. ej. CNSA 2.0).
  ML-KEM-768 mantiene pk 1184 B y ct 1088 B, que caben en un par de paquetes TCP.
- **Consecuencias:** la política puede preferir 1024 para entornos de alta seguridad sin cambiar código.

## ADR-003 — Piloto sobre asyncio TCP con clave de servidor fijada (pinned)

- **Estado:** aceptada.
- **Decisión:** el piloto es un protocolo sobre sockets TCP con tramas con prefijo de longitud, no
  una API HTTP: así se ven los bytes y la latencia del handshake. La confianza en el servidor se
  logra fijando su clave pública de firma (sin PKI/X.509), limitación documentada en `AMENAZAS.md`.

## ADR-004 — Herramientas: uv + just

- **Estado:** aceptada.
- **Decisión:** `uv` gestiona entorno y dependencias (`uv.lock`); `just` (`justfile`) es el ejecutor
  de tareas porque funciona de forma nativa en Windows (no hay `make`). Docker y CI usan `uv` directamente.

## ADR-005 — KEM clásicos con DHKEM (RFC 9180), no con la salida cruda de DH

- **Estado:** aceptada (M2).
- **Contexto:** X25519 y ECDH P-256 son intercambios de claves, no KEM. La salida cruda de DH es un
  elemento del grupo (no es uniforme) y no está ligada al contexto: ni al `enc` (clave efímera
  pública) ni a la clave pública del receptor.
- **Decisión:** se usa la construcción DHKEM de RFC 9180 §4.1 con HKDF-SHA256:
  `shared_secret = LabeledExpand(LabeledExtract("", "eae_prk", dh), "shared_secret", enc || pkR, 32)`.
  Para P-256 la clave pública se serializa como punto SEC1 sin comprimir (65 B) y `dh` es la
  coordenada x; para X25519, 32 B y se rechaza la salida toda en ceros (puntos de orden bajo).
- **Justificación:** (1) cumple la interfaz KEM (`encapsulate`/`decapsulate`) con un secreto
  uniforme; (2) liga el secreto al transcript, lo que además es el patrón que seguirá el híbrido (M4);
  (3) es una construcción estandarizada con vectores de prueba oficiales.
- **Verificación:** KAT de RFC 9180 A.1.1 (X25519) y A.3.1 (P-256) en `tests/kat/test_rfc_vectors.py`,
  más RFC 7748 §5.2 (X25519) y RFC 8032 §7.1 (Ed25519, tests 1–3). `DhKem.encapsulate_derand` existe
  solo para inyectar la clave efímera del vector.
- **Consecuencias:** `info.id` sigue siendo `x25519`/`ecdh-p256`, pero el secreto no coincide con un
  DH crudo. Las firmas ECDSA usan codificación `r||s` fija de 64 B (no DER) para tener tamaño
  constante en métricas y protocolo.
