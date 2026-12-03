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

## ADR-006 — ML-KEM: rechazo implícito (Fujisaki–Okamoto) en `decapsulate`

- **Estado:** aceptada (M3).
- **Contexto:** ML-KEM obtiene seguridad IND-CCA2 a partir de un esquema de cifrado de clave pública
  solo IND-CPA mediante una variante de la transformación de Fujisaki–Okamoto (FO). Al decapsular,
  el receptor *re-cifra* el mensaje recuperado y compara con el ciphertext recibido. Si no coinciden
  (ciphertext alterado) hay dos opciones: devolver un error (rechazo explícito) o devolver un secreto
  pseudoaleatorio.
- **Decisión:** FIPS 203 exige el **rechazo implícito**: en el fallo devuelve
  `K̄ = J(z ‖ c)` (SHAKE256 sobre el valor secreto `z` de la clave y el ciphertext). Nuestra capa no
  lo "arregla": `decapsulate` **no lanza excepción** para un ciphertext de longitud correcta pero
  alterado; devuelve un secreto distinto y determinista para el mismo `(sk, ct)`. Solo longitudes
  incorrectas (error de formato, no de criptografía) lanzan `InvalidCiphertextError`.
- **Por qué:** un error observable (o una diferencia de tiempo) actúa como *oráculo de
  descifrado* — el atacante sabe si su ciphertext modificado fue aceptado y puede ir deduciendo
  información de la clave secreta (ataques de ciphertext elegido). Con rechazo implícito, el
  atacante ve siempre "un secreto"; el fallo solo aparece más tarde (la clave de sesión no coincide
  y el AEAD o el Finished falla), sin revelar nada del paso interno. `z` hace que el secreto de
  rechazo dependa de la clave: dos claves distintas dan secretos distintos para el mismo ciphertext.
- **Consecuencias:** el protocolo (M7) no debe confiar en que `decapsulate` falle: la autenticidad se
  comprueba con el mensaje `Finished`/AEAD. Tests: `TestMlKem.test_implicit_rejection` y
  `test_rejection_secret_depends_on_secret_key`. Nota: los KEM clásicos DHKEM (ADR-005) son distintos:
  un punto inválido sí se rechaza con error porque no hay re-cifrado que comparar.

## ADR-007 — ML-DSA: firmas hedged, sin KAT de sigGen, y contexto FIPS 204 en la interfaz

- **Estado:** aceptada (M3).
- **Firmas hedged:** `cryptography` firma ML-DSA en modo *hedged* (FIPS 204 por defecto): el nonce
  `rnd` es aleatorio de 256 bits y se mezcla con la clave y el mensaje, de modo que dos firmas del
  mismo mensaje difieren (verificado en `test_signing_is_hedged`). Esto protege frente a fallos del
  RNG y a ataques de fallos (fault attacks) de la variante determinista. Consecuencia: no se puede
  fijar `rnd` desde pyca, así que **no existe KAT de sigGen**. Usamos los vectores ACVP de **keyGen**
  (semilla → clave pública) y **sigVer** (modo puro externo con contexto, y modo `externalMu`), que
  sí son deterministas; ver `tests/kat/test_acvp.py`.
- **Contexto (string de contexto de FIPS 204):** pyca lo soporta (`sign(data, context)`,
  `verify(sig, data, context)`, máx. 255 bytes). Se expone como parámetro opcional **solo con nombre**
  `context: bytes = b""` en `Signature.sign/verify`, y `AlgorithmInfo.supports_context` indica
  soporte. Sirve para separación de dominios (una firma de "login" no vale como "transferencia").
- **Compatibilidad con los clásicos:** Ed25519/ECDSA/RSA aceptan el parámetro pero, si el contexto no
  está vacío, lanzan `ContextError`. Ignorarlo en silencio quitaría la separación de dominios sin que
  el llamador lo note; fallar es más seguro. El código que no usa contexto no cambia.
- **Fuera de alcance:** HashML-DSA (prehash) no está en pyca; no se expone.

## ADR-008 — Backend liboqs opcional: carga perezosa y formato de claves distinto

- **Estado:** aceptada (M3).
- **Decisión:** `oqs_backend.py` importa `oqs` solo si está instalado, captura cualquier fallo de
  carga y se registra únicamente cuando funciona (ML-KEM-512 y SLH-DSA-SHA2-128s). Los tests usan
  `skipif` y se ejecutan en Docker (`--build-arg WITH_OQS=1`).
- **Diferencia de formato:** liboqs usa la clave de decapsulación *expandida* de ML-KEM (p. ej.
  1632 B en ML-KEM-512) y no la semilla de 64 B de pyca. Por eso los vectores ACVP de decapsulación
  (que traen `dk` expandida) se ejecutan contra liboqs, y los tests de validación cruzada
  intercambian solo claves públicas y ciphertexts, que sí son idénticos entre backends.

## ADR-009 — KEM híbrido X25519 + ML-KEM-768 con combinador HKDF-SHA256

- **Estado:** aceptada (M4).
- **Contexto:** durante la transición queremos protegernos del "harvest now, decrypt later" sin
  depender solo de una primitiva joven (ML-KEM tiene años de análisis, no décadas), ni solo de una
  vulnerable a Shor (X25519). Un híbrido es seguro mientras *al menos uno* de los dos componentes lo sea.
- **Decisión:** `x25519+ml-kem-768` (componentes: DHKEM(X25519) de ADR-005 y ML-KEM-768 de ADR-002):

  ```
  K = HKDF-SHA256( salt = "pqc-agility-lab/hybrid-kem/v1",
                   IKM  = ss_x25519 ‖ ss_mlkem,
                   info = lp(alg_id) ‖ lp(ct_x25519) ‖ lp(ct_mlkem) ‖ lp(pk_x25519) ‖ lp(pk_mlkem),
                   L    = 32 )          lp(x) = longitud (4 B big-endian) ‖ x
  ```

  Formatos: `pk = pk_x ‖ pk_pq` (1216 B), `ct = ct_x ‖ ct_pq` (1120 B), `sk = sk_x ‖ sk_pq ‖ pk`
  (la clave pública se guarda en la clave secreta para ligarla en `decapsulate` sin recalcularla).
- **Justificación:**
  1. *Combinador, no solo concatenación:* concatenar los secretos y usarlos tal cual es seguro solo
     si ambos componentes son IND-CCA y los ciphertexts se ligan; aquí se pasan por HKDF con ambos
     ciphertexts en `info`, que es la forma de combinador que sigue la literatura de combinadores de
     KEM (Giacon–Heuer–Poettering) y los borradores del IETF (`draft-ietf-tls-hybrid-design`,
     `draft-ietf-tls-ecdhe-mlkem`).
  2. *Ligar ciphertexts y claves públicas:* evita ataques de "mix-and-match" (empalmar la mitad de
     una encapsulación con la mitad de otra; test `test_mix_and_match_components_rejected`) y liga la
     clave al destinatario concreto. Cambiar cualquier entrada cambia la clave
     (`test_every_input_is_bound`).
  3. *Codificación sin ambigüedad:* prefijos de longitud en `info` (`test_length_prefixing...`).
  4. *Separación de dominios:* `salt` fijo con versión, e identificador del algoritmo en `info`.
  5. *Propiedad híbrida verificada:* con un componente "roto" (secreto público y constante), la
     clave sigue siendo impredecible gracias al otro (`test_secure_if_one_component_is_broken`).
- **Diferencias con otras construcciones (y por qué):** TLS `X25519MLKEM768` concatena
  `ss_mlkem ‖ ss_x25519` (ML-KEM primero) y alimenta el key schedule de TLS 1.3, sin hash propio;
  X-Wing usa SHA3-256 con un combinador a medida y X25519 reducido a un KEM "sin ct propio" porque
  prueba que se puede omitir `ct_mlkem`/`pk_mlkem`. Aquí se pidió HKDF-SHA256 y se incluye *todo*
  (más simple de justificar y auditar, a costa de unos bytes más de `info`). **No es compatible a
  nivel de cable con esas construcciones**; es una construcción didáctica con el mismo objetivo.
- **Rechazo implícito:** el componente ML-KEM nunca lanza ante un ciphertext alterado (ADR-006) y el
  híbrido tampoco: devuelve otra clave. Solo falla con longitudes incorrectas o con un punto X25519
  de orden bajo, propiedades públicas del ciphertext (no dependen de la clave secreta; no es un oráculo).
- **Consecuencias:** tamaños mayores que X25519 solo (pk 1216 B vs 32 B, ct 1120 B vs 32 B), que se
  medirán en M9. `quantum_vulnerable=False` porque la seguridad cuántica la aporta ML-KEM.

## ADR-010 — Política criptográfica en YAML: lista de permitidos ordenada, deprecados y prohibidos

- **Estado:** aceptada (M5).
- **Contexto:** la agilidad criptográfica exige cambiar de algoritmo *sin tocar el código* de la
  aplicación, y que un algoritmo prohibido falle de forma clara, no silenciosa.
- **Decisión:**
  1. **Un archivo YAML por política** (`config/policies/{classical,pqc,hybrid,hybrid-strict}.yaml`) con secciones
     `key_exchange`, `signature` y `aead`; cada una con `default`, `allowed`, `deprecated` y `forbidden`.
  2. **Semántica de lista blanca:** lo que no aparece no está permitido (error distinto al de
     "prohibido": `not in its allow-list`).
  3. **El orden de `allowed` es la preferencia** (la más fuerte primero), no un cálculo derivado de
     `nist_level`. Razón: el orden explícito es auditable y refleja decisiones que el nivel no capta
     (p. ej. preferir un híbrido de nivel 3 a ML-KEM-1024 solo, por la transición). Para no perder la
     red de seguridad, al cargar se emite una `PolicyOrderWarning` (no un error) si un algoritmo de
     menor `nist_level` se prefiere a uno de mayor nivel para el mismo propósito. Los algoritmos
     clásicos (sin nivel) no se comparan.
  4. **Deprecados:** por defecto (`on_deprecated: warn`) se pueden usar, con `DeprecatedAlgorithmWarning` y
     un log `WARNING`; con `on_deprecated: deny` se tratan como prohibidos (política estricta).
  5. **Negociación dirigida por la política:** gana el primer algoritmo *allowed* de la política que el
     par ofrezca (el orden del par se ignora); un *deprecated* solo se elige si la intersección no
     contiene ningún *allowed* y nunca en modo `deny`; si no hay nada aceptable se lanza
     `NoCommonAlgorithmError` (subclase de `PolicyViolation`) con lo ofrecido y lo aceptado. Así un
     atacante que elimine los algoritmos fuertes de la oferta solo consigue un fallo o, como mucho,
     el fallback explícitamente deprecado (que la política puede cerrar con `deny`).
  6. **`PolicyEnforcedRegistry`** es la única vía que usa el código de aplicación
     (`default_kem()`, `default_sig()`, `get_*`, `negotiate_*`, `supported()`); aplica `enforce` antes de
     devolver nada. Los módulos de `algorithms/` no se importan desde la aplicación.
  7. **Validación al cargar:** estructura, tipos, duplicados, solapamientos entre listas, `default` ∈
     `allowed`, y coherencia con el registro (un `ed25519` bajo `key_exchange` es un error; un id no
     registrado, p. ej. por falta de liboqs, es solo una advertencia).
  8. **Nombre del modo:** el interruptor de nivel superior se llama `on_deprecated` (no `deprecated`)
     para no confundirlo con la lista `deprecated` de cada sección.
- **Consecuencias:** `hybrid-strict.yaml` es idéntica a `hybrid.yaml` salvo `on_deprecated: deny`: un
  cliente legacy se acepta con advertencia en `hybrid` y se rechaza en `hybrid-strict` (demo de M7).
  La política que se envía en `config/policies/hybrid.yaml` mantiene un fallback
  clásico deprecado para pares antiguos; `pqc.yaml` lo prohíbe (sin degradación posible). El piloto
  (M7) anunciará `supported()` y aplicará la política también al algoritmo que elija el otro extremo.

## ADR-011 — Capa simétrica: AEAD, nonces por contador y claves direccionales

- **Estado:** aceptada (M6).
- **Contexto:** tras el intercambio de claves (clásico, PQ o híbrido) el canal se protege con cifrado
  autenticado. Dos riesgos dominan: reutilizar un nonce y confiar en que "256 bits" proteja igual
  frente a un adversario cuántico.
- **Decisión:**
  1. **AEAD seleccionable por política** (`aead` en el YAML): `aes-256-gcm` (SP 800-38D) y
     `chacha20-poly1305` (RFC 8439), ambos con clave de 256 bits, nonce de 96 bits y etiqueta de
     128 bits, vía `cryptography`. Los ids se validan al cargar la política (id desconocido = error).
  2. **Claves direccionales:** el secreto del KEM nunca se usa como clave. Con HKDF-SHA256 (salt
     `pqc-agility-lab/session/v1`) se derivan, con etiquetas distintas (`c2s key`, `s2c key`,
     `c2s iv`, `s2c iv`), una clave y un prefijo de nonce por sentido; `info` incluye el id del AEAD y
     un `context` (en M7, el hash de la transcripción). Así cada sentido tiene su propio contador
     desde 0 sin colisión de (clave, nonce), y un atacante no puede reflejar un mensaje de un sentido
     al otro (el test `test_a_direction_cannot_open_its_own_frames` lo comprueba).
  3. **Nonce = prefijo de 32 bits ‖ contador de 64 bits.** El emisor solo avanza el contador y lanza
     `NonceExhausted` al llegar al límite (nunca da la vuelta). El receptor acepta solo contadores
     estrictamente crecientes y lanza `NonceReuse` ante repetición o desorden; el contador solo avanza
     tras autenticar la trama, de modo que una trama falsa no "quema" un contador legítimo. Por
     defecto la sesión es *ordenada* (pensada para TCP): exige contadores consecutivos y un salto lanza
     `RecordGap`, porque un atacante activo podría eliminar registros sin que nada falle (añadido en
     M7c al escribir los tests de ataque; `ordered=False` da la tolerancia a huecos de DTLS/QUIC). El
     contador viaja en claro en la trama (8 B), que cuesta 24 B por registro (8 + 16 de etiqueta) y
     da protección contra *replay*.
  4. **Fallos de descifrado indistinguibles:** toda falla de autenticación es `DecryptionError`.
- **Por qué reutilizar un nonce en GCM es catastrófico:**
  - GCM cifra con CTR: `C = P ⊕ KS(clave, nonce)`. Con el mismo (clave, nonce), `C1 ⊕ C2 = P1 ⊕ P2`:
    el keystream se cancela y se filtra la relación entre textos en claro (un test lo demuestra).
  - Peor aún, la autenticación es GHASH, un polinomio sobre GF(2^128) con clave `H = E_K(0)`. Dos
    etiquetas con el mismo nonce comparten la máscara `E_K(nonce‖1)`; al sumarlas queda un polinomio
    en `H` cuyas raíces se pueden factorizar, y se recupera `H` (el ataque "forbidden attack" de
    Joux). Con `H` el atacante **falsifica etiquetas para cualquier mensaje**: se pierde la
    integridad de toda la sesión, no solo la confidencialidad de dos mensajes.
  - ChaCha20-Poly1305 falla de forma análoga (la clave de un solo uso de Poly1305 se filtra). Por eso
    la disciplina de nonce es obligatoria y está en código, no en documentación.
  - Con nonces *aleatorios* de 96 bits la probabilidad de colisión limita a ~2^32 mensajes por clave
    (SP 800-38D); el contador determinista evita ese límite y hace imposible la colisión.
- **Por qué 256 bits siguen dando ~128 bits frente a Grover:** Grover acelera la búsqueda exhaustiva
  de la clave de `N = 2^k` a ~`√N = 2^(k/2)` evaluaciones, así que AES-256 pasa a ~2^128 (aún
  inalcanzable) y AES-128 a ~2^64. Además Grover no se paraleliza bien: las iteraciones son
  secuenciales, y la profundidad de circuito de AES lo encarece mucho más que esa cifra teórica. A
  diferencia de Shor (que rompe RSA/ECC por completo), Grover solo reduce a la mitad el exponente;
  por eso se duplica el tamaño de clave en vez de cambiar de primitiva. Por la misma razón el
  secreto compartido del KEM es de 256 bits y el HKDF usa SHA-256. Los datos concretos del NIST se
  citarán en `CONCEPTOS.md`, tras verificarlos en fuentes oficiales.
- **Contador explícito frente a implícito (comparación):**
  - TLS 1.3 usa un número de secuencia *implícito*: ambos extremos cuentan los registros y no viaja nada
    en la trama. Es posible porque TCP entrega los bytes en orden y sin pérdidas; un registro que falte
    o se reordene ya habría roto la conexión, y cualquier desincronización hace fallar la
    autenticación.
  - DTLS 1.3 y QUIC se ejecutan sobre UDP (pérdida, duplicación y reordenamiento son normales), así
    que el receptor necesita saber qué nonce se usó: DTLS incluye el número de época/secuencia en el
    registro y QUIC el número de paquete (truncado y protegido con una máscara), y ambos mantienen
    una ventana anti-*replay* en vez de exigir orden estricto.
  - Aquí el transporte es TCP, así que el contador implícito bastaría. Se mantiene el **explícito**
    por decisión de diseño: el receptor distingue "repetición/desorden" (`NonceReuse`) de "trama
    alterada" (`DecryptionError`) con un error claro, el formato de trama sirve tal cual sobre un
    transporte sin orden, y el coste (8 B por registro) es pequeño frente a la etiqueta de 16 B. Lo
    que se pierde frente a TLS 1.3 es ese ahorro y que el número de secuencia queda visible para un
    observador (no es secreto: solo cuenta mensajes).
- **Consecuencias:** 24 B de sobrecarga por trama; la sesión está limitada a 2^64 mensajes por sentido
  (configurable con `max_messages`) y exige re-negociar al agotarse. Un estado de sesión clonado o
  restaurado desde una copia reutilizaría contadores: el emisor no puede detectarlo (limitación
  documentada, a recoger en `AMENAZAS.md`).

## ADR-012 — Handshake del piloto: KEM efímero autenticado con firma y clave fijada (*pinned*)

- **Estado:** aceptada (M7b).
- **Contexto:** el piloto necesita mostrar agilidad criptográfica de extremo a extremo: negociar
  algoritmos por política, autenticar al servidor y derivar claves AEAD, con bytes y latencia medibles.
- **Decisión:**
  1. **TCP con `asyncio`** y tramas con prefijo de longitud (4 B, máximo 64 KiB, validado antes de leer
     el cuerpo; sin tramas vacías), no HTTP: el protocolo, los tamaños y el *framing* quedan a la vista.
     El código vive en `src/pqc_agility/pilot/` (importable y bajo mypy/cobertura), no en un `pilot/`
     suelto en la raíz como decía el plan inicial.
  2. **Mensajes** `ClientHello → ServerHello → ClientKey → Finished (C) → Finished (S)` con codificación
     binaria canónica y *parsing* estricto (sin bytes sobrantes, versión y tipos conocidos).
  3. **Negociación dirigida por la política del servidor** (ADR-010): el cliente ofrece lo que su
     política soporta (y solo firmas para las que tiene un *pin*); el servidor elige; el cliente
     **vuelve a comprobar** que lo elegido estaba en su oferta y lo permite su política.
  4. **Autenticación del servidor por clave fijada** (sin PKI): el cliente conoce de antemano la clave
     pública de firma del servidor (por algoritmo) y la compara con la de `ServerHello` *antes* de
     verificar la firma. Limitación: no hay revocación ni rotación; es el modelo de SSH
     `known_hosts`. El servidor **no** autentica al cliente.
  5. **KEM efímero:** el servidor genera un par KEM nuevo por conexión y lo firma; así el compromiso
     posterior de la clave de firma a largo plazo no revela las sesiones pasadas.
  6. **Protección frente a *downgrade*:** la firma cubre
     `etiqueta ‖ SHA-256(ClientHello) ‖ ServerHello sin firma`. Si un atacante altera la lista de
     algoritmos ofrecidos, el servidor firma el hash de *otro* `ClientHello` y la verificación del
     cliente (que usa el hash de lo que realmente envió) falla. La firma es la defensa; que el cliente
     revalide la elección es la segunda capa.
  7. **Confirmación de clave y vinculación a la transcripción:** `Finished` = HMAC-SHA-256 sobre el
     hash de la transcripción, con claves derivadas por HKDF del secreto del KEM con etiquetas
     distintas por sentido; el del servidor cubre también el `Finished` del cliente. Las claves AEAD
     (ADR-011) usan el hash completo como `context`. Con ML-KEM un `ClientKey` alterado no da error en
     la desencapsulación (rechazo implícito, ADR-006): se detecta aquí, en el `Finished`.
  8. **Alertas:** si el servidor rechaza el handshake envía `Alert` (texto) antes de cerrar; el
     cliente lo muestra como `HandshakeError`. Hay un *timeout* de handshake en ambos extremos.
- **Consecuencias:** el handshake cuesta 2 ida-y-vuelta (más el de TCP). El tamaño total pasa de unos
  cientos de bytes (clásico) a ~7,8 KB (PQC) y más con el híbrido: se mide en M7d y M9. No hay
  reanudación de sesión ni 0-RTT (ver T-01 en `AMENAZAS.md`). No es compatible con TLS.
