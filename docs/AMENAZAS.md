# Modelo de amenazas (borrador, se completa en M10)

Este documento recoge las amenazas y limitaciones conocidas del proyecto. Se amplía en M10; por ahora
solo contiene lo identificado durante el desarrollo.

## T-01 — Clonación o restauración del estado de sesión (reutilización de nonce)

- **Amenaza:** si el estado de una `SecureSession` (clave y contador del emisor) se copia, se
  restaura desde una instantánea o se bifurca (por ejemplo una copia de una VM, o un volcado de
  memoria que se reinyecta), dos instancias enviarían mensajes distintos con el **mismo** par
  (clave, nonce). En AES-GCM y ChaCha20-Poly1305 eso es catastrófico (ver ADR-011): se filtra la
  relación entre textos en claro y se puede falsificar cualquier mensaje.
- **Detección:** el emisor no puede detectarlo; el receptor sí ve la repetición (`NonceReuse`) solo si
  recibe ambas copias en la misma sesión.
- **Mitigación en este proyecto:** las claves de sesión son **efímeras por handshake** (derivadas de un
  KEM nuevo en cada conexión y ligadas al hash de la transcripción) y el estado de la sesión **nunca
  se persiste**: no hay serialización ni reanudación de sesiones, de modo que no existe una
  instantánea legítima que restaurar. Al agotarse el contador (`NonceExhausted`) o reiniciar el
  proceso, se hace un handshake nuevo con claves nuevas.
- **Riesgo residual:** copias del proceso en memoria (snapshots de VM, *fork* del intérprete tras
  establecer la sesión). Fuera de alcance; se documenta como limitación.
