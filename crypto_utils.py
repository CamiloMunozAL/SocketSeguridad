# crypto_utils.py
"""
🔐 SISTEMA CRIPTOGRÁFICO HÍBRIDO RSA + AES
============================================

FLUJO REAL:
1. Servidor crea caja fuerte (par RSA) y publica la dirección
2. Cliente genera llave especial (clave AES)
3. Cliente mete su llave en la caja fuerte (cifra AES con RSA)
4. Envía la caja fuerte al servidor
5. Servidor abre la caja con su llave maestra (descifra con RSA)
6. Ahora ambos usan la llave especial para hablar en secreto (AES)
"""

from Crypto.PublicKey import RSA           #  Generación de claves asimétricas
from Crypto.Cipher import PKCS1_OAEP, AES #  Algoritmos de cifrado
from Crypto.Random import get_random_bytes #  Generador de números aleatorios seguros
import base64                             #  Codificador de bytes a texto

# =====================================================
# CRIPTOGRAFÍA ASIMÉTRICA (RSA)
# =====================================================

def generate_rsa_keys():
    """
    
    ¿QUÉ HACE?
    ----------
    Crea un par de claves matemáticamente relacionadas:
    - 🔑 CLAVE PRIVADA: Solo el dueño la conoce (NUNCA compartir)
    - 🌐 CLAVE PÚBLICA: Se puede dar a cualquiera
    
    Returns:
        tuple: (clave_privada_bytes, clave_publica_bytes)
    """
    # 🎲 Genera par de claves de 2048 bits 
    key = RSA.generate(2048)
    
    # 📤 Exporta en formato PEM (texto legible estándar)
    private_key = key.export_key()          # Solo para el dueño
    public_key = key.publickey().export_key() # Para compartir
    
    return private_key, public_key

def rsa_encrypt(public_key_pem, message: bytes) -> bytes:
    """
    CIFRADOR RSA CON CLAVE PÚBLICA
    =================================
    
    ¿QUÉ HACE?
    ----------
    Toma un mensaje pequeño y lo convierte en "ruido digital"
    que solo puede descifrar quien tenga la clave privada.
    
    ¿QUÉ ES PKCS1_OAEP?
    -------------------
    PKCS1_OAEP es un "PADDING" (relleno de seguridad):
    
    SIN PADDING (INSEGURO):
    mensaje = "HOLA" → cifrado = "X8k9"
    mensaje = "HOLA" → cifrado = "X8k9" ← ¡SIEMPRE IGUAL! 😱
    
    CON PADDING (SEGURO):
    mensaje = "HOLA" → padding → "HOLA+ruido_aleatorio" → cifrado = "A7mK"
    mensaje = "HOLA" → padding → "HOLA+otro_ruido" → cifrado = "P2nW" ← ¡DIFERENTE! ✅
    
    LIMITACIONES RSA:
    ----------------
    - Solo puede cifrar ~214 bytes (para RSA-2048)
    - ¿Mensaje más largo? Usar AES primero
    
    Args:
        public_key_pem: Clave pública en formato PEM
        message: Datos a cifrar (máximo 214 bytes)
        
    Returns:
        bytes: Mensaje cifrado (256 bytes para RSA-2048)
    """
    # 📥 Importa la clave desde formato texto
    public_key = RSA.import_key(public_key_pem)
    
    # 🛡️ Crea cifrador con padding seguro OAEP
    cipher = PKCS1_OAEP.new(public_key)
    
    # 🔒 Cifra el mensaje
    return cipher.encrypt(message)

def rsa_decrypt(private_key_pem, ciphertext: bytes) -> bytes:
    """
    DESCIFRADOR RSA CON CLAVE PRIVADA
    ====================================
    
    ¿QUÉ HACE?
    ----------
    Toma el "ruido digital" y lo convierte de vuelta al mensaje original.
    Solo funciona si tienes la clave privada correcta.
    
    Args:
        private_key_pem: Tu clave privada secreta
        ciphertext: Mensaje cifrado a descifrar
        
    Returns:
        bytes: Mensaje original descifrado
        
    Raises:
        ValueError: Si la clave es incorrecta o datos corruptos
    """
    # Importa tu clave privada secreta
    private_key = RSA.import_key(private_key_pem)
    
    # Crea descifrador con el mismo padding
    cipher = PKCS1_OAEP.new(private_key)
    
    # Descifra el mensaje
    return cipher.decrypt(ciphertext)

# =====================================================
# CRIPTOGRAFÍA SIMÉTRICA (AES)
# =====================================================

def aes_encrypt(aes_key: bytes, plaintext) -> str:
    """
    CIFRADOR AES SÚPER RÁPIDO
    ============================
    
    ¿QUÉ ES EAX MODE?
    -----------------
    EAX = Encrypt-then-Authenticate-then-Translate
    
    CIFRADO SIMPLE (INSEGURO):
    mensaje → cifrado → enviar
        Problema: Atacante puede modificar cifrado sin que lo notes
    
    CIFRADO + AUTENTICACIÓN (SEGURO):
    mensaje → cifrado + firma_digital → enviar
        Ventaja: Detecta cualquier modificación
    
    COMPONENTES DEL RESULTADO:
    -------------------------
    [NONCE: 16 bytes] + [TAG: 16 bytes] + [MENSAJE_CIFRADO: N bytes]
    
    - NONCE: "Number used ONCE" = Evita ataques de repetición
    - TAG: "Firma digital" = Detecta modificaciones
    - MENSAJE_CIFRADO: Tu mensaje protegido
    
    Args:
        aes_key: Clave secreta (16=AES-128, 32=AES-256 bytes)
        plaintext: Mensaje a proteger (string o bytes)
        
    Returns:
        str: Mensaje protegido en base64 (transmisible como texto)
    """
    #  Convierte entrada a bytes (formato que AES entiende)
    if isinstance(plaintext, str):
        data = plaintext.encode('utf-8')  # "Hola" → [72, 111, 108, 97]
    elif isinstance(plaintext, bytes):
        data = plaintext                  # Ya está en formato correcto
    else:
        raise TypeError(f"Solo acepto texto o bytes, no {type(plaintext)}")

    # 🎲 Crea cifrador AES con nonce aleatorio único
    cipher = AES.new(aes_key, AES.MODE_EAX)
    
    # ⚡ Cifra Y genera firma en una operación atómica
    ciphertext, tag = cipher.encrypt_and_digest(data)
    
    # 📦 Empaqueta: nonce + tag + mensaje_cifrado
    result = cipher.nonce + tag + ciphertext
    
    # 📝 Codifica en base64 para envío seguro como texto
    return base64.b64encode(result).decode('utf-8')

def aes_decrypt(aes_key: bytes, encoded: str) -> str:
    """
    DESCIFRADOR AES CON VERIFICACIÓN DE INTEGRIDAD
    =================================================
    
    ¿QUÉ HACE?
    ----------
    1. Recibe el "paquete seguro" en base64
    2. Lo desempaqueta en sus componentes
    3. Verifica que nadie lo haya modificado
    4. Descifra el mensaje original
    5. Retorna texto legible o explota si hay problemas
    
    Args:
        aes_key: La MISMA clave usada para cifrar
        encoded: Paquete cifrado en base64
        
    Returns:
        str: Mensaje original descifrado
        
    Raises:
        ValueError: Si CUALQUIER cosa está mal
    """
    # 📝 Decodifica de base64 a bytes crudos
    raw = base64.b64decode(encoded.encode('utf-8'))
    
    # 📦 Desempaqueta los componentes
    nonce = raw[:16]      # Primeros 16 bytes
    tag = raw[16:32]      # Siguientes 16 bytes
    ciphertext = raw[32:] # Todo lo demás
    
    # 🔄 Recrea el MISMO cifrador usado para cifrar
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    
    # 🔓🔍 Descifra Y verifica integridad simultáneamente
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    
    # 🔄 Convierte bytes de vuelta a texto legible
    return plaintext.decode('utf-8')

# =====================================================
# 🛠️ UTILIDADES Y HERRAMIENTAS
# =====================================================

def generate_aes_key(key_size: int = 32) -> bytes:
    """
    GENERADOR DE CLAVES AES 
    ========================================
    
    ¿QUÉ HACE?
    ----------
    Genera una clave completamente aleatoria usando el generador
    criptográfico del sistema operativo (usa ruido del hardware).
    
    TAMAÑOS DE CLAVE:
    ----------------
    - 16 bytes (128 bits) = AES-128 → Rápido, seguro para mayoría de usos
    - 24 bytes (192 bits) = AES-192 → Balance velocidad/seguridad
    - 32 bytes (256 bits) = AES-256 → Máxima seguridad, usado por NSA
    
    Args:
        key_size: Tamaño en bytes (16, 24, o 32 recomendados)
        
    Returns:
        bytes: Clave aleatoria criptográficamente segura
    """
    return get_random_bytes(key_size)

