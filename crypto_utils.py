# crypto_utils.py
"""
Utilidades criptográficas para implementar un sistema híbrido RSA + AES

TEORÍA BASE:
============

1. CRIPTOGRAFÍA ASIMÉTRICA (RSA):
   - Usa un par de claves: pública (para cifrar) y privada (para descifrar)
   - Ventaja: No necesita intercambio previo de claves secretas
   - Desventaja: Lento para grandes cantidades de datos
   - Uso: Intercambio seguro de claves simétricas

2. CRIPTOGRAFÍA SIMÉTRICA (AES):
   - Usa la misma clave para cifrar y descifrar
   - Ventaja: Muy rápido para grandes cantidades de datos
   - Desventaja: Requiere intercambio seguro de la clave
   - Uso: Cifrado de mensajes largos

3. SISTEMA HÍBRIDO:
   - Se usa RSA para intercambiar de forma segura una clave AES
   - Se usa AES para cifrar los mensajes reales
   - Combina la seguridad de RSA con la velocidad de AES

LIBRERÍAS UTILIZADAS:
====================
- pycryptodome: Biblioteca de criptografía moderna y segura
- RSA: Implementación del algoritmo Rivest-Shamir-Adleman
- PKCS1_OAEP: Padding seguro para RSA (evita ataques)
- AES: Advanced Encryption Standard (cifrado simétrico)
- base64: Codificación para convertir bytes a texto transmisible
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
import base64

# =====================================================
# FUNCIONES RSA (CRIPTOGRAFÍA ASIMÉTRICA)
# =====================================================

def generate_rsa_keys():
    """
    Genera un par de claves RSA (pública y privada)
    
    TEORÍA RSA:
    -----------
    - Basado en la dificultad de factorizar números grandes
    - Tamaño 2048 bits = nivel de seguridad actual recomendado
    - Clave pública: se puede compartir libremente
    - Clave privada: debe mantenerse en secreto absoluto
    
    Returns:
        tuple: (private_key_bytes, public_key_bytes)
        
    Ejemplo de uso:
        private_key, public_key = generate_rsa_keys()
        # Enviar public_key al otro extremo
        # Guardar private_key de forma segura
    """
    key = RSA.generate(2048)  # Genera par de claves de 2048 bits
    private_key = key.export_key()  # Exporta clave privada en formato PEM
    public_key = key.publickey().export_key()  # Exporta solo la parte pública
    return private_key, public_key

def rsa_encrypt(public_key_pem, message: bytes) -> bytes:
    """
    Cifra un mensaje usando la clave pública RSA
    
    ALGORITMO:
    ----------
    1. Importa la clave pública desde formato PEM
    2. Usa PKCS1_OAEP padding (más seguro que padding básico)
    3. Cifra el mensaje (máximo ~214 bytes para RSA-2048)
    
    Args:
        public_key_pem: Clave pública en formato PEM (bytes)
        message: Mensaje a cifrar (máximo 214 bytes)
        
    Returns:
        bytes: Mensaje cifrado
        
    Nota: RSA solo puede cifrar mensajes pequeños.
          Para mensajes grandes, usar primero AES.
    """
    public_key = RSA.import_key(public_key_pem)  # Importa clave desde PEM
    cipher = PKCS1_OAEP.new(public_key)  # Crea objeto cifrador con padding seguro
    return cipher.encrypt(message)  # Cifra el mensaje

def rsa_decrypt(private_key_pem, ciphertext: bytes) -> bytes:
    """
    Descifra un mensaje usando la clave privada RSA
    
    Args:
        private_key_pem: Clave privada en formato PEM (bytes)
        ciphertext: Mensaje cifrado a descifrar
        
    Returns:
        bytes: Mensaje original descifrado
        
    Raises:
        ValueError: Si la clave es incorrecta o el mensaje está corrupto
    """
    private_key = RSA.import_key(private_key_pem)  # Importa clave privada
    cipher = PKCS1_OAEP.new(private_key)  # Crea objeto descifrador
    return cipher.decrypt(ciphertext)  # Descifra el mensaje

# =====================================================
# FUNCIONES AES (CRIPTOGRAFÍA SIMÉTRICA)
# =====================================================

def aes_encrypt(aes_key: bytes, plaintext) -> str:
    """
    Cifra un mensaje usando AES en modo EAX
    
    TEORÍA AES:
    -----------
    - Advanced Encryption Standard, estándar actual de cifrado simétrico
    - Modo EAX: Proporciona tanto confidencialidad como autenticación
    - Nonce: Número usado una sola vez, evita ataques de repetición
    - Tag: Código de autenticación, detecta modificaciones
    
    ESTRUCTURA DEL RESULTADO:
    ------------------------
    [16 bytes nonce][16 bytes tag][N bytes mensaje cifrado]
    Todo codificado en base64 para transmisión segura
    
    Args:
        aes_key: Clave AES de 16, 24 o 32 bytes (AES-128/192/256)
        plaintext: Mensaje a cifrar (string o bytes)
        
    Returns:
        str: Mensaje cifrado codificado en base64
        
    Ejemplo:
        key = get_random_bytes(32)  # Clave AES-256
        encrypted = aes_encrypt(key, "Mensaje secreto")
        # Resultado: "base64encodeddata=="
    """
    # ✅ CORRECCIÓN: Definir 'data' correctamente en todos los casos
    if isinstance(plaintext, str):
        data = plaintext.encode('utf-8')
    elif isinstance(plaintext, bytes):
        data = plaintext
    else:
        raise TypeError(f"plaintext debe ser str o bytes, no {type(plaintext)}")

    cipher = AES.new(aes_key, AES.MODE_EAX)  # Crea cifrador AES en modo EAX
    ciphertext, tag = cipher.encrypt_and_digest(data)
    # encrypt_and_digest: cifra Y genera tag de autenticación
    
    # Combina: nonce + tag + mensaje_cifrado
    result = cipher.nonce + tag + ciphertext
    # Codifica en base64 para transmisión como texto
    return base64.b64encode(result).decode('utf-8')

def aes_decrypt(aes_key: bytes, encoded: str) -> str:
    """
    Descifra un mensaje AES previamente cifrado con aes_encrypt()
    
    PROCESO:
    --------
    1. Decodifica de base64 a bytes
    2. Separa nonce (16), tag (16) y mensaje cifrado
    3. Recrea el cifrador con el mismo nonce
    4. Descifra y verifica integridad simultáneamente
    
    Args:
        aes_key: La misma clave usada para cifrar
        encoded: Mensaje cifrado en base64
        
    Returns:
        str: Mensaje original descifrado
        
    Raises:
        ValueError: Si la clave es incorrecta o el mensaje fue modificado
        
    Seguridad:
        - decrypt_and_verify verifica automáticamente el tag
        - Si el mensaje fue alterado, lanza excepción
        - Garantiza confidencialidad E integridad
    """
    raw = base64.b64decode(encoded.encode('utf-8'))  # Decodifica de base64
    
    # Separa los componentes: nonce (16) + tag (16) + mensaje_cifrado (resto)
    nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]
    
    # Recrea cifrador con el mismo nonce usado para cifrar
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    
    # Descifra Y verifica integridad en una sola operación
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode('utf-8')

# =====================================================
# FUNCIONES DE UTILIDAD
# =====================================================

def generate_aes_key(key_size: int = 32) -> bytes:
    """
    Genera una clave AES aleatoria criptográficamente segura
    
    Args:
        key_size: Tamaño en bytes (16=AES-128, 24=AES-192, 32=AES-256)
        
    Returns:
        bytes: Clave AES aleatoria
    """
    return get_random_bytes(key_size)

def demo_hybrid_crypto():
    """
    Demostración del sistema criptográfico híbrido RSA + AES
    
    FLUJO TÍPICO:
    1. Alice genera par RSA y envía clave pública a Bob
    2. Bob genera clave AES aleatoria
    3. Bob cifra la clave AES con la clave pública de Alice (RSA)
    4. Bob cifra su mensaje con la clave AES
    5. Bob envía: [clave_AES_cifrada_RSA] + [mensaje_cifrado_AES]
    6. Alice descifra la clave AES con su clave privada RSA
    7. Alice descifra el mensaje con la clave AES recuperada
    """
    print("=== DEMOSTRACIÓN CRIPTOGRAFÍA HÍBRIDA ===\n")
    
    # 1. Alice genera su par de claves RSA
    print("1. Alice genera claves RSA...")
    alice_private, alice_public = generate_rsa_keys()
    print(f"   Clave pública generada: {len(alice_public)} bytes")
    
    # 2. Bob genera clave AES para este mensaje
    print("\n2. Bob genera clave AES aleatoria...")
    aes_key = generate_aes_key(32)  # AES-256
    print(f"   Clave AES: {aes_key.hex()}")
    
    # 3. Bob cifra la clave AES con la clave pública de Alice
    print("\n3. Bob cifra la clave AES con RSA...")
    encrypted_aes_key = rsa_encrypt(alice_public, aes_key)
    print(f"   Clave AES cifrada: {len(encrypted_aes_key)} bytes")
    
    # 4. Bob cifra su mensaje con AES
    mensaje = "Este es un mensaje ultra secreto con criptografía híbrida! 🔐"
    print(f"\n4. Bob cifra mensaje: '{mensaje}'")
    encrypted_message = aes_encrypt(aes_key, mensaje)
    print(f"   Mensaje cifrado: {encrypted_message[:50]}...")
    
    # 5. Transmisión (Bob envía ambos cifrados a Alice)
    print("\n5. Transmisión segura a Alice...")
    
    # 6. Alice descifra la clave AES
    print("\n6. Alice descifra la clave AES...")
    recovered_aes_key = rsa_decrypt(alice_private, encrypted_aes_key)
    print(f"   Clave AES recuperada: {recovered_aes_key.hex()}")
    print(f"   ¿Claves coinciden? {aes_key == recovered_aes_key}")
    
    # 7. Alice descifra el mensaje
    print("\n7. Alice descifra el mensaje...")
    decrypted_message = aes_decrypt(recovered_aes_key, encrypted_message)
    print(f"   Mensaje descifrado: '{decrypted_message}'")
    print(f"   ¿Mensajes coinciden? {mensaje == decrypted_message}")
    
    print("\n=== ¡COMUNICACIÓN SEGURA EXITOSA! ===")

if __name__ == "__main__":
    # Ejecutar demostración si se ejecuta directamente
    demo_hybrid_crypto()
