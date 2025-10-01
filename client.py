# Cliente de Chat básico

import socket
import struct
import threading
import pyotp
from common import SERVER_IP, SERVER_PORT
from crypto_utils import rsa_encrypt, generate_aes_key,aes_decrypt, aes_encrypt

#Clave compartida para OTP
SECRET = "JBSWY3DPEHPK3PXP"

def recv_exact(conn,n):
  """
  Lectura exactamente n bytes desde la conexión.
  """
  buf=b""
  while len(buf)<n:
    chunk=conn.recv(n-len(buf))
    if not chunk:
      raise ConnectionError("Conexión cerrada prematuramente")
    buf+=chunk
  return buf

class ChatClient:
  def __init__(self, server_ip=SERVER_IP, server_port=SERVER_PORT):
    self.server_ip=server_ip
    self.server_port=server_port
    self.socket=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.username=None
    self.stop_event=threading.Event()
    self.totp = pyotp.TOTP(SECRET)
    self.session_key=None

  def send_encrypted(self, message:str):
    if not self.session_key:
      print("[CLIENTE]:Clave de sesión no establecida, no se puede enviar mensaje cifrado")
      return
    enc_msg_b64=aes_encrypt(self.session_key, message)
    enc_msg_bytes=enc_msg_b64.encode('utf-8')
    #Enviar longitud + datos
    self.socket.sendall(struct.pack('>I',len(enc_msg_bytes)))
    self.socket.sendall(enc_msg_bytes)
  def start(self):
    self.socket.connect((self.server_ip, self.server_port))
    # 1. Enviar nombre de usuario
    self.username=input("Ingrese su nombre de usuario: ").strip()
    self.socket.sendall(self.username.encode('utf-8'))


    # 2. Solicitar y enviar OTP
    prompt = self.socket.recv(1024).decode('utf-8')
    if not prompt.startswith("OTP?"):
      print("[CLIENTE]:Respuesta inesperada del servidor",prompt)
      return
    otp_code = self.totp.now()
    print(f"[CLIENTE]:Generando OTP actual: {otp_code}")
    self.socket.sendall(str(otp_code).encode('utf-8'))

    # 3. Recibir public key 
    size_raw=recv_exact(self.socket,4)
    size=struct.unpack('>I',size_raw)[0]
    pub_key=recv_exact(self.socket,size)
    print(f"[CLIENTE]:Clave pública RSA recibida ({len(pub_key)} bytes)")

    # 4. Generar clave de sesión AES
    session_key = generate_aes_key(16)  # AES-128
    enc=rsa_encrypt(pub_key, session_key)
    #Enviar longitud + ciphertext
    self.socket.sendall(struct.pack('>I',len(enc)))
    self.socket.sendall(enc)

    # 5. Recibir confirmación de sesión
    resp=self.socket.recv(1024)
    if not resp:
      print("[CLIENTE]:Cliente sin respuesta del servidor")
      return
    if resp == b'SESSION_OK':
      self.session_key=session_key
      print("[CLIENTE]:Handshake OK, Session key establecida")
    else:
      print("[CLIENTE]:Error estableciendo clave de sesión. Respuesta del servidor:", resp)
      return

    #Inicio hilo de escucha
    # Hilo para recibir mensajes
    listener=threading.Thread(target=self.listen, daemon=True)
    listener.start()
    try:
      while not self.stop_event.is_set():
        message=input("")
        if not message:
          continue
        if message.lower() == "/exit":
          self.stop_event.set()
          break
        try:
          self.send_encrypted(message)
        except Exception as e:
          print(f"[CLIENTE]:Error enviando mensaje: {e}")
          break
    except KeyboardInterrupt:
      print("\n[CLIENTE]:Cliente detenido por el usuario")
    finally:
      self.socket.close()
      print("[CLIENTE]:Conexión cerrada")

  def listen(self):
    try:
      while not self.stop_event.is_set():
        #Leer longitud
        size_raw=recv_exact(self.socket,4)
        msg_size=struct.unpack('>I',size_raw)[0]

        #Leer mensaje cifrado
        enc_msg_bytes=recv_exact(self.socket,msg_size)
        #Descifrar y mostrar
        enc_msg_str=enc_msg_bytes.decode('utf-8')
        plain=aes_decrypt(self.session_key, enc_msg_str)
        print(f"\r{' '*50}\r{plain}")
        if not self.stop_event.is_set():
          print("-> ", end='', flush=True)
    except Exception as e:
      print(f"[CLIENTE]:Error recibiendo mensaje: {e}")
      self.stop_event.set()

if __name__ == "__main__":
  client=ChatClient()
  client.start()
    