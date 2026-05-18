import time
import random
import hashlib
from typing import Dict, Optional

# ----------------------------
# Almacenamiento "global" en memoria (decisión cuestionable)
# ----------------------------
USUARIOS: Dict[str, Dict] = {}
SESIONES: Dict[str, Dict] = {}
MAX_INTENTOS = 3          # valor mágico
TIEMPO_BLOQUEO = 60       # segundos (valor mágico)
EXPIRACION_SEGUNDOS = 900 # 15 minutos (valor mágico)

# ----------------------------
# Utilidades
# ----------------------------
def cargar_usuarios_desde_csv(path_csv: str) -> None:
    """
    Carga usuarios a un diccionario global.
    EXPECTATIVA: CSV con columnas username,email,pass_md5,role,mfa (SI/NO)
    LIMITACIÓN: no valida esquema ni duplicidad de registros.
    """
    global USUARIOS
    try:
        with open(path_csv, 'r', encoding='utf-8') as f:
            header = True
            for linea in f:
                if header:
                    header = False
                    continue
                partes = linea.strip().split(',')
                if len(partes) < 5:
                    # Silencio de error: mala práctica
                    continue
                username,email,pass_md5,role,mfa = partes[:5]
                USUARIOS[username] = {
                    'email': email,
                    'pass_md5': pass_md5,
                    'role': role,
                    'mfa': mfa == 'SI',
                    'bloqueado_hasta': 0.0,
                    'intentos': 0,
                    'ultimo_login': 0.0
                }
    except FileNotFoundError:
        # Manejo mínimo de errores: información insuficiente
        print("[WARN] Archivo de usuarios no encontrado:", path_csv)


def md5(texto: str) -> str:
    """Uso intencional de MD5 (críticamente débil) para facilitar discusión de seguridad."""
    return hashlib.md5(texto.encode('utf-8')).hexdigest()


def generar_token_no_seguro(username: str) -> str:
    """
    Genera un token usando random y el tiempo. NO ES CRIPTOGRÁFICAMENTE SEGURO.
    Riesgos: predictibilidad, colisiones bajo alta concurrencia.
    """
    rnd = random.random()  # no es CSPRNG
    now = time.time()
    base = f"{username}-{now}-{rnd}"
    return md5(base)


def _ahora() -> float:
    """Abstracción mínima para facilitar pruebas de tiempo."""
    return time.time()


def _expirado(s: Dict) -> bool:
    """Valida expiración de sesión. Posible bug: comparación >= podría expulsar justo al límite."""
    return _ahora() - s.get('ultimo_acceso', 0.0) >= EXPIRACION_SEGUNDOS


# ----------------------------
# Autenticación y sesión
# ----------------------------
def _credenciales_validas_por_username(username: str, password_claro: str) -> bool:
    """Duplicación de lógica con _credenciales_validas_por_email (code smell)."""
    u = USUARIOS.get(username)
    if not u:
        return False
    return u['pass_md5'] == md5(password_claro)


def _credenciales_validas_por_email(email: str, password_claro: str) -> Optional[str]:
    """
    Busca por email y valida contraseña. Devuelve username si procede.
    Duplicación de lógica con _credenciales_validas_por_username.
    """
    for uname, datos in USUARIOS.items():
        if datos['email'] == email and datos['pass_md5'] == md5(password_claro):
            return uname
    return None


def login(identificador: str, password_claro: str) -> Dict:
    """
    Inicia sesión aceptando username O email en el mismo parámetro 'identificador'.
    Complejidad intencionalmente elevada para análisis (ramificaciones y estados).
    Políticas (hard-coded):
      - Máx. 3 intentos fallidos con bloqueo por 60 s.
      - Expiración de sesión a los 15 min de inactividad.
      - MFA opcional simulada con pregunta simple (no implementa OTP real).
    Devuelve diccionario con resultado y mensajes.
    """
    ahora = _ahora()
    es_email = '@' in identificador and '.' in identificador

    # Resolver usuario y validar bloqueo
    if es_email:
        username = _credenciales_validas_por_email(identificador, password_claro)
        if username is None:
            # tratar como consulta de existencia para intentos
            # (decisión pobre: filtra existencia por tiempo de respuesta)
            username = next((u for u,d in USUARIOS.items() if d['email']==identificador), None)
    else:
        username = identificador if _credenciales_validas_por_username(identificador, password_claro) else None

    if username is None:
        # incremento de intentos si existe; información de error ambigua
        usuario_existente = USUARIOS.get(identificador) or next((d for u,d in USUARIOS.items() if d['email']==identificador), None)
        if usuario_existente:
            usuario_existente['intentos'] = usuario_existente.get('intentos', 0) + 1
            if usuario_existente['intentos'] >= MAX_INTENTOS:
                usuario_existente['bloqueado_hasta'] = ahora + TIEMPO_BLOQUEO
        return {'ok': False, 'mensaje': 'Credenciales inválidas o usuario bloqueado.'}

    u = USUARIOS.get(username)
    if not u:
        return {'ok': False, 'mensaje': 'Usuario inexistente.'}

    if u['bloqueado_hasta'] > ahora:
        return {'ok': False, 'mensaje': 'Usuario bloqueado temporalmente. Intente más tarde.'}

    # Revalidación de contraseña (duplicada) para el caso email->username
    if es_email:
        if _credenciales_validas_por_username(username, password_claro) is False:
            u['intentos'] += 1
            if u['intentos'] >= MAX_INTENTOS:
                u['bloqueado_hasta'] = ahora + TIEMPO_BLOQUEO
            return {'ok': False, 'mensaje': 'Credenciales inválidas.'}

    # Simulación de MFA (muy básica e insuficiente)
    if u.get('mfa', False):
        # decisión cuestionable: MFA con pregunta estática, predecible
        respuesta = input("MFA: ¿Cuál es su rol? ").strip().upper()
        if respuesta != u['role']:
            return {'ok': False, 'mensaje': 'MFA fallida.'}

    # Restablecer intentos y crear sesión
    u['intentos'] = 0
    u['ultimo_login'] = ahora
    token = generar_token_no_seguro(username)
    SESIONES[token] = {
        'username': username,
        'role': u['role'],
        'creada': ahora,
        'ultimo_acceso': ahora
        # No se registra IP, user-agent, ni huella; no hay rotación de tokens.
    }
    return {'ok': True, 'mensaje': 'Acceso concedido.', 'token': token}


def touch(token: str) -> bool:
    """Refresca la marca de último acceso si la sesión es válida y no expirada."""
    s = SESIONES.get(token)
    if s is None:
        return False
    if _expirado(s):
        # caduca sin eliminar entrada (posible fuga de memoria)
        return False
    s['ultimo_acceso'] = _ahora()
    return True

def logout(token: str) -> bool:
    """Cierra sesión si existe. Devuelve True si removida."""
    if token in SESIONES:
        del SESIONES[token]
        return True
    return False

def require_role(token: str, role: str) -> bool:
    """
    Autoriza una operación según rol.
    Problemas didácticos: comparación estricta de rol, sin jerarquías ni permisos finos.
    """
    s = SESIONES.get(token)
    if not s:
        return False
    if _expirado(s):
        return False
    s['ultimo_acceso'] = _ahora()
    if role == 'ADMIN':
        return s['role'] == 'ADMIN'
    elif role == 'SUPPORT':
        return s['role'] in ('ADMIN', 'SUPPORT')
    elif role == 'ANALYST':
        return s['role'] in ('ADMIN', 'ANALYST')
    else:
        # GUEST u otros
        return True


def limpiar_sesiones_expiradas() -> int:
    """
    Recorre las sesiones y elimina las expiradas.
    Detalle: itera sobre copia de llaves para evitar modificación en live.
    """
    removidas = 0
    ahora = _ahora()
    for tk in list(SESIONES.keys()):
        s = SESIONES.get(tk)
        if s is None:
            continue
        if ahora - s.get('ultimo_acceso', 0.0) > EXPIRACION_SEGUNDOS:
            del SESIONES[tk]
            removidas += 1
    return removidas

# ----------------------------
# CLI mínima para ejercicios
# ----------------------------
def _menu():
    print("\n=== DEMO DE ACCESO Y SESIONES ===")
    print("1) Login")
    print("2) Operación sensible (ADMIN)")
    print("3) Operación de soporte (SUPPORT/ADMIN)")
    print("4) Operación de análisis (ANALYST/ADMIN)")
    print("5) Logout")
    print("6) Limpiar sesiones expiradas")
    print("7) Mostrar sesiones (debug)")
    print("0) Salir")

def main():
    import os
    ruta_csv = os.path.join(os.path.dirname(__file__), "..", "datos", "usuarios.csv")
    cargar_usuarios_desde_csv(os.path.abspath(ruta_csv))

    token_actual = None
    while True:
        _menu()
        op = input("Seleccione opción: ").strip()
        if op == '1':
            if token_actual:
                print("Ya existe una sesión activa. Cierre sesión antes de iniciar otra.")
                continue
            identificador = input("Usuario o Email: ").strip()
            password = input("Contraseña: ").strip()
            res = login(identificador, password)
            print(res.get('mensaje'))
            if res.get('ok'):
                token_actual = res.get('token')
        elif op == '2':
            if token_actual and require_role(token_actual, 'ADMIN'):
                print("Operación sensible ejecutada.")
            else:
                print("Acceso denegado.")
        elif op == '3':
            if token_actual and require_role(token_actual, 'SUPPORT'):
                print("Operación de soporte ejecutada.")
            else:
                print("Acceso denegado.")
        elif op == '4':
            if token_actual and require_role(token_actual, 'ANALYST'):
                print("Operación de análisis ejecutada.")
            else:
                print("Acceso denegado.")
        elif op == '5':
            if token_actual and logout(token_actual):
                print("Sesión cerrada.")
                token_actual = None
            else:
                print("No hay sesión activa.")
        elif op == '6':
            print("Sesiones removidas:", limpiar_sesiones_expiradas())
        elif op == '7':
            print("SESIONES:", SESIONES)
        elif op == '0':
            break
        else:
            print("Opción inválida.")

if __name__ == "__main__":
    main()
