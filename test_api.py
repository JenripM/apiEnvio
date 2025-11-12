import mysql.connector
from mysql.connector import Error
import hashlib
import re
import requests
import json
import time

# Configuración de la base de datos
DB_CONFIG = {
    'host': '127.0.0.1',
    'port': 3306,
    'database': 'mydb',
    'user': 'root',
    'password': ''
}

# URL de Firebase
FIREBASE_URL = "https://quizzmedicam-default-rtdb.firebaseio.com/logins.json"

def verificar_token_seguro(token):
    """
    Verifica si el token es seguro:
    - Debe ser un hash SHA256 válido (64 caracteres hexadecimales)
    - Debe tener longitud adecuada
    - No debe contener caracteres peligrosos
    """
    if not token:
        return False, "Token vacío"
    
    # Verificar que sea un hash SHA256 válido (64 caracteres hexadecimales)
    if len(token) != 64:
        return False, f"Token no tiene longitud válida (esperado: 64, obtenido: {len(token)})"
    
    # Verificar que solo contenga caracteres hexadecimales
    if not re.match(r'^[a-f0-9]{64}$', token, re.IGNORECASE):
        return False, "Token no es un hash SHA256 válido (debe contener solo caracteres hexadecimales)"
    
    return True, "Token seguro (SHA256 válido)"

def verificar_correo_clave(correo, clave):
    """
    Verifica si el correo y la clave son iguales
    """
    if correo == clave:
        return True, "Correo y clave son iguales"
    return False, "Correo y clave son diferentes"

def obtener_datos_firebase():
    """
    Obtiene los datos de Firebase (correo, clave y token)
    """
    try:
        response = requests.get(FIREBASE_URL, timeout=10)
        if response.status_code == 200:
            datos = response.json()
            
            # Firebase puede devolver un objeto con claves o un array
            if datos is None:
                return None, None, None, "No hay datos en Firebase"
            
            # Si es un diccionario con múltiples claves, tomar el último o el primero
            if isinstance(datos, dict):
                # Buscar el registro más reciente o el único disponible
                if len(datos) > 0:
                    # Obtener el último registro (Firebase ordena por clave)
                    ultima_clave = list(datos.keys())[-1]
                    registro = datos[ultima_clave]
                else:
                    return None, None, None, "No hay registros en Firebase"
            elif isinstance(datos, list):
                # Si es una lista, tomar el último elemento
                if len(datos) > 0:
                    registro = datos[-1]
                else:
                    return None, None, None, "Lista vacía en Firebase"
            else:
                registro = datos
            
            # Extraer correo, clave y token
            correo = registro.get('correo') or registro.get('email')
            clave = registro.get('clave') or registro.get('password') or registro.get('contraseña')
            token = registro.get('token_verificacion') or registro.get('token')
            
            return correo, clave, token, "Datos obtenidos correctamente"
        else:
            return None, None, None, f"Error al obtener datos: {response.status_code}"
    except requests.exceptions.RequestException as e:
        return None, None, None, f"Error de conexión: {str(e)}"
    except Exception as e:
        return None, None, None, f"Error inesperado: {str(e)}"

def hash_clave(clave, algoritmo='sha256'):
    """
    Hashea la clave usando el algoritmo especificado
    """
    if algoritmo == 'sha256':
        return hashlib.sha256(clave.encode('utf-8')).hexdigest()
    elif algoritmo == 'md5':
        return hashlib.md5(clave.encode('utf-8')).hexdigest()
    elif algoritmo == 'sha1':
        return hashlib.sha1(clave.encode('utf-8')).hexdigest()
    else:
        return hashlib.sha256(clave.encode('utf-8')).hexdigest()

def verificar_en_bd(conexion, correo, clave):
    """
    Verifica en la tabla users de MySQL si existe el email y la clave
    La clave se hashea y se compara con password_hash
    Nota: correo es el parámetro que viene de Firebase, pero en BD se busca por email
    """
    try:
        cursor = conexion.cursor(dictionary=True)
        
        # Buscar usuario por email (el correo de Firebase se busca en el campo email de la BD)
        consulta = "SELECT email, password_hash FROM users WHERE email = %s"
        cursor.execute(consulta, (correo,))
        resultado = cursor.fetchone()
        
        if not resultado:
            cursor.close()
            return False, "Usuario no encontrado en la base de datos"
        
        # Obtener el password_hash de la BD
        password_hash_bd = resultado.get('password_hash')
        
        if not password_hash_bd:
            cursor.close()
            return False, "No se encontró password_hash en la base de datos"
        
        # Hashear la clave recibida de Firebase y comparar
        # Intentar diferentes algoritmos de hash comunes
        algoritmos = ['sha256', 'md5', 'sha1']
        
        for algoritmo in algoritmos:
            clave_hasheada = hash_clave(clave, algoritmo)
            
            # Comparar el hash (case-insensitive por si acaso)
            if clave_hasheada.lower() == password_hash_bd.lower():
                cursor.close()
                return True, f"Usuario encontrado (hash {algoritmo} coincide)"
        
        cursor.close()
        return False, "La clave no coincide con el password_hash en la base de datos"
        
    except Error as e:
        return False, f"Error al consultar la base de datos: {str(e)}"

def conectar_mysql():
    """Intenta conectarse a MySQL"""
    try:
        conexion = mysql.connector.connect(**DB_CONFIG)
        if conexion.is_connected():
            print("[OK] Conexion a MySQL establecida correctamente")
            return conexion
    except Error as e:
        print(f"[ERROR] Error al conectar a MySQL: {e}")
        return None

def obtener_tablas(conexion):
    """Obtiene la lista de tablas en la base de datos"""
    try:
        cursor = conexion.cursor()
        cursor.execute("SHOW TABLES")
        tablas = [tabla[0] for tabla in cursor.fetchall()]
        cursor.close()
        return tablas
    except Error as e:
        print(f"[ERROR] Error al obtener tablas: {e}")
        return []

def buscar_registros_login(conexion, tablas):
    """
    Busca registros de login en las tablas posibles
    """
    # Tablas comunes donde podrían estar los datos de login
    tablas_posibles = ['users', 'usuarios', 'logins', 'login', 'user', 'auth']
    
    for tabla in tablas:
        if tabla.lower() in [t.lower() for t in tablas_posibles] or 'login' in tabla.lower() or 'user' in tabla.lower():
            try:
                cursor = conexion.cursor(dictionary=True)
                cursor.execute(f"SELECT * FROM {tabla} LIMIT 10")
                registros = cursor.fetchall()
                cursor.close()
                
                if registros:
                    print(f"\n[INFO] Tabla encontrada: {tabla}")
                    print(f"   Registros encontrados: {len(registros)}")
                    return tabla, registros
            except Error as e:
                print(f"[WARN] Error al leer tabla {tabla}: {e}")
                continue
    
    # Si no encontramos una tabla específica, intentamos con la primera tabla disponible
    if tablas:
        try:
            tabla = tablas[0]
            cursor = conexion.cursor(dictionary=True)
            cursor.execute(f"SELECT * FROM {tabla} LIMIT 10")
            registros = cursor.fetchall()
            cursor.close()
            print(f"\n[INFO] Usando tabla: {tabla}")
            return tabla, registros
        except Error as e:
            print(f"[ERROR] Error al leer tabla {tabla}: {e}")
    
    return None, []

def procesar_registros(registros):
    """
    Procesa los registros y verifica token, correo y clave
    """
    resultados = []
    
    for registro in registros:
        # Buscar campos que puedan contener correo, clave y token
        correo = None
        clave = None
        token = None
        
        # Buscar campos comunes
        for campo, valor in registro.items():
            campo_lower = campo.lower()
            if 'correo' in campo_lower or 'email' in campo_lower or 'mail' in campo_lower:
                correo = valor
            elif 'clave' in campo_lower or 'password' in campo_lower or 'pass' in campo_lower or 'contraseña' in campo_lower:
                clave = valor
            elif 'token' in campo_lower:
                token = valor
        
        if correo or clave or token:
            resultado = {
                'correo': correo,
                'clave': clave,
                'token': token
            }
            
            # Verificar token
            if token:
                token_seguro, mensaje_token = verificar_token_seguro(str(token))
                resultado['token_seguro'] = token_seguro
                resultado['mensaje_token'] = mensaje_token
            else:
                resultado['token_seguro'] = None
                resultado['mensaje_token'] = "No se encontró token"
            
            # Verificar correo y clave
            if correo and clave:
                iguales, mensaje_iguales = verificar_correo_clave(str(correo), str(clave))
                resultado['correo_clave_iguales'] = iguales
                resultado['mensaje_iguales'] = mensaje_iguales
                
                if iguales:
                    print("\n" + "="*60)
                    print("[OK] MODO CONECTADO CORRECTAMENTE")
                    print("="*60)
                    print(f"Correo: {correo}")
                    print(f"Clave: {clave}")
                    if token:
                        print(f"Token: {token[:20]}... (seguro: {token_seguro})")
                    print("="*60)
            else:
                resultado['correo_clave_iguales'] = None
                resultado['mensaje_iguales'] = "No se encontraron correo y/o clave"
            
            resultados.append(resultado)
    
    return resultados

def verificar_en_bd_con_datos(correo, clave, token=None):
    """
    Verifica en la BD si existe el usuario con correo y clave
    Retorna True si todo está correcto, False en caso contrario
    """
    if not correo or not clave:
        return False, {'error': 'Faltan correo o clave'}
    
    # Verificar token si se proporciona
    token_seguro = False
    if token:
        token_seguro, mensaje_token = verificar_token_seguro(str(token))
    
    # Conectar a MySQL
    conexion = conectar_mysql()
    if not conexion:
        return False, {'error': 'No se pudo conectar a MySQL'}
    
    try:
        # Verificar en la tabla users
        usuario_encontrado, mensaje_bd = verificar_en_bd(conexion, correo, clave)
        
        if usuario_encontrado:
            return True, {
                'correo': correo,
                'clave': clave,
                'token': token,
                'token_seguro': token_seguro
            }
        else:
            return False, {
                'correo': correo,
                'clave': clave,
                'error': mensaje_bd
            }
        
    except Error as e:
        return False, {'error': str(e)}
    finally:
        if conexion and conexion.is_connected():
            conexion.close()

def monitorear_firebase_tiempo_real(intervalo=5):
    """
    Monitorea Firebase en tiempo real y verifica los datos cuando hay cambios
    """
    print("="*60)
    print("MONITOREO EN TIEMPO REAL - FIREBASE Y BASE DE DATOS")
    print("="*60)
    print(f"[INFO] Monitoreando Firebase cada {intervalo} segundos...")
    print(f"[INFO] URL: {FIREBASE_URL}")
    print("[INFO] Presiona Ctrl+C para detener")
    print("="*60)
    
    ultimo_token = None
    ultimo_correo = None
    
    try:
        while True:
            print(f"\n[{time.strftime('%H:%M:%S')}] Verificando Firebase...")
            
            # Obtener datos de Firebase
            correo, clave, token, mensaje = obtener_datos_firebase()
            
            # Verificar si hay datos nuevos
            if correo and clave:
                # Si es un nuevo registro (token diferente o correo diferente)
                if token != ultimo_token or correo != ultimo_correo:
                    print(f"[INFO] Nuevos datos detectados:")
                    print(f"   Correo: {correo}")
                    print(f"   Clave: {clave}")
                    if token:
                        print(f"   Token: {token[:30]}...")
                    
                    # Verificar token
                    if token:
                        print("\n[INFO] Verificando token...")
                        token_seguro, mensaje_token = verificar_token_seguro(str(token))
                        if token_seguro:
                            print(f"[OK] {mensaje_token}")
                        else:
                            print(f"[ERROR] {mensaje_token}")
                    
                    # Verificar en BD
                    print("\n[INFO] Verificando en base de datos...")
                    resultado, datos = verificar_en_bd_con_datos(correo, clave, token)
                    
                    if resultado and datos:
                        print("\n" + "="*60)
                        print("[OK] MODO CONECTADO CORRECTAMENTE")
                        print("="*60)
                        print(f"Correo: {datos['correo']}")
                        print(f"Clave: {datos['clave']}")
                        if datos.get('token'):
                            print(f"Token: {datos['token'][:30]}... (seguro: {datos.get('token_seguro', False)})")
                        print("="*60)
                        
                        # Actualizar último token y correo
                        ultimo_token = token
                        ultimo_correo = correo
                    elif datos and 'error' in datos:
                        print(f"[ERROR] {datos['error']}")
                else:
                    print("[INFO] Sin cambios desde la última verificación")
            else:
                if mensaje:
                    print(f"[INFO] {mensaje}")
            
            # Esperar antes de la siguiente verificación
            time.sleep(intervalo)
            
    except KeyboardInterrupt:
        print("\n\n[INFO] Monitoreo detenido por el usuario")
    except Exception as e:
        print(f"\n[ERROR] Error durante el monitoreo: {e}")

def main():
    print("="*60)
    print("TEST DE API - VERIFICACION DE TOKEN Y CREDENCIALES")
    print("="*60)
    print("\n[INFO] Iniciando monitoreo en tiempo real...")
    print("[INFO] El script verificará Firebase cada 5 segundos")
    print("[INFO] Presiona Ctrl+C para detener\n")
    
    # Ejecutar monitoreo en tiempo real
    monitorear_firebase_tiempo_real(intervalo=5)

if __name__ == '__main__':
    main()

