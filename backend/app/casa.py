"""Abrir la plataforma desde otros equipos de la casa, con HTTPS.

La instalación crea su propia autoridad de certificados (una por casa) y con ella
firma el certificado del servidor. Para que el móvil no muestre avisos, se instala en él
el certificado de esa autoridad, una sola vez.

La autoridad solo vale para direcciones privadas y nombres «.local»: aunque alguien
robara su clave, no podría hacerse pasar por el banco ni por ninguna web de internet.
"""
import ipaddress
import os
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.config import DATOS

CARPETA = DATOS / ".certificados"
CA, CA_CLAVE = CARPETA / "casa-ca.crt", CARPETA / "casa-ca.key"
CERT, CLAVE = CARPETA / "servidor.crt", CARPETA / "servidor.key"
REDES = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
DIAS_CA, DIAS_SERVIDOR, RENOVAR_ANTES = 3650, 397, 60   # los móviles no aceptan más de 397-825

# Puerto HTTPS en marcha; None si la plataforma solo atiende a este equipo.
puerto: Optional[int] = None


def direcciones() -> List[str]:
    """IP de este equipo en la red de casa. En Docker no se puede saber: la da el instalador."""
    dadas = [d.strip() for d in os.environ.get("CASA_DIRECCIONES", "").split(",") if d.strip()]
    if dadas:
        return [d for d in dadas if _privada(d)]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))      # elige la salida; en UDP no se envía nada
            ip = s.getsockname()[0]
        except OSError:
            return []
    return [ip] if _privada(ip) else []


def _privada(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in ipaddress.ip_network(r) for r in REDES)
    except ValueError:
        return False


def nombre_local() -> Optional[str]:
    n = (os.environ.get("CASA_NOMBRE") or socket.gethostname()).split(".")[0].lower()
    return f"{n}.local" if n and n != "localhost" and all(c.isalnum() or c == "-" for c in n) else None


def nombres() -> List[str]:
    return ["localhost", *([nombre_local()] if nombre_local() else [])]


def _guardar(ruta: Path, datos: bytes, modo: int) -> None:
    """Primero a un archivo aparte: un corte a mitad no deja uno incompleto."""
    tmp = ruta.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo)
    with os.fdopen(fd, "wb") as f:
        f.write(datos)
    os.chmod(tmp, modo)
    os.replace(tmp, ruta)


def _pem(clave) -> bytes:
    return clave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())


def _crear_ca(ahora: datetime) -> None:
    clave = ec.generate_private_key(ec.SECP256R1())
    nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Plataforma IoT de casa ({ahora:%Y-%m-%d})")])
    cert = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre).public_key(clave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(days=1)).not_valid_after(ahora + timedelta(days=DIAS_CA))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.NameConstraints(
                [x509.DNSName("local"), x509.DNSName("localhost"),
                 *(x509.IPAddress(ipaddress.ip_network(r)) for r in REDES)], None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(clave.public_key()), critical=False)
            .sign(clave, hashes.SHA256()))
    _guardar(CA_CLAVE, _pem(clave), 0o600)
    _guardar(CA, cert.public_bytes(serialization.Encoding.PEM), 0o644)


def _crear_servidor(ahora: datetime, ips: List[str]) -> None:
    ca = x509.load_pem_x509_certificate(CA.read_bytes())
    ca_clave = serialization.load_pem_private_key(CA_CLAVE.read_bytes(), None)
    clave = ec.generate_private_key(ec.SECP256R1())
    fin = min(ahora + timedelta(days=DIAS_SERVIDOR - 1), ca.not_valid_after_utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Plataforma IoT")]))
            .issuer_name(ca.subject).public_key(clave.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(days=1)).not_valid_after(fin)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(
                [*(x509.DNSName(n) for n in nombres()),
                 *(x509.IPAddress(ipaddress.ip_address(i)) for i in ips)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_clave.public_key()), critical=False)
            .sign(ca_clave, hashes.SHA256()))
    _guardar(CLAVE, _pem(clave), 0o600)
    _guardar(CERT, cert.public_bytes(serialization.Encoding.PEM), 0o644)


def preparar() -> bool:
    """Crea o renueva lo que haga falta. True si el certificado del servidor cambió."""
    CARPETA.mkdir(mode=0o700, parents=True, exist_ok=True)
    ahora = datetime.now(timezone.utc)
    limite = ahora + timedelta(days=RENOVAR_ANTES)
    if not (CA.exists() and CA_CLAVE.exists()) or x509.load_pem_x509_certificate(CA.read_bytes()).not_valid_after_utc < limite:
        _crear_ca(ahora)
        CERT.unlink(missing_ok=True)
    ips = ["127.0.0.1", *direcciones()]
    if CERT.exists() and CLAVE.exists():
        cert = x509.load_pem_x509_certificate(CERT.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        tiene_ips = {str(i) for i in san.get_values_for_type(x509.IPAddress)}
        tiene_nombres = set(san.get_values_for_type(x509.DNSName))
        if cert.not_valid_after_utc > limite and set(ips) <= tiene_ips and set(nombres()) <= tiene_nombres:
            return False
    _crear_servidor(ahora, ips)
    return True


def huella() -> str:
    """Los primeros 16 dígitos del certificado, para compararlos al instalarlo."""
    h = x509.load_pem_x509_certificate(CA.read_bytes()).fingerprint(hashes.SHA256()).hex().upper()
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def enlaces() -> List[str]:
    if puerto is None:
        return []
    return [f"https://{x}:{puerto}" for x in [*direcciones(), *([nombre_local()] if nombre_local() else [])]]
