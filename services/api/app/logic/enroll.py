import secrets
import base64
import json
import hashlib
import asyncio
import urllib.request
from urllib.parse import urlparse
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.redis import redis_client
from app.models.host import Host, HostStatus
from asn1crypto import x509, pem
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from tpm2_pytss import TPM2B_PUBLIC, TPM2B_NAME
from tpm2_pytss.utils import make_credential
from tpm2_pytss import TPM2_ALG

# Actual AMD Root CA. Expires only in 15 years.
AMDTPM_ROOT_CA = b'0\x82\x03\x020\x82\x02\xa8\xa0\x03\x02\x01\x02\x02\x10#E"\x01\xd4\x1cZ\xb0d\x03+\xd2?\x15\x8f\xef0\n\x06\x08*\x86H\xce=\x04\x03\x020v1\x140\x12\x06\x03U\x04\x0b\x13\x0bEngineering1\x0b0\t\x06\x03U\x04\x06\x13\x02US1\x120\x10\x06\x03U\x04\x07\x13\tSunnyvale1\x0b0\t\x06\x03U\x04\x08\x13\x02CA1\x1f0\x1d\x06\x03U\x04\n\x13\x16Advanced Micro Devices1\x0f0\r\x06\x03U\x04\x03\x13\x06AMDTPM0\x1e\x17\r160101050000Z\x17\r410101050000Z0v1\x140\x12\x06\x03U\x04\x0b\x13\x0bEngineering1\x0b0\t\x06\x03U\x04\x06\x13\x02US1\x120\x10\x06\x03U\x04\x07\x13\tSunnyvale1\x0b0\t\x06\x03U\x04\x08\x13\x02CA1\x1f0\x1d\x06\x03U\x04\n\x13\x16Advanced Micro Devices1\x0f0\r\x06\x03U\x04\x03\x13\x06AMDTPM0Y0\x13\x06\x07*\x86H\xce=\x02\x01\x06\x08*\x86H\xce=\x03\x01\x07\x03B\x00\x04(\xb3F\xc3Aw\xba\xae\xe4r\x86Z\xcd &\xe3\xa3T\xca"\t\x0b\x90\xe04\x03\xe8\xd4\'\xeb>\xc9\xf7R\xd4g\x8bP\xf1\x0b\\Z\xb0\xcbo"\x8d\xe3\x01Q\xd9\x95[&\x01=`\xd2\xbeW\x88\xd6\xf9\x9a\xa3\x82\x01\x160\x82\x01\x120\x0e\x06\x03U\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x060#\x06\t+\x06\x01\x04\x01\x827\x15+\x04\x16\x04\x14\xf2\x1a\xd0\xf8\xe8\xa3\x06\xe9\xcb\xcd8~\x86rc\x17\xdb\xc1\xbe\xb90\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\xf2\x1a\xd0\xf8\xe8\xa3\x06\xe9\xcb\xcd8~\x86rc\x17\xdb\xc1\xbe\xb90\x0f\x06\x03U\x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\xff08\x06\x08+\x06\x01\x05\x05\x07\x01\x01\x04,0*0(\x06\x08+\x06\x01\x05\x05\x070\x01\x86\x1chttp://ftpm.amd.com/pki/ocsp0,\x06\x03U\x1d\x1f\x04%0#0!\xa0\x1f\xa0\x1d\x86\x1bhttp://ftpm.amd.com/pki/crl0C\x06\x03U\x1d \x04<0:08\x06\n+\x06\x01\x04\x01\x9cxe\x15\n0*0(\x06\x08+\x06\x01\x05\x05\x07\x02\x01\x16\x1chttps://ftpm.amd.com/pki/cps0\n\x06\x08*\x86H\xce=\x04\x03\x02\x03H\x000E\x02!\x00\x81\xa0\x91\x80\xf1\x88\x03\xdf\xfc\xc4Er\xb4\x9dX+A\x11\x041\x87\xc4\xf4\xf4\x8a\x0c\xf2p\x04\xaa\x0e\x10\x02 5\x9b>\xd3\x97@m\xd9\xe1m=:4m[\x02\xf0t!$zR\x9f=\xac\xdb\xca\x12\x07!>&'

class EKValidator:
    """Класс-обертка для синхронной логики валидации из клиента с патчами ИБ"""
    def __init__(self):
        self.trusted_domains = ["ftpm.amd.com"]
        self.http_timeout = 5.0
        self.max_cert_size = 16384

    def get_ca_issuers_url(self, cert: x509.Certificate) -> str | None:
        try:
            aia_ext = cert.authority_information_access_value
            if aia_ext is None:
                return None
            for access_desc in aia_ext:
                if access_desc['access_method'].native == 'ca_issuers':
                    access_location = access_desc['access_location']
                    if access_location.name == 'uniform_resource_identifier':
                        return access_location.chosen.native
            return None
        except Exception:
            return None

    def get_amd_certificate(self, ek_pub: TPM2B_PUBLIC) -> x509.Certificate | None:
        prefix = b"\x00\x00\x44\x44"
        x = bytes(ek_pub.publicArea.unique.ecc.x)
        y = bytes(ek_pub.publicArea.unique.ecc.y)
        data = prefix + x + y
        tpm_download_key = hashlib.sha256(data).hexdigest()[:32]

        url = f"https://ftpm.amd.com/pki/aia/{tpm_download_key}"
        try:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=self.http_timeout) as response:
                # Читаем строго ограниченный объем байт, чтобы избежать OOM
                cert_data = response.read(self.max_cert_size)
                if len(cert_data) >= self.max_cert_size:
                     return None # Сервер отдал слишком много данных
                return self.parse_certificate(cert_data)
        except Exception:
            return None

    def validate_ek_chain(self, ek_pub: TPM2B_PUBLIC) -> bool:
        amd_certificate = self.get_amd_certificate(ek_pub)
        if not amd_certificate:
            return False
            
        ca_url = self.get_ca_issuers_url(amd_certificate)
        if not ca_url:
            return False
            
        parsed_url = urlparse(ca_url)
        domain = parsed_url.netloc.lower()
        
        is_trusted = any(domain == d for d in self.trusted_domains)
        if not is_trusted:
            return False

        try:
            req = urllib.request.Request(url=ca_url)
            with urllib.request.urlopen(req, timeout=self.http_timeout) as response:
                ca_data = response.read(self.max_cert_size)
                if len(ca_data) >= self.max_cert_size:
                     return False
                ca_cert = self.parse_certificate(ca_data)
        except Exception:
            return False
        
        bc_ext = ca_cert.basic_constraints_value
        if not bc_ext or bc_ext.native.get('ca') is not True:
            print("[SECURITY] Промежуточный сертификат не является CA!")
            return False

        root_cert = self.parse_certificate(AMDTPM_ROOT_CA)

        if not self._verify_signature(ca_cert, root_cert):
            return False

        if not self._verify_signature(amd_certificate, ca_cert):
            return False

        if not self.validate_ek_public(ek_pub, amd_certificate):
            return False

        return True
            
    def _verify_signature(self, cert: x509.Certificate, issuer_cert: x509.Certificate) -> bool:
        try:
            issuer_public_key_info = issuer_cert.public_key
            ec_point_bytes = issuer_public_key_info['public_key'].native
            curve_name = issuer_public_key_info.curve[1]
            
            if curve_name == 'secp256r1':
                curve = ec.SECP256R1()
            elif curve_name == 'secp384r1':
                curve = ec.SECP384R1()
            else:
                return False
                
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, ec_point_bytes)
            tbs_bytes = cert['tbs_certificate'].dump()
            signature_bytes = cert.signature

            sig_algo = cert.signature_algo
            if 'sha256' in sig_algo.lower():
                hash_algo = hashes.SHA256()
            elif 'sha384' in sig_algo.lower():
                hash_algo = hashes.SHA384()
            else:
                hash_algo = hashes.SHA256()
                
            public_key.verify(signature_bytes, tbs_bytes, ec.ECDSA(hash_algo))
            return True
        except InvalidSignature:
            return False
        except Exception:
            return False

    def parse_certificate(self, certificate_bytes: bytes) -> x509.Certificate:
        der_bytes = certificate_bytes
        if certificate_bytes.startswith(b'-----BEGIN'):
            _, _, der_bytes = pem.unarmor(certificate_bytes)
        certificate: x509.Certificate = x509.Certificate.load(der_bytes)
        return certificate

    def validate_ek_public(self, tpm_ek_pub: TPM2B_PUBLIC, ek_certificate: x509.Certificate) -> bool:
        public_key_info = ek_certificate.public_key
        ec_point_bytes = public_key_info['public_key'].native
        
        if ec_point_bytes[0] == 4:
            coord_len = (len(ec_point_bytes) - 1) // 2
            cert_x = int.from_bytes(ec_point_bytes[1:1+coord_len], 'big')
            cert_y = int.from_bytes(ec_point_bytes[1+coord_len:], 'big')
        else:
            return False

        x_tpm = int.from_bytes(bytes(tpm_ek_pub.publicArea.unique.ecc.x), 'big')
        y_tpm = int.from_bytes(bytes(tpm_ek_pub.publicArea.unique.ecc.y), 'big')

        return cert_x == x_tpm and cert_y == y_tpm

def _sync_generate_tpm_challenge(ek_pub_b64: str, ak_pub_b64: str, provision_data: dict) -> tuple:
    """Обертка для синхронной криптографии TPM и HTTP запросов"""
    ek_bytes = base64.b64decode(ek_pub_b64)
    ak_bytes = base64.b64decode(ak_pub_b64)

    client_ek_pub, _ = TPM2B_PUBLIC.unmarshal(ek_bytes)
    client_ak_pub, _ = TPM2B_PUBLIC.unmarshal(ak_bytes)
    client_ak_name = client_ak_pub.get_name()

    if provision_data.get("attest_ek_on_enroll", True):
        validator = EKValidator()
        if not validator.validate_ek_chain(client_ek_pub):
            raise ValueError("EK validation failed. Cannot establish Trust.")

    challenge_secret = secrets.token_bytes(32)
    cred_blob, enc_secret = make_credential(client_ek_pub, challenge_secret, client_ak_name)
    
    credential_blob_b64 = base64.b64encode(cred_blob.marshal()).decode('utf-8')
    secret_blob_b64 = base64.b64encode(enc_secret.marshal()).decode('utf-8')
    
    expected_challenge_b64 = base64.b64encode(challenge_secret).decode('utf-8')
    
    return credential_blob_b64, secret_blob_b64, expected_challenge_b64

async def generate_tpm_challenge(ek_pub_b64: str, ak_pub_b64: str, provision_data: dict, redis_client) -> tuple:
    """
    Генерирует вызов MakeCredential без блокировки Event Loop.
    Возвращает кортеж (credential_blob_b64, secret_blob_b64)
    """
    try:
        credential_blob_b64, secret_blob_b64, expected_challenge_b64 = await asyncio.to_thread(
            _sync_generate_tpm_challenge, ek_pub_b64, ak_pub_b64, provision_data
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Challenge generation failed: {e}"
        )

    session_key = f"sira:enroll_session:{provision_data['_secret_hash']}"
    
    session_data = {
        "expected_challenge": expected_challenge_b64,
        "ek_pub": ek_pub_b64,
        "ak_pub": ak_pub_b64,
        "policy": provision_data["policy"],
        "hostname": provision_data["hostname"]
    }
    
    await redis_client.setex(session_key, 600, json.dumps(session_data))
    
    return credential_blob_b64, secret_blob_b64

async def confirm_node_enrollment(
    solution_b64: str,
    secret_hash: str,
    redis_client,
    db: AsyncSession
) -> str:
    session_key = f"sira:enroll_session:{secret_hash}"
    session_data_str = await redis_client.get(session_key)
    if not session_data_str:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enrollment session expired or not initialized. Request challenge first."
        )
        
    session_data = json.loads(session_data_str)
    
    if not secrets.compare_digest(solution_b64, session_data["expected_challenge"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid TPM challenge solution"
        )
        
    ek_pub_bytes = base64.b64decode(session_data["ek_pub"])
    
    client_ek_pub, _ = TPM2B_PUBLIC.unmarshal(ek_pub_bytes)
    
    if client_ek_pub.publicArea.type != TPM2_ALG.ECC:
        raise HTTPException(status_code=400, detail="Only ECC Endorsement Keys are supported in this cluster.")

    x_coord = bytes(client_ek_pub.publicArea.unique.ecc.x)
    y_coord = bytes(client_ek_pub.publicArea.unique.ecc.y)
    
    # Формируем hardware_id строго из координат кривой (RSA support is out of scope)
    hardware_id = hashlib.sha256(x_coord + y_coord).hexdigest()
    
    new_host = Host(
        hardware_id=hardware_id,
        hostname=session_data["hostname"],
        ak_pub=session_data["ak_pub"],
        status=HostStatus.PENDING,
        expected_policy=session_data["policy"]
    )
    
    try:
        db.add(new_host)
        await db.commit()
    except Exception as e:
        await db.rollback()
        error_msg = str(e)
        print(f"[DB ERROR]: {e}")
        if "hardware_id" in error_msg:
            raise HTTPException(status_code=409, detail="Hardware ID already enrolled.")
        elif "hostname" in error_msg:
            raise HTTPException(status_code=409, detail="Hostname already exists.")
        else:
            raise HTTPException(status_code=400, detail="Database integrity error.")
        
    await redis_client.delete(session_key)
    await redis_client.delete(f"sira:provision:{secret_hash}")
    
    return hardware_id