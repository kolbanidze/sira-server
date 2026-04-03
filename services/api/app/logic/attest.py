import secrets
import json
import base64
import asyncio
import hashlib
import uuid
import jwt
import struct
from datetime import datetime, timedelta, timezone
from typing import Tuple, List, Set

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from cryptography.exceptions import InvalidSignature
from tpm2_pytss import (
    TPM2B_PUBLIC,
    TPMT_SIGNATURE,
    TPM2B_ATTEST,
    TPMS_ATTEST,
    TPM2_GENERATED,
    TPM2_ST,
)

from app.models.host import Host, HostStatus
from app.models.log import AttestationLog
from app.core.config import settings
from app.logic.tcg_log import parse_tcg_eventlog_pcr4, get_pe_authenticode_hash
from app.models.trusted_hash import TrustedHash
import pefile

def _extract_uki_components(uki_bytes: bytes) -> dict | None:
    """
    Извлекает компоненты из Unified Kernel Image (UKI):
    vmlinuz_hash: bytes для SHA256 digest секции .linux
    cmdline: str - строка параметров ядра
    
    Возвращает None при ошибке парсинга PE.
    """
    try:
        pe = pefile.PE(data=uki_bytes, fast_load=True)
    except Exception:
        return None

    vmlinuz_hash: bytes | None = None
    cmdline: str | None = None

    for section in pe.sections:
        name = section.Name.rstrip(b'\x00').decode('utf-8', errors='ignore')

        if name == '.linux' and not vmlinuz_hash:
            data = section.get_data()
            vmlinuz_hash = hashlib.sha256(data).digest()
        elif name == '.cmdline' and not cmdline:
            data = section.get_data()
            cmdline = data.decode('utf-8', errors='ignore').split('\x00')[0].strip()

    return {
        "vmlinuz_hash": vmlinuz_hash,
        "cmdline": cmdline,
    }

def calculate_template_hash(file_hash_full: str, file_name: str) -> str:
    if ":" in file_hash_full:
        algo, hash_hex = file_hash_full.split(":", 1)
    else:
        algo, hash_hex = "sha256", file_hash_full

    hash_algo = f"{algo}:\x00".encode('utf-8')
    file_hash_bytes = bytes.fromhex(hash_hex)
    
    d_ng_payload = hash_algo + file_hash_bytes
    d_ng = struct.pack("<I", len(d_ng_payload)) + d_ng_payload
    
    name_payload = file_name.encode('utf-8') + b"\x00"
    n_ng = struct.pack("<I", len(name_payload)) + name_payload
    
    template_data = d_ng + n_ng
    return hashlib.sha256(template_data).hexdigest()

def _parse_ima_log(ima_log_str: str) -> Tuple[bytes, Set[str]]:
    """
    Парсит IMA лог, реконструирует PCR 10, собирает хеши файлов.
    Возвращает (reconstructed_pcr10: bytes, file_hashes: Set[str]).
    При ошибке валидации template hash возвращает (b"", set()).
    """
    pcr = b"\x00" * 32
    hashes: Set[str] = set()

    lines = ima_log_str.strip().split("\n")
    if len(lines) > 500000:
        return b"", set()

    boot_aggregate_was_strip = False

    for line in lines:
        if not line:
            continue
        parts = line.split(maxsplit=4)
        if len(parts) < 5:
            continue

        template_hash_hex: str = parts[1]
        file_hash_full: str = parts[3]
        file_name: str = parts[4]

        if ":" in file_hash_full:
            _, hash_hex = file_hash_full.split(":", 1)
        else:
            hash_hex = file_hash_full

        # Нулевой хеш - специальный случай IMA:
        # лог записывает template_hash = 0x00*32, но TPM получает 0xff*32
        if hash_hex == "0" * 64:
            extend_value = "ff" * 32
        else:
            # Верифицируем template hash
            calc_template = calculate_template_hash(file_hash_full, file_name)
            if template_hash_hex != calc_template:
                return b"", set()

            if file_name == "boot_aggregate" and not boot_aggregate_was_strip:
                boot_aggregate_was_strip = True
            else:
                hashes.add(hash_hex)

            extend_value = template_hash_hex

        try:
            pcr = hashlib.sha256(pcr + bytes.fromhex(extend_value)).digest()
        except ValueError:
            pass

    return pcr, hashes

async def _check_hashes_in_db(db: AsyncSession, hash_hexes: Set[str]) -> Set[str] | str:
    """
    Проверяет какие SHA256 хеши (hex строки) отсутствуют в таблице trusted_hashes.
    Принимает: Set[str] - множество 64-символьных hex строк.
    Возвращает: Set[str] - множество hex строк, которые НЕ найдены в БД.
    """
    if not hash_hexes:
        return set()

    # hex_str -> bytes маппинг
    hex_to_bytes: dict[str, bytes] = {}
    for h in hash_hexes:
        if len(h) != 64:
            return "malformed_pcr"
        hex_to_bytes[h] = bytes.fromhex(h)

    if not hex_to_bytes:
        return set()

    hash_bytes_list = list(hex_to_bytes.values())
    chunk_size = 500
    found_bytes: set[bytes] = set()

    for i in range(0, len(hash_bytes_list), chunk_size):
        chunk = hash_bytes_list[i:i + chunk_size]
        result = await db.execute(
            select(TrustedHash.sha256).where(TrustedHash.sha256.in_(chunk))
        )
        found_bytes.update(row[0] for row in result.all())

    # Возвращаем hex тех, что НЕ найдены
    missing_hexes = {h for h, b in hex_to_bytes.items() if b not in found_bytes}
    return missing_hexes

def _sync_verify_quote_crypto(
    ak_pub_b64: str, quote_bytes: bytes, sig_bytes: bytes,
    expected_nonce: str, pcr_values_dict: dict, expected_pcrs: List[int]
) -> Tuple[bool, str]:
    try:
        ak_pub_bytes = base64.b64decode(ak_pub_b64)
        ak_pub, _ = TPM2B_PUBLIC.unmarshal(ak_pub_bytes)
        sig, _ = TPMT_SIGNATURE.unmarshal(sig_bytes)

        attest_2b, _ = TPM2B_ATTEST.unmarshal(quote_bytes)
        attestation_data = bytes(attest_2b.attestationData)
        attest, _ = TPMS_ATTEST.unmarshal(attestation_data)

        try:
            sig.verify_signature(key=ak_pub, data=attestation_data)
        except InvalidSignature:
            return False, "Invalid signature."

        if attest.magic != TPM2_GENERATED.VALUE:
            return False, f"Invalid Magic Number: {attest.magic}"
        if attest.type != TPM2_ST.ATTEST_QUOTE:
            return False, f"Invalid attestation type: {attest.type}"
        if bytes(attest.extraData).hex() != expected_nonce:
            return False, "Nonce mismatch. Possible Replay Attack."

        concatenated = b""
        for index in sorted(expected_pcrs):
            val_hex = pcr_values_dict.get(str(index))
            if not val_hex:
                return False, f"Missing PCR {index} in dump."
            concatenated += bytes.fromhex(val_hex)

        computed_digest = hashlib.sha256(concatenated).digest()
        if computed_digest != bytes(attest.attested.quote.pcrDigest):
            return False, "Quote PCR digest mismatch."

        return True, "Crypto valid"
    except Exception as e:
        return False, f"Verification error: {e}"

def create_attestation_jwt(hardware_id: str, nonce: str) -> str:
    now = datetime.now(timezone.utc)
    expiration = now + timedelta(minutes=settings.JWT_EXPIRATION_MINUTES)
    payload = {
        "iss": "sira-core",
        "sub": hardware_id,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expiration.timestamp()),
        "sira_nonce": nonce,
        "pcr_state": "trusted",
    }
    return jwt.encode(payload, settings.jwt_private_key, algorithm=settings.JWT_ALGORITHM)


async def process_attestation_submit(
    session_id: str, hardware_id: str, quote_bytes: bytes, sig_bytes: bytes,
    pcr_values_bytes: bytes, ima_log_bytes: bytes, tcg_log_bytes: bytes,
    db: AsyncSession, redis_client
) -> dict:
    session_key = f"sira:attest_session:{session_id}"
    session_data_str = await redis_client.get(session_key)

    if session_data_str:
        await redis_client.delete(session_key)
    else:
        raise HTTPException(status_code=400, detail="Session expired or already used.")

    session_data = json.loads(session_data_str)
    if session_data["hardware_id"] != hardware_id:
        raise HTTPException(status_code=403, detail="Hardware ID mismatch.")

    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()

    if not host or not host.ak_pub:
        raise HTTPException(status_code=404, detail="Host AK Pub not found.")

    def fail(reason: str, unknown_hashes=None):
        host.status = HostStatus.COMPROMISED
        details = {
            "reason": reason,
            "unknown_hashes": list(unknown_hashes) if unknown_hashes else[]
        }

        log = AttestationLog(
            host_id=host.id, result="compromised",
            details=details
        )
        db.add(log)

        return {
            "status": "compromised",
            "reason": reason,
            "action_required": "lockdown",
            "unknown_hashes": details["unknown_hashes"],
            "http_code": 403
        }

    policy = host.expected_policy or {}
    expected_pcrs = policy.get("pcrs", [0, 2, 4, 7, 10, 14])
    golden_pcrs = host.golden_pcrs if host.golden_pcrs else {}

    try:
        pcr_values_dict = json.loads(pcr_values_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid pcr_values format.")

    # Validating TPM Quote
    is_valid, msg = await asyncio.to_thread(
        _sync_verify_quote_crypto,
        host.ak_pub, quote_bytes, sig_bytes,
        session_data["nonce"], pcr_values_dict, expected_pcrs
    )

    if not is_valid:
        res = fail(msg)
        await db.commit()
        return res

    unknown_ima_hashes = set()
    unknown_stable_hashes = set()
    uki_entry = None
    is_pcr4_valid = False
    pcr4_val = None

    # Validating IMA (PCR 10)
    if 10 in expected_pcrs:
        pcr10_val = pcr_values_dict.get("10")
        if not pcr10_val or not ima_log_bytes:
            res = fail("Missing PCR 10 or IMA log.")
            await db.commit()
            return res

        reconstructed_pcr10, ima_hashes = _parse_ima_log(
            ima_log_bytes.decode("utf-8", errors="ignore")
        )
        if len(reconstructed_pcr10) != 32 or reconstructed_pcr10 != bytes.fromhex(pcr10_val):
            res = fail("IMA Log mismatch or tampered.")
            await db.commit()
            return res

        if policy.get("ima", True):
            unknown_ima_hashes = await _check_hashes_in_db(db, ima_hashes)
            if unknown_ima_hashes == 'malformed_pcr':
                res = fail("Malformed PCR Error.")
                await db.commit()
                return res

    # PCR 4 validation. 
    #
    # Последний EFI-образ в boot_chain - всегда UKI.
    # UKI хеш уникален для каждой сборки и не хранится
    # в trusted_hashes. Вместо этого UKI валидируется
    # вручную: проверяется хеш vmlinuz (.linux) и cmdline.
    # После успешной проверки PCR 4 проверяется с помощью
    # Golden PCRs для избежания resource overhead. 
    if 4 in expected_pcrs:
        pcr4_val = pcr_values_dict.get("4")
        if not pcr4_val:
            res = fail("Missing PCR 4 in dump.")
            await db.commit()
            return res

        is_pcr4_known = golden_pcrs and golden_pcrs.get("4") == pcr4_val

        if not is_pcr4_known:
            if not tcg_log_bytes:
                res = fail("New PCR 4 detected, but no TCG log provided.")
                await db.commit()
                return res

            reconstructed_pcr4, boot_chain = parse_tcg_eventlog_pcr4(tcg_log_bytes)
            if reconstructed_pcr4 != bytes.fromhex(pcr4_val):
                res = fail("TCG Log mismatch.")
                await db.commit()
                return res

            is_pcr4_valid = True

            if policy.get("validate_bootchain", True) and boot_chain:
                # Последний загруженный EFI - UKI
                uki_entry = boot_chain[-1]
                # Всё остальное - стабильные загрузчики
                stable_entries = boot_chain[:-1]

                stable_hashes = {
                    e["sha256"] for e in stable_entries if e.get("sha256")
                }
                if stable_hashes:
                    unknown_stable_hashes = await _check_hashes_in_db(db, stable_hashes)
                    if unknown_stable_hashes == 'malformed_pcr':
                        res = fail("Malformed PCR hash found.")
                        await db.commit()
                        return res
        else:
            is_pcr4_valid = True

    # Проверка статических PCR (0, 2, 7, 14)
    static_pcrs = [p for p in expected_pcrs if p not in (4, 10)]
    mismatched_static_pcrs = []
    if golden_pcrs:
        for p in static_pcrs:
            p_str = str(p)
            if p_str in pcr_values_dict and pcr_values_dict[p_str] != golden_pcrs.get(p_str):
                mismatched_static_pcrs.append(p)

    # Принятие решения
    # Неизвестные бинарники в IMA -> compromised
    if unknown_ima_hashes:
        res = fail("Untrusted applications executed.", unknown_ima_hashes)
        await db.commit()
        return res

    # Статические PCR изменились -> compromised
    if mismatched_static_pcrs:
        res = fail(
            f"Static PCRs mismatched: {mismatched_static_pcrs}. "
            "Admin must reset baseline."
        )
        await db.commit()
        return res

    # Неизвестные стабильные загрузчики -> compromised
    if unknown_stable_hashes:
        res = fail(
            f"Unknown bootloader hashes: {list(unknown_stable_hashes)}. "
            "Possible supply chain attack.",
            unknown_stable_hashes
        )
        await db.commit()
        return res

    # UKI требует ручной валидации -> pending
    # Клиент должен загрузить .efi файл для проверки vmlinuz и cmdline.
    # Хеш самого UKI НЕ будет добавлен в trusted_hashes. При успешной проверке будет
    # обновлен лишь PCR 4 golden value.
    if uki_entry:
        uki_hash = uki_entry.get("sha256")
        if not uki_hash:
            res = fail("UKI entry in boot chain has no SHA256 hash.")
            await db.commit()
            return res

        artifact_token = f"uki-{uuid.uuid4().hex}"

        await redis_client.setex(
            f"sira:artifact_session:{artifact_token}", 600,
            json.dumps({
                "hardware_id": hardware_id,
                "nonce": session_data["nonce"],
                "new_pcrs": pcr_values_dict,
                "policy": policy,
                "uki_hash": uki_hash,
            })
        )

        log = AttestationLog(
            host_id=host.id, result="pending",
            details={
                "reason": "UKI validation required.",
                "uki_hash": uki_hash
            }
        )
        db.add(log)
        await db.commit()

        return {
            "status": "pending",
            "message": "New UKI detected. Upload required for kernel validation.",
            "action_required": "upload_uki",
            "uki_hash": uki_hash,
            "attestation_session_id": artifact_token,
            "http_code": status.HTTP_202_ACCEPTED,
        }

    # Success
    if not host.golden_pcrs:
        host.golden_pcrs = {
            str(k): pcr_values_dict[str(k)]
            for k in static_pcrs
            if str(k) in pcr_values_dict
        }

    if is_pcr4_valid and pcr4_val:
        current_golden = dict(host.golden_pcrs) if host.golden_pcrs else {}
        current_golden["4"] = pcr4_val
        host.golden_pcrs = current_golden

    host.status = HostStatus.TRUSTED
    log = AttestationLog(
        host_id=host.id, result="trusted",
        details={"reason": "Attestation successful."}
    )
    db.add(log)
    await db.commit()

    jwt_token = create_attestation_jwt(hardware_id, session_data["nonce"])
    return {
        "status": "trusted",
        "message": "Attestation successful.",
        "attestation_code": jwt_token,
        "attestation_timer_update": settings.JWT_EXPIRATION_MINUTES * 60,
        "http_code": status.HTTP_200_OK,
    }

async def init_attestation_session(
    hardware_id: str, db: AsyncSession, redis_client
) -> dict:
    result = await db.execute(
        select(Host).where(Host.hardware_id == hardware_id)
    )
    host = result.scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host not found.")

    nonce = secrets.token_hex(32)
    session_id = f"att-{secrets.token_hex(16)}"
    policy = host.expected_policy or {}

    session_data = {"hardware_id": hardware_id, "nonce": nonce}
    await redis_client.setex(
        f"sira:attest_session:{session_id}", 600,
        json.dumps(session_data)
    )

    expected_pcrs = policy.get("pcrs", [0, 2, 4, 7, 10, 14])

    # Всегда запрашиваем eventlog если validate_bootchain включен.
    # Сервер не знает заранее, изменился ли PCR 4.
    # Если PCR 4 совпадёт с golden - лог просто не будет парситься.
    send_eventlog = policy.get("validate_bootchain", True)

    return {
        "attestation_session_id": session_id,
        "nonce": nonce,
        "requirements": {
            "pcrs": expected_pcrs,
            "send_eventlog": send_eventlog,
            "send_ima_log": policy.get("ima", True),
        }
    }

async def process_artifacts_submit(
    session_id: str, efi_bytes: bytes, db: AsyncSession, redis_client
) -> dict:
    """
    Валидация UKI (Unified Kernel Image):
    1. Authenticode хеш загруженного файла == хеш из TCG лога (подписан TPM Quote)
    2. .linux секция -> SHA256 vmlinuz -> ДОЛЖЕН быть в trusted_hashes
    3. .cmdline секция -> ДОЛЖНА содержать ima_policy=<required> (например собственная secuxlinux)
    4. Хеш самого UKI НЕ добавляется в trusted_hashes (одноразовый)
    5. Обновляется golden PCR 4
    """
    session_key = f"sira:artifact_session:{session_id}"
    session_data_str = await redis_client.get(session_key)

    if not session_data_str:
        raise HTTPException(
            status_code=400, detail="Artifact session expired or invalid."
        )

    await redis_client.delete(session_key)
    session_data = json.loads(session_data_str)

    hardware_id: str = session_data["hardware_id"]
    result = await db.execute(
        select(Host).where(Host.hardware_id == hardware_id)
    )
    host = result.scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host not found.")

    def mark_compromised(reason: str) -> dict:
        host.status = HostStatus.COMPROMISED
        log = AttestationLog(
            host_id=host.id, result="compromised",
            details={"reason": reason}
        )
        db.add(log)
        return {
            "status": "compromised",
            "reason": reason,
            "action_required": "lockdown",
            "http_code": status.HTTP_403_FORBIDDEN,
        }

    # PE/COFF hash authenticode
    pe_hash: str = await asyncio.to_thread(get_pe_authenticode_hash, efi_bytes)
    uki_hash: str = session_data.get("uki_hash", "")

    if pe_hash != uki_hash:
        res = mark_compromised(
            f"UKI Authenticode hash mismatch. "
            f"Got {pe_hash}, expected {uki_hash}."
        )
        await db.commit()
        return res

    # Extracting UKI components
    components = await asyncio.to_thread(_extract_uki_components, efi_bytes)

    if components is None:
        res = mark_compromised("Failed to parse UKI as PE file.")
        await db.commit()
        return res

    # Проверка vmlinuz (.linux секция)
    # vmlinuz_hash_bytes: bytes (SHA256 digest)
    # Конвертируем в hex str для _check_hashes_in_db
    vmlinuz_hash_bytes: bytes | None = components.get("vmlinuz_hash")

    if not vmlinuz_hash_bytes:
        res = mark_compromised(
            "UKI does not contain .linux section (no kernel)."
        )
        await db.commit()
        return res

    vmlinuz_hash_hex: str = vmlinuz_hash_bytes.hex()
    unknown_kernel = await _check_hashes_in_db(db, {vmlinuz_hash_hex})

    if unknown_kernel:
        res = mark_compromised(
            f"Kernel (vmlinuz) inside UKI is not trusted. "
            f"Hash: {vmlinuz_hash_hex}."
        )
        await db.commit()
        return res

    # cmdline validation
    cmdline: str | None = components.get("cmdline")

    if not cmdline:
        res = mark_compromised("UKI does not contain .cmdline section.")
        await db.commit()
        return res

    policy: dict = session_data.get("policy", {})
    required_ima: str = policy.get("ima_policy", "secuxlinux")

    if "init=" in cmdline:
        res = mark_compromised("cmdline contains 'init=' -> suspicious")
        await db.commit()
        return res

    if f"ima_policy={required_ima}" not in cmdline:
        res = mark_compromised(
            f"Invalid IMA policy in UKI cmdline. "
            f"Expected ima_policy={required_ima}, "
            f"got: '{cmdline}'."
        )
        await db.commit()
        return res

    # Все проверки пройдены
    new_pcrs: dict = session_data.get("new_pcrs", {})
    expected_pcrs: list = policy.get("pcrs", [0, 2, 4, 7, 10, 14])

    if not host.golden_pcrs:
        static_pcrs = [p for p in expected_pcrs if p not in (4, 10)]
        host.golden_pcrs = {
            str(k): new_pcrs[str(k)]
            for k in static_pcrs
            if str(k) in new_pcrs
        }

    current_golden = dict(host.golden_pcrs) if host.golden_pcrs else {}
    if "4" in new_pcrs:
        current_golden["4"] = new_pcrs["4"]
    host.golden_pcrs = current_golden

    host.status = HostStatus.TRUSTED

    log = AttestationLog(
        host_id=host.id, result="trusted",
        details={
            "reason": "UKI validated. New boot baseline approved.",
            "vmlinuz_hash": vmlinuz_hash_hex,
            "cmdline": cmdline,
        }
    )
    db.add(log)
    await db.commit()

    jwt_token = create_attestation_jwt(hardware_id, session_data["nonce"])
    return {
        "status": "trusted",
        "message": "UKI validated. New boot baseline approved.",
        "attestation_code": jwt_token,
        "attestation_timer_update": settings.JWT_EXPIRATION_MINUTES * 60,
        "http_code": status.HTTP_200_OK,
    }