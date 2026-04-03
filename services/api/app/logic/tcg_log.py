import struct
import hashlib
import pefile

TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA256 = 0x000B

HASH_SIZES = {
    0x0004: 20,   # SHA1
    0x000B: 32,   # SHA256
    0x000C: 48,   # SHA384
    0x000D: 64,   # SHA512
    0x0012: 32,   # SM3_256
}

_IMAGE_LOAD_EVENT_TYPES = {
    0x80000001,  # EV_EFI_BOOT_SERVICES_DRIVER
    0x80000002,  # EV_EFI_RUNTIME_SERVICES_DRIVER
    0x80000003,  # EV_EFI_BOOT_SERVICES_APPLICATION
}

def get_pe_authenticode_hash(pe_data: bytes) -> str:
    """Вычисляет PE/COFF Authenticode хеш EFI файла в формате PE"""
    pe = pefile.PE(data=pe_data, fast_load=True)
    hasher = hashlib.sha256()

    # От начала файла до поля CheckSum
    checksum_offset = pe.OPTIONAL_HEADER.get_file_offset() + 64
    hasher.update(pe_data[:checksum_offset])

    # От CheckSum (пропуская 4 байта) до Security Directory
    security_dir_offset = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    hasher.update(pe_data[checksum_offset + 4 : security_dir_offset])

    # От Security Directory (пропуская 8 байт) до конца заголовков
    size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders
    hasher.update(pe_data[security_dir_offset + 8 : size_of_headers])

    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']])
    cert_table_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress

    # Итерируемся по секциям и хэшируем их ВМЕСТЕ с gaps (разрывами)
    sections = sorted(pe.sections, key=lambda s: s.PointerToRawData)
    
    current_offset = size_of_headers
    
    for sec in sections:
        if sec.SizeOfRawData == 0:
            continue
            
        # Если между концом прошлой секции и началом новой есть gap - хэшируем его
        if sec.PointerToRawData > current_offset:
            hasher.update(pe_data[current_offset:sec.PointerToRawData])
            
        # Хэшируем саму секцию
        end = min(sec.PointerToRawData + sec.SizeOfRawData, len(pe_data))
        hasher.update(pe_data[sec.PointerToRawData:end])
        
        # Сдвигаем курсор на конец текущей секции
        current_offset = max(current_offset, end)

    # Хэшируем остаток файла (overlay) от последней секции до cert table
    if cert_table_rva > 0:
        if current_offset < cert_table_rva:
            hasher.update(pe_data[current_offset:cert_table_rva])
    else:
        # if unsigned
        if current_offset < len(pe_data):
            hasher.update(pe_data[current_offset:])

    return hasher.hexdigest()

def _parse_device_path(dp_bytes: bytes) -> str | None:
    offset = 0
    parts: list[str] =[]

    while offset + 4 <= len(dp_bytes):
        dp_type, dp_sub, dp_len = struct.unpack_from("<BBH", dp_bytes, offset)
        if dp_len < 4:
            break
        if dp_type == 0x7F and dp_sub == 0xFF:
            break
        if offset + dp_len > len(dp_bytes):
            break
            
        if dp_type == 4 and dp_sub == 4:
            name = dp_bytes[offset + 4 : offset + dp_len]
            name = name.decode("utf-16le", errors="ignore").rstrip("\x00")
            if name:
                parts.append(name)
        offset += dp_len

    return "\\".join(parts) if parts else None

def _parse_image_load_event(event_data: bytes) -> str | None:
    if len(event_data) < 32:
        return None
    dp_length = struct.unpack_from("<Q", event_data, 24)[0]
    if 32 + dp_length > len(event_data):
        return None
    return _parse_device_path(event_data[32 : 32 + dp_length])

def parse_tcg_eventlog_pcr4(log_bytes: bytes) -> tuple[bytes, list[dict]]:
    if len(log_bytes) < 32:
        return b"\x00" * 32,[]

    offset = 0
    if offset + 32 > len(log_bytes):
        return b"\x00" * 32,[]
        
    pcr_index, event_type = struct.unpack_from("<II", log_bytes, offset)
    offset += 8
    offset += 20
    event_size = struct.unpack_from("<I", log_bytes, offset)[0]
    offset += 4 + event_size

    pcr4_digests: list[bytes] = []
    boot_chain: list[dict] =[]

    while offset + 12 <= len(log_bytes):
        pcr_index, event_type, digest_count = struct.unpack_from("<III", log_bytes, offset)
        offset += 12

        if digest_count == 0 or digest_count > 100:
            break

        sha256_digest: bytes | None = None
        bad_alg = False

        for _ in range(digest_count):
            if offset + 2 > len(log_bytes):
                bad_alg = True
                break
            alg_id = struct.unpack_from("<H", log_bytes, offset)[0]
            offset += 2

            alg_size = HASH_SIZES.get(alg_id)
            if alg_size is None or offset + alg_size > len(log_bytes):
                bad_alg = True
                break

            if alg_id == TPM_ALG_SHA256:
                sha256_digest = log_bytes[offset : offset + alg_size]

            offset += alg_size

        if bad_alg:
            break

        if offset + 4 > len(log_bytes):
            break
        event_size = struct.unpack_from("<I", log_bytes, offset)[0]
        offset += 4
        
        if event_size > 10 * 1024 * 1024:
            break
            
        if offset + event_size > len(log_bytes):
            break
            
        event_data = log_bytes[offset : offset + event_size]
        offset += event_size

        if pcr_index != 4 or sha256_digest is None:
            continue

        pcr4_digests.append(sha256_digest)

        if event_type in _IMAGE_LOAD_EVENT_TYPES:
            filename = _parse_image_load_event(event_data)
            boot_chain.append({
                "filename": filename,
                "sha256": sha256_digest.hex(),
            })

    pcr = b"\x00" * 32
    for digest in pcr4_digests:
        pcr = hashlib.sha256(pcr + digest).digest()

    return (pcr, boot_chain)
