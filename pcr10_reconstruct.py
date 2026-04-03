from hashlib import sha256

import struct
import hashlib


def calculate_template_hash(file_hash_hex: str, file_name: str) -> str:
    # [algorithm_string][null_terminator][binary_hash]
    hash_algo = b"sha256:\x00"
    file_hash_bytes = bytes.fromhex(file_hash_hex)
    
    d_ng_payload = hash_algo + file_hash_bytes
    # 4 байта (длина) в little endian  + сам payload
    d_ng = struct.pack("<I", len(d_ng_payload)) + d_ng_payload
    
    # [file_path][null_terminator]
    name_payload = file_name.encode('utf-8') + b"\x00"
    n_ng = struct.pack("<I", len(name_payload)) + name_payload
    
    template_data = d_ng + n_ng
    return hashlib.sha256(template_data).hexdigest()

def extend(previous_pcr: bytes, value: bytes) -> bytes:
    return sha256(previous_pcr + value).digest()

def parse_logs(ascii_logs) -> list:
    entries = []
    lines = ascii_logs.split('\n')
    for entry in lines:
        if len(entry) > 0:
            divided_entry = entry.split()
            if len(divided_entry) < 5:
                continue
            
            index = divided_entry[0]
            template_hash = divided_entry[1]
            ima_type = divided_entry[2]
            sha256_of_file = divided_entry[3].split(':')[-1]
            file_name = divided_entry[4]
            if template_hash != calculate_template_hash(sha256_of_file, file_name) and sha256_of_file != "0"*64:
                raise ValueError(f"Template hash mismatch! {sha256_of_file} {file_name}")

            entries.append({
                'index': index, 
                'template_hash': template_hash,
                'ima_type': ima_type, 
                'sha256_of_file': sha256_of_file, 
                'file_name': file_name
            })
    return entries


def validate_logs(ascii_logs: str, signed_pcr_10: bytes) -> bool:
    entries = parse_logs(ascii_logs)
    pcr_10 = b"\x00" * 32
    for entry in entries:
        if entry['index'] == '10':
            digest_hex = entry['template_hash']
            
            # If the log says 0000..., the hardware TPM received ffff...
            if digest_hex == "00" * 32:
                digest_hex = "ff" * 32
                
            pcr_10 = extend(pcr_10, bytes.fromhex(digest_hex))
    return pcr_10 == signed_pcr_10

with open("/sys/class/tpm/tpm0/pcr-sha256/10", 'r') as file:
    pcr_10_hex = file.read().strip()
    pcr_10 = bytes.fromhex(pcr_10_hex)

with open("/sys/kernel/security/ima/ascii_runtime_measurements_sha256", "r") as file:
    ascii_logs = file.read()
    
print(validate_logs(ascii_logs, pcr_10))
