import hashlib
import math
import base64
import os
import datetime


LOG_FILE = "mxh_cipher_history.log"


class MXHCipher:
    def _init_(self, secret_key: str):
        self.raw_key = secret_key
        self.key_bytes = hashlib.sha256(
            secret_key.encode("utf-8")
        ).digest()

    def _pad_bytes(self, data: bytes):
        length = len(data)

        side = math.ceil(math.sqrt(length))

        if side < 2:
            side = 2

        target_len = side * side
        padding_needed = target_len - length

        if padding_needed == 0:
            padding_needed = side
            target_len += side

        pad_byte = bytes([padding_needed])

        padded_data = data + (pad_byte * padding_needed)

        side = int(math.sqrt(target_len))

        return padded_data, side

    def _unpad_bytes(self, data: bytes):
        if not data:
            return b""

        pad_len = data[-1]

        if pad_len == 0 or pad_len > len(data):
            return data

        return data[:-pad_len]

    def encrypt_bytes(self, raw_data: bytes) -> bytes:
        padded_data, side = self._pad_bytes(raw_data)

        matrix = [
            padded_data[i * side:(i + 1) * side]
            for i in range(side)
        ]

        transposed = bytearray()

        for r_idx, row in enumerate(matrix):
            shift = (
                self.key_bytes[
                    r_idx % len(self.key_bytes)
                ] % side
            )

            shifted_row = row[shift:] + row[:shift]

            transposed.extend(shifted_row)

        encrypted_bytes = bytearray()

        for idx, byte in enumerate(transposed):
            k_byte = self.key_bytes[
                idx % len(self.key_bytes)
            ]

            xor_res = byte ^ k_byte

            rotated = (
                ((xor_res << 3) & 0xFF)
                | (xor_res >> 5)
            )

            encrypted_bytes.append(rotated)

        return base64.b64encode(encrypted_bytes)

    def decrypt_bytes(self, b64_data: bytes) -> bytes:
        try:
            encrypted_bytes = bytearray(
                base64.b64decode(
                    b64_data,
                    validate=True
                )
            )
        except Exception:
            raise ValueError(
                "Invalid Base64 ciphertext."
            )

        if not encrypted_bytes:
            return b""

        length = len(encrypted_bytes)

        side = int(math.sqrt(length))

        if side * side != length:
            raise ValueError(
                "Invalid ciphertext length."
            )

        transposed = bytearray()

        for idx, byte in enumerate(encrypted_bytes):
            k_byte = self.key_bytes[
                idx % len(self.key_bytes)
            ]

            unrotated = (
                ((byte >> 3) & 0xFF)
                | ((byte << 5) & 0xFF)
            )

            original_byte = unrotated ^ k_byte

            transposed.append(original_byte)

        original_bytes = bytearray(
            [0] * len(transposed)
        )

        matrix = [
            transposed[i * side:(i + 1) * side]
            for i in range(side)
        ]

        for r_idx, row in enumerate(matrix):
            shift = (
                self.key_bytes[
                    r_idx % len(self.key_bytes)
                ] % side
            )

            if shift == 0:
                unshifted_row = row
            else:
                unshifted_row = (
                    row[-shift:] + row[:-shift]
                )

            original_bytes[
                r_idx * side:(r_idx + 1) * side
            ] = unshifted_row

        return self._unpad_bytes(
            bytes(original_bytes)
        )


def check_password_strength(key: str) -> str:
    score = 0

    if len(key) >= 8:
        score += 1

    if len(key) >= 12:
        score += 1

    if any(c.islower() for c in key):
        score += 1

    if any(c.isupper() for c in key):
        score += 1

    if any(c.isdigit() for c in key):
        score += 1

    if any(not c.isalnum() for c in key):
        score += 1

    if score <= 2:
        return "Weak"

    elif score <= 4:
        return "Moderate"

    return "Strong"


def log_action(action: str, detail: str = ""):
    timestamp = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with open(
        LOG_FILE,
        "a",
        encoding="utf-8"
    ) as f:
        f.write(
            f"[{timestamp}] "
            f"{action} "
            f"{detail}\n"
        )


def get_history():
    if not os.path.exists(LOG_FILE):
        return "No history found yet."

    with open(
        LOG_FILE,
        "r",
        encoding="utf-8"
    ) as f:
        content = f.read()

    if not content.strip():
        return "History log is empty."

    return content