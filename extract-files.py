#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils:../../../hardware/oplus/extract-utils-ext python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

import json
import re
from pathlib import Path

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.fixups_lib import (
    lib_fixups,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)
from extract_utils_oplus import (
    add_generated_thermal_engine_config,
)

namespace_imports = [
    'hardware/oplus',
    'hardware/qcom-caf/sm8750',
    'vendor/oneplus/sm8750-common',
    'vendor/qcom/opensource/commonsys-intf/display',
]

OPLUS_CAMERA_CONFIG_KEY = bytes.fromhex('6f2170406c247525535e4326412a4d28')
OPLUS_CAMERA_CONFIG_MAGIC = b'\x01\x01'


def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _aes128_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Pure-Python AES-128-ECB decryption (avoids external pycryptodome dependency)."""
    if len(key) != 16 or len(ciphertext) % 16 != 0:
        raise ValueError('Invalid AES-128-ECB key or ciphertext length')

    sbox = [0] * 256
    inv_sbox = [0] * 256
    for x in range(256):
        inv = 0
        if x:
            inv = 1
            for _ in range(254):
                inv = _gf_mul(inv, x)
        s = inv ^ ((inv << 1 | inv >> 7) & 0xFF) ^ ((inv << 2 | inv >> 6) & 0xFF) ^ (
            (inv << 3 | inv >> 5) & 0xFF
        ) ^ ((inv << 4 | inv >> 4) & 0xFF) ^ 0x63
        sbox[x] = s
        inv_sbox[s] = x

    # Key expansion (11 round keys of 16 bytes)
    rk = list(key)
    rcon = 1
    while len(rk) < 176:
        t = rk[-4:]
        if len(rk) % 16 == 0:
            t = [sbox[b] for b in (t[1], t[2], t[3], t[0])]
            t[0] ^= rcon
            rcon = _gf_mul(rcon, 2)
        for i in range(4):
            rk.append(rk[-16] ^ t[i])
    round_keys = [rk[i : i + 16] for i in range(0, 176, 16)]

    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        st = [ciphertext[off + i] ^ round_keys[10][i] for i in range(16)]
        for rnd in range(9, -1, -1):
            # InvShiftRows
            st = [
                st[0], st[13], st[10], st[7],
                st[4], st[1], st[14], st[11],
                st[8], st[5], st[2], st[15],
                st[12], st[9], st[6], st[3],
            ]
            # InvSubBytes + AddRoundKey
            rkey = round_keys[rnd]
            st = [inv_sbox[b] ^ rkey[i] for i, b in enumerate(st)]
            if rnd > 0:
                # InvMixColumns
                nxt = [0] * 16
                for c in range(0, 16, 4):
                    a0, a1, a2, a3 = st[c : c + 4]
                    nxt[c] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
                    nxt[c + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
                    nxt[c + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
                    nxt[c + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)
                st = nxt
        out.extend(st)
    return bytes(out)


def fixup_oplus_camera_config_disable_blur(ctx, file, file_path, *args, **kwargs):
    """Decrypt oplus_camera_config and disable Liquid Glass cross-window blur only."""
    path = Path(file_path)
    raw = path.read_bytes()
    if raw[:2] == OPLUS_CAMERA_CONFIG_MAGIC:
        plain = _aes128_ecb_decrypt(raw[4:-4], OPLUS_CAMERA_CONFIG_KEY)
        pad = plain[-1]
        if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
            plain = plain[:-pad]
    else:
        plain = raw

    config = json.loads(plain.decode('utf-8'))
    tag = 'com.oplus.camera.support.cross.window.blur'
    for entry in config:
        if entry.get('VendorTag') == tag:
            entry['Value'] = '0'
            entry['Type'] = 'Byte'
            entry['Count'] = '1'
            break
    else:
        config.append({
            'VendorTag': tag,
            'Type': 'Byte',
            'Count': '1',
            'Value': '0',
        })

    path.write_text(json.dumps(config, indent=2, separators=(',', ': ')) + '\n', encoding='utf-8')


def fixup_camera_process_rc(ctx, file, file_path, *args, **kwargs):
    """Ensure vendor camera_rus directory exists for APS deferred-capture jobs."""
    path = Path(file_path)
    text = path.read_text(encoding='utf-8')
    system_line = '    mkdir /data/system/camera_rus 0777 cameraserver cameraserver\n'
    if system_line in text:
        text = text.replace(system_line, '')
    if '/data/vendor/camera_rus' in text:
        path.write_text(text, encoding='utf-8')
        return
    anchor = '    mkdir /data/vendor/cam_alog 0777 camera camera\n'
    addition = (
        anchor
        + '    mkdir /data/vendor/camera_rus 0777 camera camera\n'
    )
    if anchor not in text:
        raise ValueError('Unexpected init.camera_process.rc layout')
    path.write_text(text.replace(anchor, addition, 1), encoding='utf-8')


def fixup_media_codecs_dolby_vision(ctx, file, file_path, *args, **kwargs):
    """Add Dolby Vision profile-and-level features to c2.qti.dv codecs."""
    path = Path(file_path)
    text = path.read_text(encoding='utf-8')
    if 'name="profile-and-level" value="256-8"' in text:
        return
    features = (
        '            <Feature name="profile-and-level" value="256-8" />\n'
        '            <Feature name="profile-and-level" value="256-256" />\n'
        '            <Feature name="profile-and-level" value="256-1024" />\n'
    )
    anchors = (
        r'(<Limit name="performance-point-8192x4320" value="48" />\s*\n)(\s*</MediaCodec>)',
        r'(<Limit name="performance-point-4096x2304" value="120" />\s*\n)(\s*</MediaCodec>)',
        r'(<Limit name="performance-point-7680x4320" value="30" />\s*\n)(\s*</MediaCodec>)',
    )
    for pat in anchors:
        text, n = re.subn(pat, r'\1' + features + r'\2', text, count=1)
        if n != 1:
            raise ValueError(f'Unexpected media_codecs_dolby_vision.xml layout for {pat}')
    path.write_text(text, encoding='utf-8')


def fixup_eis_snap_handle_format(ctx, file, file_path, *args, **kwargs):
    """Adapt EIS five legacy SnapHandle->format loads (+0x2c -> +0x34) to QTI SnapAlloc ABI."""
    # LineageOS hardware/qcom-caf/sm8750/display SnapHandleData<1> places:
    #   view (+0x18), flags (+0x1c), aligned_width_in_bytes (+0x20),
    #   unaligned_width (+0x2c), format (+0x34).
    patterns = (
        '042c40b9052080524500a072e303012a3ffcff97',
        '842e40b9e18b4429e32f40b905408052e00314aa24c4ff97',
        '042f40b9052080524500a072e00318aaeb1700b9b9c3ff97',
        '042c40b90189402986c2ff97',
        '042c40b90189402939c2ff97',
    )
    path = Path(file_path)
    data = path.read_bytes()
    replacements = []
    for pattern in patterns:
        old = bytes.fromhex(pattern)
        instruction = int.from_bytes(old[:4], 'little')
        new = (instruction + (2 << 10)).to_bytes(4, 'little') + old[4:]
        old_count, new_count = data.count(old), data.count(new)
        if (old_count, new_count) == (0, 1):
            continue
        if (old_count, new_count) != (1, 0):
            raise ValueError('Unexpected libEIS handle-format code; re-audit SnapHandle ABI')
        replacements.append((old, new))
    for old, new in replacements:
        data = data.replace(old, new, 1)
    if replacements:
        path.write_bytes(data)


def fixup_eislive_his_snap_handle_format(ctx, file, file_path, *args, **kwargs):
    """Adapt libEISLive/libHIS five GraphicBuffer SnapHandle->format loads (+0x2c -> +0x34)."""
    patterns = (
        ('852e40b9f50300aa07208052260080524700a072e10314aa', 1),
        ('e52e40b9fb0300aa07208052260080524700a072e10317aa', 1),
        ('852e40b9f80300aae31b40b92600805207408052e10314aa', 1),
        ('c52e40b9f50300aa0391402907208052260080524700a072e10316aae2031f2af40300b9', 2),
    )
    path = Path(file_path)
    data = path.read_bytes()
    replacements = []
    for pattern, expected in patterns:
        old = bytes.fromhex(pattern)
        instruction = int.from_bytes(old[:4], 'little')
        new = (instruction + (2 << 10)).to_bytes(4, 'little') + old[4:]
        old_count, new_count = data.count(old), data.count(new)
        if (old_count, new_count) == (0, expected):
            continue
        if (old_count, new_count) != (expected, 0):
            raise ValueError(
                f'Unexpected {path.name} handle-format code ({old_count}/{new_count}, want {expected})'
            )
        replacements.append((old, new, expected))
    for old, new, expected in replacements:
        data = data.replace(old, new, expected)
    if replacements:
        path.write_bytes(data)


blob_fixups: blob_fixups_user_type = {
    (
        'odm/bin/hw/vendor-oplus-hardware-touch-V2-service',
        'vendor/lib64/libcamxcoreutils.so',
        'vendor/lib64/libcamxods.so',
    ): blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v34.so'),
    'odm/etc/camera/CameraHWConfiguration.config': blob_fixup()
        .regex_replace(r'(enableSWfdForThirdCamUnit += )TRUE', r'\1FALSE'),
    'odm/etc/camera/config/oplus_camera_config': blob_fixup()
        .call(fixup_oplus_camera_config_disable_blur, need_tmp_dir=False),
    'odm/etc/init/init.camera_process.rc': blob_fixup()
        .regex_replace('    delete_recursion', '    #delete_recursion')
        .call(fixup_camera_process_rc, need_tmp_dir=False),
    'odm/lib64/soundfx/libOplusSpatializerAidl.so': blob_fixup()
        .add_needed('libbase.so'),
    'odm/lib64/libAlgoProcess.so': blob_fixup()
        .replace_needed('android.hardware.graphics.common-V5-ndk.so', 'android.hardware.graphics.common-V7-ndk.so'),
    (
        'odm/lib64/libAncHumanSegFigureFusion.so',
        'odm/lib64/libEIS.so',
        'odm/lib64/libEISLive.so',
        'odm/lib64/libHIS.so',
        'odm/lib64/libOPAlgoCamAiBeautyFaceRetouchCn.so',
        'odm/lib64/libOPAlgoCamAiUnifySkin.so',
        'odm/lib64/libOPAlgoCamFaceBeautyCap.so',
    ): blob_fixup()
        .clear_symbol_version('AHardwareBuffer_acquire')
        .clear_symbol_version('AHardwareBuffer_allocate')
        .clear_symbol_version('AHardwareBuffer_describe')
        .clear_symbol_version('AHardwareBuffer_lock')
        .clear_symbol_version('AHardwareBuffer_lockPlanes')
        .clear_symbol_version('AHardwareBuffer_release')
        .clear_symbol_version('AHardwareBuffer_unlock'),
    'odm/lib64/libEIS.so': blob_fixup()
        .call(fixup_eis_snap_handle_format, need_tmp_dir=False),
    (
        'odm/lib64/libEISLive.so',
        'odm/lib64/libHIS.so',
    ): blob_fixup()
        .call(fixup_eislive_his_snap_handle_format, need_tmp_dir=False),
    (
        'odm/lib64/libEISLive.so',
        'odm/lib64/libHIS.so',
        'odm/lib64/libsharebuffer_impl.so',
    ): blob_fixup()
        .replace_needed('libui.so', 'libui-stock.so')
        .replace_needed('libutils.so', 'libutils-stock.so'),
    'odm/lib64/libBasicTonePhoto.so': blob_fixup()
        .binary_regex_replace(
            br'vec4\(dstYuv\.r, dstYuv\.b, dstYuv\.g, 1\.0\)',
            b'vec4(dstYuv.r, dstYuv.g, dstYuv.b, 1.0)',
        ),
    'odm/lib64/liboprec_audrec.so': blob_fixup()
        .replace_needed('libstdc++.so', 'libstdc++_vendor.so'),
    'odm/lib64/libsensorbridge.so': blob_fixup()
        .replace_needed('android.hardware.sensors-V2-ndk.so', 'android.hardware.sensors-V3-ndk.so'),
    'vendor/etc/media_codecs_dolby_vision.xml': blob_fixup()
        .call(fixup_media_codecs_dolby_vision, need_tmp_dir=False),
    (
        'vendor/lib64/camera/components/com.qti.node.dewarp.so',
        'vendor/lib64/hw/com.qti.chi.override.so',
        'vendor/lib64/libcamximageformatutils.so',
        'vendor/lib64/libchifeature2.so',
    ): blob_fixup()
        .replace_needed('android.hardware.graphics.allocator-V1-ndk.so', 'android.hardware.graphics.allocator-V2-ndk.so'),
    'vendor/lib64/libui-stock.so': blob_fixup()
        .replace_needed('android.hardware.graphics.common-V5-ndk.so', 'android.hardware.graphics.common-V7-ndk.so')
        .replace_needed('libutils.so', 'libutils-stock.so'),
    'vendor/lib64/vendor.qti.hardware.camera.offlinecamera-service-impl.so': blob_fixup()
        .replace_needed('android.hardware.graphics.allocator-V1-ndk.so', 'android.hardware.graphics.allocator-V2-ndk.so')
        # Read aligned_width_in_bytes (+0x20) instead of flags (+0x1c) for metadata MemMap size.
        .binary_regex_replace(
            b'\x95\x19\x40\xf9\xbb\x1e\x40\xb9\xa0\x0e\x40\xb9',
            b'\x95\x19\x40\xf9\xbb\x22\x40\xb9\xa0\x0e\x40\xb9',
        ),
}  # fmt: skip

module = ExtractUtilsModule(
    'paganic',
    'oneplus',
    namespace_imports=namespace_imports,
    blob_fixups=blob_fixups,
    lib_fixups=lib_fixups,
    add_firmware_proprietary_file=False,
)

add_generated_thermal_engine_config(module)

if __name__ == '__main__':
    utils = ExtractUtils.device_with_common(
        module, 'sm8750-common', module.vendor
    )
    utils.run()
