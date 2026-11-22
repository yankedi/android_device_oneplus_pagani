#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils:../../../hardware/oplus/extract-utils-ext python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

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


blob_fixups: blob_fixups_user_type = {
    (
        'odm/bin/hw/vendor-oplus-hardware-touch-V2-service',
        'vendor/lib64/libcamxcoreutils.so',
        'vendor/lib64/libcamxods.so',
    ): blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v34.so'),
    'odm/etc/camera/CameraHWConfiguration.config': blob_fixup()
        .regex_replace(r'(enableSWfdForThirdCamUnit += )TRUE', r'\1FALSE')
        .regex_replace(r'(fdSupport += )TRUE;', r'\1FALSE;'),
    'odm/etc/init/init.camera_process.rc': blob_fixup()
        .regex_replace('    delete_recursion', '    #delete_recursion'),
    'odm/lib64/soundfx/libOplusSpatializerAidl.so': blob_fixup()
        .add_needed('libbase.so'),
    'odm/lib64/libAlgoProcess.so': blob_fixup()
        .replace_needed('android.hardware.graphics.common-V5-ndk.so', 'android.hardware.graphics.common-V7-ndk.so'),
    (
        'odm/lib64/libAncHumanSegFigureFusion.so',
        'odm/lib64/libEIS.so',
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
    'odm/lib64/libBasicTonePhoto.so': blob_fixup()
        .binary_regex_replace(
            br'vec4\(dstYuv\.r, dstYuv\.b, dstYuv\.g, 1\.0\)',
            b'vec4(dstYuv.r, dstYuv.g, dstYuv.b, 1.0)',
        ),
    'odm/lib64/liboprec_audrec.so': blob_fixup()
        .replace_needed('libstdc++.so', 'libstdc++_vendor.so'),
    'odm/lib64/libsensorbridge.so': blob_fixup()
        .replace_needed('android.hardware.sensors-V2-ndk.so', 'android.hardware.sensors-V3-ndk.so'),
    (
        'vendor/lib64/camera/components/com.qti.node.dewarp.so',
        'vendor/lib64/hw/com.qti.chi.override.so',
        'vendor/lib64/libcamximageformatutils.so',
        'vendor/lib64/libchifeature2.so',
    ): blob_fixup()
        .replace_needed('android.hardware.graphics.allocator-V1-ndk.so', 'android.hardware.graphics.allocator-V2-ndk.so'),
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
